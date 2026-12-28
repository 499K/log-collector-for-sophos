"""Xoá file log local quá hạn, chặn đĩa đầy, manifest và thống kê."""
import asyncio
import hashlib
import logging
import os
import re
import shutil
import threading
import time
from collections import defaultdict, deque
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from state import LocalStorage, Store

log = logging.getLogger("retention")

STREAMS = ("firewall", "central")
FILE_RE = re.compile(r"(firewall|central)-(\d{4}-\d{2}-\d{2})-(\d{2})\.json\.gz")
MANIFEST_RE = re.compile(r"manifest-\d{4}-\d{2}\.txt")
TYPE_RE = re.compile(r"central_[a-z]+")
SOURCE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
CHECK_INTERVAL = 300
FULL_SCAN_SECS = 3600
OPEN_SECS = 7200  # file mới ghi trong khoảng này được đọc lại ở mỗi lần làm mới
ACTIVE_SECS = 360  # idle_timeout_secs của sink file (300) + 60


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def disk_percent(root: str) -> float:
    """Tính như df: phần dành riêng cho root không coi là còn trống."""
    usage = shutil.disk_usage(root)
    return 100 * usage.used / (usage.used + usage.free)


def _subfolders(path: str, name_re: re.Pattern) -> list[os.DirEntry]:
    return [e for e in sorted(os.scandir(path), key=lambda e: e.name) if e.is_dir(follow_symlinks=False) and name_re.fullmatch(e.name)]


def list_folders(root: str) -> list[tuple[str, str, str, str]]:
    """(stream, nguồn, loại log Central, đường dẫn). Nguồn hoặc loại rỗng là file có từ trước khi tách thư mục."""
    folders = []
    for stream in STREAMS:
        base = os.path.join(root, stream)
        if os.path.isdir(base):
            folders.append((stream, "", "", base))
            for source in _subfolders(base, SOURCE_RE):
                folders.append((stream, source.name, "", source.path))
                if stream == "central":
                    folders += [(stream, source.name, kind.name, kind.path) for kind in _subfolders(source.path, TYPE_RE)]
    return folders


def _scan(path: str, stream: str, known: dict = {}) -> dict[str, tuple]:
    """Tên file log hợp lệ -> (ngày, giờ, dung lượng, mtime). File có trong known thì không đọc lại."""
    files = {}
    for entry in os.scandir(path):
        if entry.name in known:
            files[entry.name] = known[entry.name]
            continue
        m = FILE_RE.fullmatch(entry.name)
        if not m or m[1] != stream or not entry.is_file(follow_symlinks=False):
            continue
        try:
            day, stat = date.fromisoformat(m[2]), entry.stat(follow_symlinks=False)
        except (ValueError, FileNotFoundError):
            continue
        files[entry.name] = (day, m[3], stat.st_size, stat.st_mtime)
    return files


def _rows(stream: str, source: str, kind: str, folder: str, files: dict) -> list[dict]:
    return [
        {"stream": stream, "source": source, "type": kind, "name": name, "path": os.path.join(folder, name),
         "day": day, "hour": hour, "size": size, "mtime": mtime}
        for name, (day, hour, size, mtime) in files.items()
    ]


def _oldest_first(files: list[dict]) -> list[dict]:
    return sorted(files, key=lambda f: (f["day"], f["hour"], f["stream"], f["source"], f["type"]))


def list_files(root: str) -> list[dict]:
    """File log hợp lệ, cũ nhất trước. Luôn đọc lại đĩa, dùng cho việc xoá file và đẩy bù."""
    return _oldest_first([f for folder in list_folders(root) for f in _rows(*folder, _scan(folder[3], folder[0]))])


class _Folder:
    """Các file của một thư mục, và tổng theo ngày của những file không còn ghi."""

    def __init__(self, files: dict, changed: int, now: float):
        self.files, self.changed = files, changed
        self.open = {name for name, f in files.items() if now - f[3] < OPEN_SECS}
        self.days, self.last_at = defaultdict(int), 0.0
        for name, (day, _, size, mtime) in files.items():
            if name not in self.open:
                self.days[day] += size
                self.last_at = max(self.last_at, mtime)


class FileIndex:
    """Nhớ dung lượng file đã đóng, để mỗi lần làm mới chỉ đọc file đang ghi và thư mục vừa thêm hoặc bớt file.

    Vector có thể ghi thêm vào một file cũ mà thư mục không đổi, nên cần rebuild() định kỳ.
    """

    def __init__(self, root: str):
        self.root = root
        self.built_at = 0.0
        self._folders: dict[tuple, _Folder] = {}
        self._lock = threading.Lock()

    def rebuild(self) -> None:
        """Đọc lại từ đầu. Không giữ lock lúc đọc, nên UI không phải chờ."""
        fresh = self._read({})
        with self._lock:
            self._folders, self.built_at = fresh, time.time()

    def folders(self) -> dict[tuple, _Folder]:
        """(stream, nguồn, loại, đường dẫn) -> _Folder. Không sửa kết quả."""
        with self._lock:
            self._folders = self._read(self._folders)
            return self._folders

    def files(self) -> list[dict]:
        return _oldest_first([f for key, folder in self.folders().items() for f in _rows(*key, folder.files)])

    def _read(self, old: dict[tuple, _Folder]) -> dict[tuple, _Folder]:
        now, out = time.time(), {}
        for key in list_folders(self.root):
            changed, folder = os.stat(key[3]).st_mtime_ns, old.get(key)
            if folder and folder.changed == changed:
                out[key] = self._refresh(folder, key[3], now)
                continue
            closed = {name: f for name, f in folder.files.items() if name not in folder.open} if folder else {}
            # Thư mục vừa đổi thì lần sau đọc lại: hai thay đổi sát nhau có thể mang cùng một mtime.
            settled = now - changed / 1e9 > 2
            out[key] = _Folder(_scan(key[3], key[0], closed), changed if settled else 0, now)
        return out

    @staticmethod
    def _refresh(folder: _Folder, path: str, now: float) -> _Folder:
        latest = {}
        for name in folder.open:
            try:
                stat = os.stat(os.path.join(path, name), follow_symlinks=False)
            except FileNotFoundError:  # vừa bị xoá
                continue
            latest[name] = (*folder.files[name][:2], stat.st_size, stat.st_mtime)
        if all(latest.get(name) == folder.files[name] and now - latest[name][3] < OPEN_SECS for name in folder.open):
            return folder
        # Bản mới thay vì sửa tại chỗ: thread khác có thể đang đọc bản cũ.
        files = {name: latest.get(name, f) for name, f in folder.files.items() if name in latest or name not in folder.open}
        return _Folder(files, folder.changed, now)


def _epoch(f: dict) -> int:
    return int(datetime(f["day"].year, f["day"].month, f["day"].day, int(f["hour"]), tzinfo=timezone.utc).timestamp())


class RetentionWorker:
    def __init__(self, store: Store, root: str, history=None):
        self.store = store
        self.root = root
        self.index = FileIndex(root)
        self.reports = history  # nơi lưu số liệu cho báo cáo
        self.on_removed = lambda record: None
        self._removed = []  # đã xoá nhưng chưa báo cho on_removed
        self._measured_at = 0.0
        self.history = deque(maxlen=100)
        self.disk_full = False  # đã xoá hết file được phép mà vẫn vượt ngưỡng
        self.last_error = None
        self._lock = asyncio.Lock()
        self._last_purge_day = None
        self._last_manifest_day = None

    async def run_forever(self) -> None:
        startup = True
        while True:
            now = utcnow()
            due = now.hour >= self.store.state.local_storage.purge_hour_utc and self._last_purge_day != now.date()
            try:
                await self.run(retention=startup or due)
                if due:
                    self._last_purge_day = now.date()
                startup = False
                self.last_error = None
            except Exception as e:  # worker phải sống tiếp, nếu không đĩa sẽ đầy
                self.last_error = f"Dọn log local lỗi: {e}"
                log.exception("Dọn log local lỗi")
            await asyncio.sleep(CHECK_INTERVAL)

    async def run(self, retention: bool = True) -> list[dict]:
        async with self._lock:
            try:
                return await asyncio.to_thread(self._run, self.store.state.local_storage, retention)
            finally:  # dừng giữa chừng thì các file đã xoá vẫn phải được đếm
                for record in self._removed:
                    self.on_removed(record)
                self._removed = []

    def _run(self, cfg: LocalStorage, retention: bool) -> list[dict]:
        now = utcnow()
        if not 0 <= time.time() - self.index.built_at < FULL_SCAN_SECS:
            self.index.rebuild()
        self._measure(now)  # trước khi xoá, để file nào cũng được ghi lại dung lượng
        removed = self._purge_expired(cfg, now) if retention else []
        # Tắt Local Storage thì không có log mới cần nhường chỗ, nên không xoá khẩn cấp.
        removed += self._purge_emergency(cfg, now) if cfg.enabled else []
        if cfg.write_manifest and (now.hour, now.minute) >= (0, 30) and self._last_manifest_day != now.date():
            self._write_manifest(now.date() - timedelta(days=1))
            self._last_manifest_day = now.date()
        return removed

    def _measure(self, now: datetime) -> None:
        if not self.reports:
            return
        started, sizes = time.time(), {}
        for f in self.index.files():
            row = sizes.setdefault((f"file:{f['source']}", _epoch(f)), [0, 0, 0.0])
            row[0], row[1], row[2] = row[0] + f["size"], row[1] + 1, max(row[2], f["mtime"])
        usage, hour = shutil.disk_usage(self.root), int(now.timestamp()) // 3600 * 3600
        self.reports.set_hourly([
            ("disk:used", hour, usage.used, 0, 0), ("disk:total", hour, usage.used + usage.free, 0, 0),
            *((name, at, size, 0, n) for (name, at), (size, n, mtime) in sizes.items() if mtime >= self._measured_at - 60),
        ])
        self._measured_at = started

    def _remove(self, f: dict, reason: str) -> dict:
        os.unlink(f["path"])
        record = {"at": time.time(), "source": f["source"], "type": f["type"], "name": f["name"], "size": f["size"], "reason": reason}
        self.history.appendleft(record)
        if FILE_RE.fullmatch(f["name"]):  # không tính manifest
            self._removed.append(record)
        log.info("Đã xoá %s (%d byte, %s)", os.path.relpath(f["path"], self.root), f["size"], reason)
        return record

    def _purge_expired(self, cfg: LocalStorage, now: datetime) -> list[dict]:
        def cutoff(source: str, kind: str) -> date:
            return now.date() - timedelta(days=cfg.days(source, kind))

        removed = [self._remove(f, "retention") for f in list_files(self.root) if f["day"] < cutoff(f["source"], f["type"])]
        for _, source, kind, folder in list_folders(self.root):
            for name in os.listdir(folder):
                path = os.path.join(folder, name)
                if not MANIFEST_RE.fullmatch(name) or os.path.islink(path):
                    continue
                days = [m[2] for m in FILE_RE.finditer(Path(path).read_text(encoding="utf-8"))]
                if days and date.fromisoformat(max(days)) < cutoff(source, kind):
                    removed.append(self._remove(
                        {"path": path, "source": source, "type": kind, "name": name, "size": os.path.getsize(path)}, "retention"
                    ))
        return removed

    def _purge_emergency(self, cfg: LocalStorage, now: datetime) -> list[dict]:
        removed = []
        limit = cfg.emergency_purge_percent
        if disk_percent(self.root) >= limit:
            # Giờ S3 còn thiếu thì Local là bản duy nhất, nên xoá sau cùng.
            missing = {(g["stream"], g["hour"]) for g in self.reports.gaps()} if self.reports else set()
            for f in sorted(list_files(self.root), key=lambda f: (f["stream"], _epoch(f)) in missing):
                if f["day"] >= now.date() or now.timestamp() - f["mtime"] < ACTIVE_SECS:
                    continue
                removed.append(self._remove(f, "emergency"))
                if disk_percent(self.root) < limit:
                    break
        self.disk_full = disk_percent(self.root) >= limit
        return removed

    def _write_manifest(self, day: date) -> None:
        folders = defaultdict(list)
        for f in list_files(self.root):
            if f["day"] == day:
                folders[os.path.dirname(f["path"])].append(f)
        for folder, files in folders.items():
            path = os.path.join(folder, f"manifest-{day:%Y-%m}.txt")
            known = Path(path).read_text(encoding="utf-8") if os.path.exists(path) else ""
            lines = []
            for f in files:
                if f["name"] not in known:
                    with open(f["path"], "rb") as fh:
                        lines.append(f"{hashlib.file_digest(fh, 'sha256').hexdigest()}  {f['name']}\n")
            if lines:
                with open(path, "a", encoding="utf-8") as out:
                    out.writelines(lines)

    def test_write(self) -> dict:
        path = os.path.join(self.root, ".write-test")
        with open(path, "w") as f:
            f.write("ok")
        os.unlink(path)
        return {"free": shutil.disk_usage(self.root).free}

    def day_files(self, day: date) -> list[dict]:
        files = [f for f in self.index.files() if f["day"] == day]
        return [{k: f[k] for k in ("source", "type", "name", "size")} for f in files]

    def stats(self) -> dict:
        usage = shutil.disk_usage(self.root)
        days, sources = {}, []
        for (stream, source, kind, _), folder in self.index.folders().items():
            sizes, last_at = dict(folder.days), folder.last_at
            for name in folder.open:
                day, _, size, mtime = folder.files[name]
                sizes[day] = sizes.get(day, 0) + size
                last_at = max(last_at, mtime)
            for day, size in sizes.items():
                d = days.setdefault(day, {"size": 0, "firewall": 0, "central": 0})
                d["size"] += size
                d[stream] += size
            if sizes:
                sources.append({"stream": stream, "source": source, "type": kind, "size": sum(sizes.values()),
                                "days": len(sizes), "last_at": last_at, "oldest": min(sizes).isoformat()})
        # Bỏ hôm nay vì chưa đủ ngày.
        today = utcnow().date()
        week = [d["size"] for day, d in days.items() if today - timedelta(days=7) <= day < today]
        per_day = sum(week) / len(week) if week else None
        # Khi đã lưu đủ retention_days, mỗi ngày xoá bằng lượng ghi thêm nên đĩa không tăng nữa.
        growth_days = self.store.state.local_storage.retention_days - len(days)
        forecast = usage.free / per_day if per_day else None
        return {
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": round(disk_percent(self.root), 1),
            "streams": {s: sum(d[s] for d in days.values()) for s in STREAMS},
            "sources": sorted(sources, key=lambda s: (s["stream"], s["source"], s["type"])),
            "oldest": min(days).isoformat() if days else None,
            "newest": max(days).isoformat() if days else None,
            "days_stored": len(days),
            "bytes_per_day": per_day,
            "forecast_days": forecast,
            "enough_for_retention": None if forecast is None else forecast > growth_days,
            "days": [{"day": day.isoformat(), **d} for day, d in sorted(days.items(), reverse=True)],
        }
