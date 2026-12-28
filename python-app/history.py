"""SQLite trong app-data: những gì cần giữ qua lần khởi động lại nhưng không phải cấu hình."""
import asyncio
import json
import logging
import os
import sqlite3
import threading
import time

log = logging.getLogger("history")
audit_logger = logging.getLogger("audit")

SCHEMA = """
CREATE TABLE IF NOT EXISTS gaps (
  dest TEXT, stream TEXT, hour INTEGER, lost INTEGER NOT NULL, PRIMARY KEY (dest, stream, hour)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS counts (
  name TEXT, minute INTEGER, count INTEGER NOT NULL, lost INTEGER NOT NULL, errors INTEGER NOT NULL,
  PRIMARY KEY (name, minute)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS counts_minute ON counts (minute);
CREATE TABLE IF NOT EXISTS gauges (name TEXT, minute INTEGER, value REAL NOT NULL, PRIMARY KEY (name, minute)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS gauges_minute ON gauges (minute);
CREATE TABLE IF NOT EXISTS audit (at REAL, username TEXT, ip TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS hourly (
  name TEXT, hour INTEGER, count INTEGER NOT NULL, lost INTEGER NOT NULL, errors INTEGER NOT NULL, PRIMARY KEY (name, hour)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hourly_hour ON hourly (hour);
CREATE TABLE IF NOT EXISTS incidents (
  code TEXT, target TEXT, started INTEGER, ended INTEGER, level TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY (code, target, started)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS gap_log (
  dest TEXT, stream TEXT, hour INTEGER, result TEXT, at INTEGER, PRIMARY KEY (dest, stream, hour, at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
"""
HOUR = 3600
KEEP_SECS = 30 * 86400
LONG_KEEP_SECS = 400 * 86400  # đủ để so với cùng tháng năm trước
# Các tên chỉ ghi theo giờ, để báo cáo. count là byte (up: là phút, req: là request), errors là số file, request lỗi hoặc log không parse được.
HOURLY_ONLY = ("raw:", "json:", "bytes:", "req:", "purged:", "up:")
ADD = " ON CONFLICT DO UPDATE SET count = count + excluded.count, lost = lost + excluded.lost, errors = errors + excluded.errors"
# Khi Restore: số nào cũng chỉ tăng, nên bản lớn hơn là bản đủ hơn.
KEEP_MAX = " ON CONFLICT DO UPDATE SET count = max(count, excluded.count), lost = max(lost, excluded.lost), errors = max(errors, excluded.errors)"
# khoảng thời gian -> (độ dài, mỗi cột bao nhiêu giây)
RANGES = {"24h": (86400, 900), "7d": (7 * 86400, 2 * HOUR), "30d": (KEEP_SECS, 6 * HOUR)}


class History:
    """Mỗi lệnh là một transaction ngắn, có lock để gọi được từ thread khác."""

    def __init__(self, path: str):
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.write_error = None  # lỗi của lần ghi gần nhất, ví dụ đĩa đầy
        self._gap_backlog = []
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        if self.get("report_since") is None:  # lần đầu có báo cáo: gộp số liệu phút đang có
            self.fold_counts()
            self.set("report_since", time.time())

    def run(self, sql: str, args=(), many: bool = False) -> list[tuple]:
        if sql.startswith("SELECT"):
            with self.lock:
                return self.db.execute(sql, args).fetchall()
        self.run_all([(sql, args if many else [args])])
        return []

    def run_all(self, statements: list[tuple[str, list]]) -> None:
        """Các lệnh ghi trong cùng một transaction."""
        try:
            with self.lock, self.db:
                for sql, rows in statements:
                    self.db.executemany(sql, rows)
        except sqlite3.Error as e:
            self.write_error = str(e)
            raise
        self.write_error = None

    def close(self) -> None:
        self.db.close()

    # ---------- Giá trị lẻ ----------

    def get(self, key: str, default=None):
        rows = self.run("SELECT value FROM kv WHERE key = ?", (key,))
        return json.loads(rows[0][0]) if rows else default

    def set(self, key: str, value) -> None:
        self.run("INSERT OR REPLACE INTO kv VALUES (?, ?)", (key, json.dumps(value, ensure_ascii=False)))

    # ---------- Số log theo thời gian ----------

    async def run_forever(self, monitor, host) -> None:
        while True:
            # Ghi ngay sau khi sang phút mới, để log cuối giờ nằm đúng giờ của nó.
            await asyncio.sleep(60.5 - time.time() % 60)
            monitor.add("up:app", 1)
            monitor.add("up:vector", int(monitor.healthy))
            try:
                self._flush_gaps()
                taken = monitor.take()
                try:
                    await asyncio.to_thread(self.record, *taken, time.time() - 30)
                except sqlite3.Error:
                    monitor.give_back(taken[0])
                    raise
                await asyncio.to_thread(self.record_host, host.average(1, 60), host.average(2, 60))
            except sqlite3.Error:  # đĩa đầy: số liệu đã trả lại tally nên lần sau ghi tiếp
                log.exception("Không ghi được lịch sử metrics")

    def record(self, tally: dict, counted: dict, last_seen: dict, now: float | None = None) -> None:
        minute = int(now or time.time()) // 60 * 60
        # Hai lệnh phải cùng thành công hoặc cùng thất bại, nếu không một phần log bị đếm hai lần.
        self.run_all([
            ("INSERT INTO counts VALUES (?, ?, ?, ?, ?)" + ADD,
             [(name, minute, *row) for name, row in tally.items() if not name.startswith(HOURLY_ONLY)]),
            ("INSERT INTO hourly VALUES (?, ?, ?, ?, ?)" + ADD, [(name, minute // HOUR * HOUR, *row) for name, row in tally.items()]),
            ("INSERT OR REPLACE INTO kv VALUES (?, ?)", [("counted", json.dumps(counted)), ("last_seen", json.dumps(last_seen))]),
        ])
        self.run("DELETE FROM counts WHERE minute < ?", (minute - KEEP_SECS,))
        old = (minute - LONG_KEEP_SECS,)
        self.run("DELETE FROM hourly WHERE hour < ?", old)
        self.run("DELETE FROM gap_log WHERE hour < ?", old)
        self.run("DELETE FROM incidents WHERE ended < ?", old)
        self.run("DELETE FROM audit WHERE at < ?", old)

    def record_host(self, cpu: float | None, memory: float | None) -> None:
        minute = int(time.time()) // 60 * 60
        values = [("host:cpu", cpu), ("host:memory", memory)]
        self.run("INSERT OR REPLACE INTO gauges VALUES (?, ?, ?)", [(n, minute, v) for n, v in values if v is not None], many=True)
        self.run("DELETE FROM gauges WHERE minute < ?", (minute - KEEP_SECS,))

    def series(self, pattern: str, span: str) -> dict:
        """Cột theo thời gian của các tên khớp pattern. Cột không có log vẫn trả về, với giá trị 0.

        host:cpu và host:memory là phần trăm trung bình, cột không có số liệu là null.
        """
        length, step = RANGES[span]
        end = int(time.time()) // step * step
        start = end - length + step
        if pattern.startswith("host:"):
            found = dict(self.run(
                "SELECT minute / ? * ?, ROUND(AVG(value), 1) FROM gauges WHERE name = ? AND minute >= ? GROUP BY 1", (step, step, pattern, start),
            ))
            return {"step": step, "points": [[t, found.get(t), 0, 0] for t in range(start, end + step, step)]}
        rows = self.run(
            "SELECT minute / ? * ?, SUM(count), SUM(lost), SUM(errors) FROM counts WHERE name GLOB ? AND minute >= ? GROUP BY 1",
            (step, step, pattern, start),
        )
        found = {t: values for t, *values in rows}
        return {"step": step, "points": [[t, *found.get(t, (0, 0, 0))] for t in range(start, end + step, step)]}

    def totals(self, span: str) -> dict:
        rows = self.run(
            "SELECT name, SUM(count), SUM(lost), SUM(errors) FROM counts WHERE minute >= ? GROUP BY name",
            (int(time.time()) - RANGES[span][0],),
        )
        return {name: {"count": c, "lost": lost, "errors": e} for name, c, lost, e in rows}

    # ---------- Báo cáo ----------

    def fold_counts(self) -> None:
        self.run(
            "INSERT INTO hourly SELECT name, minute / 3600 * 3600, SUM(count), SUM(lost), SUM(errors) FROM counts WHERE true GROUP BY 1, 2" + KEEP_MAX,
        )

    def set_hourly(self, rows: list[tuple]) -> None:
        """Số đo tại một thời điểm, như dung lượng file và ổ đĩa: ghi đè chứ không cộng."""
        try:
            self.run("INSERT OR REPLACE INTO hourly VALUES (?, ?, ?, ?, ?)", rows, many=True)
        except sqlite3.Error as e:  # lần dọn sau đo lại, và không được làm dừng việc dọn log
            log.warning("Chưa lưu được số liệu báo cáo: %s", e)

    def hourly(self, start: float, end: float) -> list[tuple]:
        return self.run("SELECT name, hour, count, lost, errors FROM hourly WHERE hour >= ? AND hour < ?", (start, end))

    def first_hour(self) -> int | None:
        """Giờ đầu tiên có số log. Không tính file:, vì file có thể có từ trước khi app đếm log."""
        return self.run("SELECT MIN(hour) FROM hourly WHERE name GLOB 'src:*' OR name GLOB 'up:*'")[0][0]

    def incidents(self, start: float, end: float) -> list[dict]:
        rows = self.run(
            "SELECT code, target, started, ended, level, text FROM incidents WHERE started < ? AND (ended IS NULL OR ended > ?) ORDER BY started",
            (end, start),
        )
        return [dict(zip(("code", "target", "started", "ended", "level", "text"), r)) for r in rows]

    def gap_results(self, start: float, end: float) -> list[tuple]:
        """(đích, loại log, giờ, kết quả) của những giờ thiếu đã xử lý xong."""
        return self.run("SELECT dest, stream, hour, result FROM gap_log WHERE hour >= ? AND hour < ? ORDER BY at", (start, end))

    def audit_between(self, start: float, end: float) -> list[dict]:
        rows = self.run("SELECT at, username, ip, action, detail FROM audit WHERE at >= ? AND at < ? ORDER BY at", (start, end))
        return [dict(zip(("at", "username", "ip", "action", "detail"), r)) for r in rows]

    def export(self) -> dict:
        """Mỗi tên một chuỗi số: hàng triệu dòng ở dạng list làm app vượt giới hạn RAM."""
        packed = {
            table: dict(self.run(f"SELECT name, group_concat({at} || ',' || count || ',' || lost || ',' || errors, ';') FROM {table} GROUP BY name"))
            for table, at in (("counts", "minute"), ("hourly", "hour"))
        }
        rows = {t: [list(r) for r in self.run(f"SELECT * FROM {t}")] for t in ("incidents", "gap_log")}
        return {**packed, **rows, "report_since": self.get("report_since")}

    def load(self, content: dict) -> None:
        """File backup của bản cũ chỉ có counts, ở dạng list."""
        def rows(table):
            if isinstance(table, list):
                return table
            return ((name, *map(int, row.split(","))) for name, text in table.items() for row in text.split(";"))

        self.run_all([
            ("INSERT INTO counts VALUES (?, ?, ?, ?, ?)" + KEEP_MAX, rows(content["counts"])),
            ("INSERT INTO hourly VALUES (?, ?, ?, ?, ?)" + KEEP_MAX, rows(content.get("hourly", []))),
            # Sự cố đang mở lúc backup: không biết hết lúc nào, chỉ biết còn tới lúc đó.
            ("INSERT OR IGNORE INTO incidents VALUES (?, ?, ?, ?, ?, ?)",
             [[c, t, s, e or int(content["created_at"]), *rest] for c, t, s, e, *rest in content.get("incidents", [])]),
            ("INSERT OR IGNORE INTO gap_log VALUES (?, ?, ?, ?, ?)", content.get("gap_log", [])),
        ])
        self.fold_counts()
        if since := content.get("report_since"):
            self.set("report_since", min(since, self.get("report_since")))

    # ---------- Nhật ký ----------

    def audit(self, username: str, ip: str, action: str, detail: str = "") -> None:
        audit_logger.info("%s từ %s: %s %s", username or "-", ip, action, detail)
        try:
            self.run("INSERT INTO audit VALUES (?, ?, ?, ?, ?)", (time.time(), username, ip, action, detail))
        except sqlite3.Error:  # việc đã làm xong rồi, và đĩa đầy vẫn phải đăng nhập được để xử lý
            log.exception("Không ghi được nhật ký: %s %s %s", username, action, detail)

    def audit_log(self, limit: int = 200) -> list[dict]:
        rows = self.run("SELECT at, username, ip, action, detail FROM audit ORDER BY at DESC LIMIT ?", (limit,))
        return [dict(zip(("at", "username", "ip", "action", "detail"), r)) for r in rows]

    # ---------- Giờ mà S3 bị thiếu log ----------

    def add_gap(self, dest: str, stream: str, lost: int, now: float | None = None, late: int = 60) -> None:
        now = now or time.time()
        # Log bị bỏ được nhận ra muộn vài chục giây, nên có thể thuộc giờ trước.
        self._gap_backlog += [(dest, stream, hour, lost) for hour in range(int(now - late) // HOUR * HOUR, int(now) + 1, HOUR)]
        try:
            self._flush_gaps()
        except sqlite3.Error as e:  # giữ trong RAM, run_forever ghi lại
            log.warning("Chưa lưu được giờ S3 thiếu log: %s", e)

    def _flush_gaps(self) -> None:
        if self._gap_backlog:
            self.run(
                "INSERT INTO gaps VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET lost = lost + excluded.lost", self._gap_backlog, many=True,
            )
            self._gap_backlog = []

    def gaps(self, dest: str | None = None) -> list[dict]:
        rows = self.run("SELECT dest, stream, hour, lost FROM gaps ORDER BY hour")
        return [
            {"dest": d, "stream": s, "hour": h, "lost": n} for d, s, h, n in rows if dest in (None, d)
        ]

    def clear_gap(self, dest: str, stream: str, hour: int, result: str) -> None:
        """result: backfilled, no_file (không còn file Local) hoặc dest_deleted."""
        self.run_all([
            ("DELETE FROM gaps WHERE dest = ? AND stream = ? AND hour = ?", [(dest, stream, hour)]),
            ("INSERT OR REPLACE INTO gap_log VALUES (?, ?, ?, ?, ?)", [(dest, stream, hour, result, int(time.time()))]),
        ])
