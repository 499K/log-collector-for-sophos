"""Báo cáo việc thu và gửi log theo ngày, tuần, tháng. Chỉ dùng số đếm, không đọc nội dung log."""
import asyncio
import csv
import io
import time
from bisect import bisect_right
from collections import defaultdict
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import HTTPException

from alerts import SILENT

HOUR = 3600
SEND_HOUR = 8  # gửi webhook lúc 8 giờ sáng sau khi kỳ kết thúc
CHANGE_PERCENT = 50
MAX_ROWS = 500
SKIP_ACTIONS = ("Đăng nhập", "Đăng xuất")
WRONG_PASSWORD = "Đăng nhập sai mật khẩu"
CENTRAL_CODES = ("central_error", "central_stale")


# ---------- Kỳ báo cáo ----------

def timezone(name: str) -> ZoneInfo:
    try:
        tz = ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise RuntimeError(f"REPORT_TIMEZONE không hợp lệ: {name}") from None
    year = datetime.now().year
    if any(datetime(year, month, 1, tzinfo=tz).utcoffset().total_seconds() % HOUR for month in (1, 7)):
        raise RuntimeError(f"REPORT_TIMEZONE phải lệch tròn giờ so với UTC, vì số liệu được lưu theo giờ: {name}")
    return tz


def bounds(period: str, day: date) -> tuple[date, date]:
    """Ngày đầu, và ngày đầu của kỳ kế tiếp."""
    if period == "day":
        return day, day + timedelta(days=1)
    if period == "week":
        start = day - timedelta(days=day.weekday())
        return start, start + timedelta(days=7)
    start = day.replace(day=1)
    return start, (start + timedelta(days=32)).replace(day=1)


def stamp(day: date, tz: ZoneInfo, hour: int = 0) -> int:
    return int(datetime(day.year, day.month, day.day, hour, tzinfo=tz).timestamp())


def last_finished(period: str, today: date) -> date:
    return bounds(period, bounds(period, today)[0] - timedelta(days=1))[0]


def due(period: str, now: float, tz: ZoneInfo) -> date:
    """Kỳ gần nhất đã tới giờ gửi."""
    today = datetime.fromtimestamp(now, tz).date()
    start = last_finished(period, today)
    return start if now >= stamp(bounds(period, start)[1], tz, SEND_HOUR) else last_finished(period, start)


# ---------- Số liệu ----------

def _total(rows: list[tuple]) -> dict:
    out = defaultdict(lambda: [0, 0, 0])
    for name, _, *values in rows:
        for i, v in enumerate(values):
            out[name][i] += v
    return out


def _split_sink(name: str) -> tuple[str, str]:
    """dest_<id>_<loại log> hoặc dest_<id>. id không có dấu gạch dưới."""
    dest_id, _, stream = name.removeprefix("dest_").partition("_")
    return dest_id, stream


def _destinations(state) -> dict[str, tuple]:
    """Tên sink -> (đích, loại log)."""
    out = {}
    for d in state.destinations:
        if d.type == "aws_s3":
            out |= {f"{d.sink_name}_{s}": (d, s) for s in ("firewall", "central")}
        else:
            out[d.sink_name] = (d, "")
    return out


def _duration(incidents: list[dict], start: float, end: float) -> int:
    return int(sum(min(i["ended"] or end, end) - max(i["started"], start) for i in incidents))


async def build(ctx, period: str, day: date | None = None, with_changes: bool = False) -> dict:
    now = time.time()
    day = day or datetime.fromtimestamp(now, ctx.tz).date()
    try:
        first, after = bounds(period, day)
        before = bounds(period, first - timedelta(days=1))[0]
        start, end, previous = (stamp(d, ctx.tz) for d in (first, after, before))
    except (OverflowError, ValueError):
        raise HTTPException(422, "Ngày không hợp lệ") from None
    if start > now:
        raise HTTPException(422, "Kỳ này chưa bắt đầu")
    try:
        stats = await asyncio.to_thread(ctx.retention.stats)
    except OSError:
        stats = None
    return await asyncio.to_thread(_build, ctx, period, first, after, (start, end, previous), now, stats, with_changes)


def _build(ctx, period, first, after, times, now, stats, with_changes) -> dict:
    (start, end, previous), history, state = times, ctx.history, ctx.store.state
    rows, finished = history.hourly(start, end), now >= end
    total = _total(rows)
    counted_from = history.first_hour() or now
    detailed_from = max(history.get("report_since"), 0)
    until = min(now, end)
    days = max(1, (until - max(start, counted_from)) / 86400)
    # So trung bình mỗi ngày, vì các tháng dài ngắn khác nhau.
    comparable = finished and counted_from <= previous
    old = _total(history.hourly(previous, start)) if comparable else {}
    old_days = (start - previous) / 86400
    incidents = history.incidents(start, until)
    # Cảnh báo đang mở có ended rỗng, và còn được theo dõi tới lúc này.
    of = lambda codes, target: [i for i in incidents if i["code"] in codes and i["target"] == target]

    def source(source_id: str, kind: str, name: str = "", config=None) -> dict:
        key = f"src:{source_id}"
        logs, (raw, _, bad) = total[key][0], total[f"raw:{source_id}"]
        peak = max(((n, hour) for row, hour, n, _, _ in rows if row == key), default=(0, None))
        change, issues, notes = None, [], []
        if comparable and old[key][0]:
            change = round(100 * (logs / ((end - start) / 86400)) / (old[key][0] / old_days) - 100)
            if abs(change) >= CHANGE_PERCENT:
                issues.append(f"Số log {'tăng' if change > 0 else 'giảm'} {abs(change)}% so với kỳ trước")
        silent = of((SILENT,), f"firewall:{source_id}")
        if silent:
            issues.append(f"Im lặng {len(silent)} lần, tổng {human(_duration(silent, start, until))}")
        if bad:
            issues.append(f"{number(bad)} log không parse được")
        failed = of(CENTRAL_CODES, f"central:{source_id}")
        if failed:
            issues.append(f"Lỗi sync {len(failed)} lần, tổng {human(_duration(failed, start, until))}")
        if config and not config.enabled:
            notes.append("Đang tắt")
        elif kind == "firewall" and config and not config.silent_minutes:
            notes.append("Không theo dõi im lặng")
        return {
            "id": source_id, "name": name or source_id, "kind": kind, "logs": logs, "raw_bytes": raw, "file_bytes": total[f"file:{source_id}"][0],
            "logs_per_day": logs / days, "peak_hour": peak[1] if peak[0] else None, "peak_logs": peak[0],
            "change_percent": change, "issues": issues, "notes": notes, "silent": len(silent),
        }

    sources = [source(s.id, "firewall", s.name, s) for s in state.firewall.sources]
    sources += [source(s.id, "central", s.name, s) for s in state.centrals]
    known = {s["id"] for s in sources}
    sources += [
        source(name[4:], "unknown" if name == "src:unknown" else "deleted", "Không rõ nguồn" if name == "src:unknown" else "")
        for name in sorted(total) if name.startswith("src:") and name[4:] not in known and total[name][0]
    ]
    s3, others = _outputs(state, total, rows, history, start, end)
    logs = sum(s["logs"] for s in sources)
    out = {
        "period": period, "start": first.isoformat(), "end": (after - timedelta(days=1)).isoformat(), "timezone": ctx.tz.key,
        "previous": (first - timedelta(days=1)).isoformat(), "next": after.isoformat() if finished else None,
        "finished": finished, "generated_at": now,
        "counted_from": counted_from if counted_from > start + HOUR else None,
        "detailed_from": detailed_from if detailed_from > start + HOUR else None,
        # Kỳ kết thúc trước lúc app bắt đầu ghi thì không được kết luận là tốt hay xấu.
        "counted": counted_from < end, "tracked": detailed_from < end,
        "logs": logs, "raw_bytes": sum(s["raw_bytes"] for s in sources),
        "volume": _volume(rows, period, first, after, ctx.tz, counted_from, now),
        "sources": sources, "blocked": total["blocked"][0], "udp_lost": total["udp_dropped"][1],
        "local": _local(state, total, rows, stats, history, now, logs, detailed_from),
        "s3": s3, "others": others,
        "incidents": sorted(incidents, key=lambda i: -i["started"])[:MAX_ROWS], "incident_count": len(incidents),
        "red": sum(i["level"] == "critical" for i in incidents),
        "uptime": _uptime(total, max(start, detailed_from), until),
    }
    out["summary"] = _summary(out, state)
    if with_changes:
        entries = [a for a in history.audit_between(start, end) if a["action"] not in SKIP_ACTIONS]
        wrong = [a for a in entries if a["action"] == WRONG_PASSWORD]
        changes = [a for a in entries if a["action"] != WRONG_PASSWORD]
        out["changes"], out["change_count"], out["wrong_passwords"] = changes[::-1][:MAX_ROWS], len(changes), len(wrong)
    return out


def _volume(rows, period, first, after, tz, counted_from, now) -> list[tuple[int, int | None]]:
    """Số log mỗi giờ của báo cáo ngày, mỗi ngày của báo cáo tuần và tháng. None là chưa ghi hoặc chưa tới."""
    if period == "day":
        starts = list(range(stamp(first, tz), stamp(after, tz), HOUR))
    else:
        starts = [stamp(first + timedelta(i), tz) for i in range((after - first).days)]
    logs = [0] * len(starts)
    for name, hour, n, _, _ in rows:
        if name.startswith("src:"):
            logs[bisect_right(starts, hour) - 1] += n
    ends = [*starts[1:], stamp(after, tz)]
    return [(at, n if counted_from < end and at <= now else None) for at, end, n in zip(starts, ends, logs)]


def _outputs(state, total, rows, history, start, end) -> tuple[list, list]:
    titles = {d.id: d.title for d in state.destinations}
    gaps = defaultdict(lambda: {"missing": set(), "backfilled": set(), "gone": set()})
    for g in history.gaps():
        if start <= g["hour"] < end:
            gaps[g["dest"], g["stream"]]["missing"].add(g["hour"])
    for dest, stream, hour, result in history.gap_results(start, end):
        row = gaps[dest, stream]
        if hour not in row["missing"]:  # thiếu lại sau khi đã đẩy bù thì vẫn là thiếu
            row["backfilled" if result == "backfilled" else "gone"].add(hour)
            if result != "backfilled":
                row["backfilled"].discard(hour)

    def row(name: str, dest_id: str, stream: str, kind: str, backfill: bool = False) -> dict:
        size, (requests, _, failed) = total[f"bytes:{name}"][0], total[f"req:{name}"]
        found, done = gaps[dest_id, stream] if not backfill else gaps["", ""], requests - failed
        # Log bị bỏ trong giờ không có trong sổ đẩy bù, như lúc Local đang tắt, thì không coi là đã đẩy bù.
        covered = found["missing"] | found["backfilled"] | found["gone"]
        uncovered = sum(lost for n, hour, _, lost, _ in rows if n == name and hour not in covered)
        return {
            "id": dest_id, "name": titles.get(dest_id, dest_id), "stream": stream, "type": kind, "backfill": backfill,
            "logs": total[name][0], "lost": total[name][1], "errors": total[name][2], "bytes": size,
            "requests": requests, "failed": failed, "object_bytes": size / done if done > 0 else None,
            **{f"hours_{k}": len(v) for k, v in found.items()}, "lost_uncovered": uncovered,
            "recovered": bool(total[name][1] and not (uncovered or found["missing"] or found["gone"])),
        }

    known, s3, others = _destinations(state), [], []
    used = {n.removeprefix("bytes:").removeprefix("req:") for n in total if n.startswith(("s3_", "dest_", "bytes:", "req:"))}
    used = {n for n in used if n.startswith(("s3_", "dest_")) and any(any(total[p + n]) for p in ("", "bytes:", "req:"))}
    for name in sorted({*known, *used}):
        dest, stream = known.get(name) or (None, "")
        if dest and dest.missing and name not in used:
            continue  # bản nháp chưa từng gửi gì
        if dest and dest.type == "aws_s3":
            if stream in dest.streams or name in used:
                s3.append(row(name, dest.id, stream, dest.type))
        elif dest:
            others.append(row(name, dest.id, "", dest.type))
        elif name.startswith("s3_"):
            s3.append(row(name, "S3 đã xoá", name[3:], "deleted"))
        else:
            others.append(row(name, *_split_sink(name), "deleted"))
    for name in sorted(total):
        if name.startswith("req:backfill:") and total[name][0]:
            s3.append(row(name.removeprefix("req:"), name.removeprefix("req:backfill:"), "", "aws_s3", backfill=True))
    return s3, others


def _local(state, total, rows, stats, history, now, logs, detailed_from) -> dict:
    cfg = state.local_storage
    sinks = [total[n] for n in ("local_firewall", "local_central")]
    created = sum(v[2] for n, v in total.items() if n.startswith("file:"))
    # Chỉ so các giờ có đủ cả ba số đo.
    full = _total([r for r in rows if r[1] >= detailed_from])
    raw, packed, gzip = (sum(v[0] for n, v in full.items() if n.startswith(p)) for p in ("raw:", "json:local_", "file:"))
    stored = sum(full[n][0] for n in ("local_firewall", "local_central"))
    received = sum(v[0] for n, v in full.items() if n.startswith("src:"))
    out = {
        "enabled": cfg.enabled, "logs": sum(s[0] for s in sinks), "lost": sum(s[1] for s in sinks),
        "files_created": created, "bytes_written": sum(v[0] for n, v in total.items() if n.startswith("file:")),
        "expired_files": total["purged:retention"][2], "expired_bytes": total["purged:retention"][0],
        "early_files": total["purged:early"][2], "early_bytes": total["purged:early"][0],
        "raw_bytes": raw, "json_bytes": packed, "gzip_bytes": gzip,
        "json_ratio": packed / gzip if packed and gzip else None,
        # Có nguồn không lưu ở Local thì hai số không cùng một tập log.
        "raw_ratio": raw / gzip if raw and gzip and abs(stored - received) <= 0.05 * received else None,
        "now": None,
    }
    if stats:
        out["now"] = {
            "used": stats["used"], "free": stats["free"], "percent": stats["percent"],
            "log_bytes": sum(s["size"] for s in stats["sources"]), **_forecast(cfg, stats, history, now),
            "sources": [
                {"stream": s["stream"], "source": s["source"], "size": s["size"], "oldest": s["oldest"],
                 "type": s["type"], "retention_days": cfg.days(s["source"], s["type"])} for s in stats["sources"]
            ],
        }
    return out


def _forecast(cfg, stats, history, now) -> dict:
    """enough: None là chưa đủ dữ liệu. full_at: lúc dự kiến chạm ngưỡng xoá sớm."""
    today = int(now) // 86400 * 86400
    rows = [r for r in history.hourly(today - 8 * 86400, today) if r[0].startswith("file:")]
    if not cfg.enabled or not any(r[1] < today - 7 * 86400 + 12 * HOUR for r in rows):
        return {"per_day": None, "needed": None, "enough": None, "full_at": None}
    sizes = _total([r for r in rows if r[1] >= today - 7 * 86400])
    per_day = sum(v[0] for v in sizes.values()) / 7
    # shortcut: chỉ đo dung lượng theo nguồn nên bỏ qua số ngày riêng của từng loại log Central, đo theo loại khi Central chiếm phần lớn đĩa.
    needed = sum(v[0] / 7 * cfg.days(name[5:]) for name, v in sizes.items())
    logs = sum(s["size"] for s in stats["sources"])
    usable = (stats["used"] + stats["free"]) * cfg.emergency_purge_percent / 100 - (stats["used"] - logs)
    enough = needed <= usable
    return {"per_day": per_day, "needed": needed, "enough": enough,
            "full_at": None if enough or not per_day else now + max(0, usable - logs) / per_day * 86400}


def _uptime(total, start, until) -> dict:
    minutes = (until - start) / 60
    if minutes < 5:
        return {"app": None, "vector": None}
    return {k: min(100, round(100 * total[f"up:{k}"][0] / (minutes - 1), 2)) for k in ("app", "vector")}


# ---------- Kết luận ----------

def number(n: float) -> str:
    return f"{round(n):,}".replace(",", ".")


def human(seconds: float) -> str:
    minutes = int(seconds // 60)
    days, hours, minutes = minutes // 1440, minutes // 60 % 24, minutes % 60
    return f"{days} ngày {hours} giờ" if days else f"{hours} giờ {minutes} phút" if hours else f"{minutes} phút"


def _summary(r: dict, state) -> list[dict]:
    out = []

    def add(level: str, text: str, n: int = 1) -> None:
        """n: số việc của dòng này, để trang báo cáo cộng lại."""
        out.append({"level": level, "text": text, "n": n})

    if not r["counted"]:
        add("warn", "App chưa ghi số liệu trong kỳ này, nên chưa có kết luận.")
        return out
    if not r["logs"]:
        add("bad", "Không nhận được log nào trong kỳ.")
    lost = sum(s["lost"] for s in r["s3"])
    missing, gone, done = (sum(s[f"hours_{k}"] for s in r["s3"]) for k in ("missing", "gone", "backfilled"))
    uncovered = sum(s["lost_uncovered"] for s in r["s3"])
    if not any(d.type == "aws_s3" and not d.missing for d in state.destinations) and not r["s3"]:
        add("warn", "Chưa có đích S3.")
    elif missing or gone:
        parts = [f"còn {missing} giờ chưa đẩy bù"] * bool(missing) + [f"{gone} giờ không đẩy bù được"] * bool(gone)
        add("bad", f"S3 thiếu log: đã bỏ {number(lost)} log, {', '.join(parts)}.")
    elif uncovered and done:
        add("bad", f"S3 thiếu log: đã đẩy bù {done} giờ, còn {number(uncovered)} log chưa xác nhận được là đã đẩy bù.")
    elif uncovered:
        add("bad", f"S3 thiếu {number(uncovered)} log và không có bản Local để đẩy bù.")
    elif done:
        add("ok", f"S3 từng thiếu log trong {done} giờ, đã đẩy bù từ Local.")
    else:
        add("ok", "S3 không bỏ log nào.")
    others = [s for s in r["others"] if s["lost"]]
    if others:
        names = ", ".join(dict.fromkeys(s["name"] for s in others))
        add("bad", f"Đích khác bỏ {number(sum(s['lost'] for s in others))} log: {names}.")
    if r["local"]["lost"]:
        add("bad", f"Local Storage bỏ {number(r['local']['lost'])} log.")
    if r["local"]["early_files"]:
        add("bad", f"Đã xoá sớm {number(r['local']['early_files'])} file log Local vì thiếu chỗ.")
    if r["udp_lost"]:
        add("bad", f"Mất {number(r['udp_lost'])} log UDP vì log đến dồn dập, không rõ của Firewall nào.")
    if not r["tracked"]:
        add("warn", "App chưa ghi sự cố trong kỳ này.")
        return out
    # Firewall im lặng cũng là sự cố nghiêm trọng, nên trừ ra để không đếm hai lần.
    silent = [s for s in r["sources"] if s["silent"]]
    times = sum(s["silent"] for s in silent)
    red = r["red"] - times
    if silent:
        add("bad", f"Firewall từng im lặng{f' {times} lần' if times > 1 else ''}: {', '.join(s['name'] for s in silent)}.", times)
    else:
        add("ok", "Không có Firewall nào im lặng quá ngưỡng.")
    other = " khác" if silent else ""
    if red:
        add("bad", f"{red} sự cố nghiêm trọng{other}.", red)
    else:
        add("ok", f"Không có sự cố nghiêm trọng{other}.")
    return out


TITLES = {"day": "ngày", "week": "tuần", "month": "tháng"}


def digest(r: dict) -> tuple[str, str, dict]:
    """(mức độ, chữ, số liệu) để gửi webhook."""
    level = "critical" if any(s["level"] == "bad" for s in r["summary"]) else "info"
    span = r["start"] if r["period"] == "day" else f"{r['start']} đến {r['end']}"
    lines = [f"Báo cáo {TITLES[r['period']]} {span}: nhận {number(r['logs'])} log.", *(s["text"] for s in r["summary"])]
    return level, "\n".join(lines), {
        "period": r["period"], "start": r["start"], "end": r["end"], "timezone": r["timezone"], "logs": r["logs"], "raw_bytes": r["raw_bytes"],
        "s3_bytes": sum(s["bytes"] for s in r["s3"]), "s3_requests": sum(s["requests"] for s in r["s3"]),
        "s3_lost": sum(s["lost"] for s in r["s3"]), "s3_hours_missing": sum(s["hours_missing"] + s["hours_gone"] for s in r["s3"]),
        "silent_firewalls": [s["id"] for s in r["sources"] if s["silent"]], "critical_incidents": r["red"],
    }


# ---------- CSV ----------

COLUMNS = ("Loại", "ID", "Tên", "Loại log", "Số log", "Dung lượng gốc (byte)", "File Local (byte)", "Log không parse được",
           "Đã gửi (byte)", "Log bị bỏ", "Request", "Request lỗi")


def _cell(value):
    """Excel chạy công thức trong ô bắt đầu bằng các ký tự này."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


async def csv_file(ctx, period: str, day: date | None) -> tuple[str, str]:
    r = await build(ctx, period, day)
    return f"bao-cao-{period}-{r['start']}.csv", await asyncio.to_thread(_csv, ctx, r)


def _csv(ctx, r: dict) -> str:
    first, last = date.fromisoformat(r["start"]), date.fromisoformat(r["end"])
    rows = ctx.history.hourly(stamp(first, ctx.tz), stamp(last + timedelta(days=1), ctx.tz))
    days = defaultdict(list)
    for row in rows:
        days[datetime.fromtimestamp(row[1], ctx.tz).date()].append(row)
    out = io.StringIO()
    table = csv.writer(out)
    table.writerow([f"Ngày ({ctx.tz.key})", *COLUMNS])
    kinds = {"firewall": "Firewall", "central": "Central", "unknown": "Không rõ", "deleted": "Đã xoá"}
    streams = {"": "", "firewall": "Firewall", "central": "Central"}
    detailed = ctx.history.get("report_since")
    sinks = {(d.id, s): name for name, (d, s) in _destinations(ctx.store.state).items()}
    for day in sorted(days):
        total, since = _total(days[day]), stamp(day + timedelta(days=1), ctx.tz) > detailed
        new = lambda value: value if since else ""  # trước khi có báo cáo, app chưa ghi các số này
        for s in r["sources"]:
            raw = total[f"raw:{s['id']}"]
            table.writerow(map(_cell, (day, kinds[s["kind"]], s["id"], s["name"], "", total[f"src:{s['id']}"][0], new(raw[0]),
                                       total[f"file:{s['id']}"][0], new(raw[2]), "", "", "", "")))
        for d in [*r["s3"], *r["others"]]:
            if d["backfill"]:
                name = f"backfill:{d['id']}"
            elif d["type"] == "deleted":
                name = f"s3_{d['stream']}" if d["id"] == "S3 đã xoá" else f"dest_{d['id']}" + (f"_{d['stream']}" if d["stream"] else "")
            else:
                name = sinks[d["id"], d["stream"]]
            requests = total[f"req:{name}"]
            table.writerow(map(_cell, (day, "Đẩy bù S3" if d["backfill"] else "Đích", d["id"], d["name"], streams[d["stream"]],
                                       total[name][0], "", "", "", new(total[f"bytes:{name}"][0]), total[name][1], new(requests[0]), new(requests[2]))))
    return out.getvalue()
