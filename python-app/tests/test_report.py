import asyncio
import csv
import io
import time
from datetime import date, datetime, timedelta
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import httpx
import pytest

import report
from history import History
from metrics import VectorMonitor, parse
from notify import Notifier

VN = ZoneInfo("Asia/Ho_Chi_Minh")
HOOK = {"enabled": True, "url": "https://hook.example/x"}
FW = {"sources": [{"id": "hn", "name": "=Hà Nội", "ips": ["10.0.0.1"], "silent_minutes": 15}]}


def at(text: str) -> float:
    return datetime.fromisoformat(text).replace(tzinfo=VN).timestamp()


@pytest.fixture
def clock(monkeypatch):
    """Đặt đồng hồ của báo cáo."""
    def set_(text):
        monkeypatch.setattr(report, "time", SimpleNamespace(time=lambda: at(text)))
    return set_


def put(ctx, name, when, count=0, lost=0, errors=0):
    ctx.history.run("INSERT INTO hourly VALUES (?, ?, ?, ?, ?)", (name, int(at(when)) // 3600 * 3600, count, lost, errors))


def get(client, period="day", day="", **kwargs):
    r = client.get("/api/report", params={"period": period, **({"date": day} if day else {})}, **kwargs)
    assert r.status_code == 200, r.text
    return r.json()


def test_periods():
    assert report.bounds("week", date(2026, 12, 27)) == (date(2026, 12, 21), date(2026, 12, 28))
    assert report.bounds("month", date(2026, 12, 31)) == (date(2026, 12, 1), date(2027, 1, 1))
    assert report.last_finished("month", date(2027, 1, 1)) == date(2026, 12, 1)
    assert report.due("day", at("2026-12-25T07:59"), VN) == date(2026, 12, 23)
    assert report.due("day", at("2026-12-25T08:00"), VN) == date(2026, 12, 24)
    assert report.due("week", at("2026-12-28T07:00"), VN) == date(2026, 12, 14)
    for bad in ("Asia/Kolkata", "Khong/Co", "../etc"):
        with pytest.raises(RuntimeError):
            report.timezone(bad)


def test_days_follow_local_midnight(admin, clock):
    admin.put("/api/firewall", json=FW)
    put(admin.ctx, "src:hn", "2026-12-23T23:00", 10)
    put(admin.ctx, "src:hn", "2026-12-24T00:00", 5)
    put(admin.ctx, "src:hn", "2026-12-24T23:00", 7)
    put(admin.ctx, "src:hn", "2026-12-25T00:00", 1)
    clock("2026-12-25T09:00")
    assert [get(admin, day=d)["logs"] for d in ("2026-12-23", "2026-12-24", "2026-12-25")] == [10, 12, 1]
    r = get(admin)
    assert (r["start"], r["finished"], r["next"]) == ("2026-12-25", False, None), "mặc định là kỳ hiện tại"
    r = get(admin, day="2026-12-24")
    assert (r["start"], r["finished"], r["next"]) == ("2026-12-24", True, "2026-12-25")
    assert r["sources"][0]["peak_hour"] == at("2026-12-24T23:00")
    assert get(admin, day="2026-12-25")["next"] is None
    assert admin.get("/api/report?date=2026-12-26").status_code == 422
    assert admin.get("/api/report?date=0001-01-01").status_code == 422


def test_volume_marks_hours_without_data(admin, clock):
    put(admin.ctx, "src:hn", "2026-12-24T05:00", 5)
    put(admin.ctx, "src:dn", "2026-12-24T05:00", 2)
    put(admin.ctx, "local_firewall", "2026-12-24T05:00", 7)
    put(admin.ctx, "src:hn", "2026-12-25T00:00", 1)
    clock("2026-12-25T09:30")
    assert [n for _, n in get(admin, day="2026-12-24")["volume"]] == [None] * 5 + [7] + [0] * 18
    assert [n for _, n in get(admin)["volume"]] == [1] + [0] * 9 + [None] * 14, "giờ chưa tới thì chưa có số liệu"
    week = get(admin, "week")["volume"]
    assert [n for _, n in week] == [None, None, None, 7, 1, None, None] and week[3][0] == at("2026-12-24T00:00")


def test_period_before_data_has_no_verdict(admin, clock):
    clock("2026-12-25T09:00")
    admin.ctx.history.set("report_since", at("2026-12-25T08:00"))
    put(admin.ctx, "src:hn", "2026-12-24T10:00", 5)
    assert [s["level"] for s in get(admin, day="2026-12-23")["summary"]] == ["warn"]
    texts = [s["text"] for s in get(admin, day="2026-12-24")["summary"]]  # có số log cũ, chưa có sự cố
    assert "App chưa ghi sự cố trong kỳ này." in texts and not any("im lặng" in t for t in texts)


def test_months_are_compared_per_day(admin, clock):
    admin.put("/api/firewall", json=FW)
    put(admin.ctx, "up:app", "2026-11-01T00:00", 60)
    for month, days, logs in ((11, 30, 100), (12, 31, 40)):
        for d in range(1, days + 1):
            put(admin.ctx, "src:hn", f"2026-{month}-{d:02}T12:00", logs)
    clock("2027-01-02T09:00")
    r = get(admin, "month", "2026-12-31")
    assert r["logs"] == 31 * 40 and r["sources"][0]["change_percent"] == -60
    assert any("giảm 60%" in i for i in r["sources"][0]["issues"])
    clock("2026-12-31T09:00")
    assert get(admin, "month", "2026-12-31")["sources"][0]["change_percent"] is None, "kỳ chưa kết thúc thì không so"
    assert get(admin, "month", "2026-11-05")["sources"][0]["change_percent"] is None, "không có số liệu tháng 10"


def test_s3_shortage_is_explained(admin, clock, monkeypatch):
    admin.ctx.history.set("report_since", 1)
    put(admin.ctx, "up:app", "2026-12-24T00:00", 60)
    import destinations
    async def ok(_):
        return {"status": "ok", "message": ""}
    monkeypatch.setattr(destinations, "test", ok)
    admin.put("/api/local-storage", json={"enabled": True})
    admin.post("/api/destinations", json={"id": "kho", "type": "aws_s3", "role": "primary", "settings": {
        "bucket": "my-logs", "access_key_id": "x", "secret_access_key": "y"}})
    put(admin.ctx, "s3_firewall", "2026-12-24T05:00", 90, 10)
    put(admin.ctx, "bytes:s3_firewall", "2026-12-24T05:00", 3000)
    put(admin.ctx, "req:s3_firewall", "2026-12-24T05:00", 9, 0, 6)
    hours = [int(at(f"2026-12-24T0{h}:00")) for h in (3, 4, 5)]
    for h in hours:
        admin.ctx.history.add_gap("kho", "firewall", 5, now=h + 1800)
    admin.ctx.history.clear_gap("kho", "firewall", hours[0], "backfilled")
    admin.ctx.history.clear_gap("kho", "firewall", hours[1], "no_file")
    clock("2026-12-25T09:00")
    r = get(admin, day="2026-12-24")
    row = next(s for s in r["s3"] if s["stream"] == "firewall")
    assert (row["lost"], row["requests"], row["failed"], row["object_bytes"]) == (10, 9, 6, 1000)
    assert (row["hours_missing"], row["hours_backfilled"], row["hours_gone"]) == (1, 1, 1)
    text = " ".join(s["text"] for s in r["summary"])
    assert "đã bỏ 10 log, còn 1 giờ chưa đẩy bù, 1 giờ không đẩy bù được" in text and not row["recovered"]
    admin.delete("/api/destinations/kho")
    results = admin.ctx.history.gap_results(0, 1e10)
    assert [x[3] for x in results if x[2] == hours[2]] == ["dest_deleted"]


def test_backfilled_loss_is_good_only_when_complete(admin, clock):
    ctx, day = admin.ctx, "2026-12-24"
    ctx.history.set("report_since", 1)
    put(ctx, "up:app", f"{day}T00:00", 60)
    put(ctx, "src:hn", f"{day}T05:00", 100)
    admin.post("/api/destinations", json={"id": "kho", "type": "aws_s3", "enabled": False, "settings": {
        "bucket": "my-logs", "access_key_id": "x", "secret_access_key": "y"}})
    admin.post("/api/destinations", json={"id": "siem", "type": "splunk_hec", "enabled": False, "settings": {"endpoint": "https://siem.test:8088", "token": "x"}})
    sinks = {(d.id): name for name, (d, s) in report._destinations(ctx.store.state).items() if s in ("", "firewall")}
    clock("2026-12-25T09:00")

    def check():
        r = get(admin, day=day)
        row = next(s for s in r["s3"] if s["stream"] == "firewall")
        return row["recovered"], [s["text"] for s in r["summary"] if s["level"] == "bad"]

    for h in (3, 4):
        put(ctx, sinks["kho"], f"{day}T0{h}:00", 90, 5)
        ctx.history.add_gap("kho", "firewall", 5, now=at(f"{day}T0{h}:30"))
    hours = [int(at(f"{day}T0{h}:00")) for h in (3, 4)]
    ctx.history.clear_gap("kho", "firewall", hours[0], "backfilled")
    recovered, bad = check()
    assert not recovered and "còn 1 giờ chưa đẩy bù" in bad[0], "mới đẩy bù một phần"
    ctx.history.clear_gap("kho", "firewall", hours[1], "backfilled")
    assert check() == (True, [])
    put(ctx, sinks["siem"], f"{day}T03:00", 90, 7)
    recovered, bad = check()
    assert recovered and len(bad) == 1 and "Đích khác bỏ 7 log" in bad[0]
    put(ctx, sinks["kho"], f"{day}T08:00", 90, 6)  # Local đang tắt nên không có trong sổ đẩy bù
    recovered, bad = check()
    assert not recovered and "còn 6 log chưa xác nhận được là đã đẩy bù" in bad[0]


def test_changes_are_only_for_admins(admin, clock):
    admin.post("/api/users", json={"username": "xem", "password": "viewer-password", "role": "viewer"})
    today = datetime.now(VN).date().isoformat()
    mine = get(admin, day=today)
    assert [c["action"] for c in mine["changes"]][0] == "Thêm user" and mine["wrong_passwords"] == 0
    admin.post("/api/login", json={"username": "xem", "password": "viewer-password"})
    theirs = get(admin, day=today)
    assert not {"changes", "change_count", "wrong_passwords"} & theirs.keys()


def test_csv_opens_in_excel(admin, clock):
    admin.put("/api/firewall", json=FW)
    put(admin.ctx, "src:hn", "2026-12-24T23:00", 7)
    put(admin.ctx, "raw:hn", "2026-12-24T23:00", 700, 0, 2)
    admin.ctx.history.set("report_since", at("2026-12-01T00:00"))
    clock("2026-12-25T09:00")
    r = admin.get("/api/report.csv?period=week&date=2026-12-24")
    assert r.content.startswith(b"\xef\xbb\xbf") and "bao-cao-week-2026-12-21.csv" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0][0] == "Ngày (Asia/Ho_Chi_Minh)" and all(len(row) == len(rows[0]) for row in rows)
    assert rows[1][:9] == ["2026-12-24", "Firewall", "hn", "'=Hà Nội", "", "7", "700", "0", "2"]


def silent(since):
    return {"code": "firewall_silent", "level": "critical", "text": "im", "target": "firewall:hn", "since": since}


def test_one_silence_is_one_incident_even_across_restarts(admin, clock):
    admin.ctx.history.set("report_since", 1)
    put(admin.ctx, "up:app", "2026-12-24T00:00", 60)
    admin.put("/api/firewall", json=FW)
    ctx, t = admin.ctx, at("2026-12-24T10:00")
    ctx.monitor.last_seen["hn"] = t
    n = Notifier(ctx)
    for minute in (15, 16, 17):
        n.track([silent(t)], t + minute * 60)
    n = Notifier(ctx)  # app chạy lại: chưa đủ thời gian để kết luận là im lặng
    for minute in (20, 25, 30):
        n.track([], t + minute * 60)
    n.track([silent(t)], t + 40 * 60)
    ctx.monitor.last_seen["hn"] = t + 45 * 60
    for minute in (45, 46, 47):
        n.track([], t + minute * 60)
    assert not n.queue, "webhook đang tắt"
    clock("2026-12-25T09:00")
    r = get(admin, day="2026-12-24")
    assert [(i["started"], i["ended"]) for i in r["incidents"]] == [(t, t + 45 * 60)]
    assert r["sources"][0]["issues"] == ["Im lặng 1 lần, tổng 45 phút"] and r["red"] == 1
    put(ctx, "src:hn", "2026-12-24T09:00", 100)
    issues = lambda: [(s["n"], s["text"]) for s in get(admin, day="2026-12-24")["summary"] if s["level"] == "bad"]
    assert issues() == [(1, "Firewall từng im lặng: =Hà Nội.")]
    ctx.history.run("INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?)", ("vector_down", "vector", t, t + 600, "critical", "Vector dừng"))
    assert issues() == [(1, "Firewall từng im lặng: =Hà Nội."), (1, "1 sự cố nghiêm trọng khác.")]


def test_incident_is_kept_until_the_disk_has_room(admin):
    n, t = Notifier(admin.ctx), 1_000_000.0
    admin.ctx.history.run("CREATE TRIGGER full BEFORE INSERT ON incidents BEGIN SELECT RAISE(ABORT, 'full'); END")
    alert = {"code": "x", "level": "critical", "text": "x", "target": "vector"}
    n.track([alert], t)
    n.track([alert], t + 60)
    admin.ctx.history.run("DROP TRIGGER full")
    n.track([alert], t + 75)
    n.track([], t + 140)
    assert [(i["started"], i["ended"]) for i in admin.ctx.history.incidents(0, 1e10)] == [(t, t + 75)]


def test_report_is_sent_once_and_only_marked_when_delivered(admin, monkeypatch):
    admin.put("/api/webhook", json={**HOOK, "report": "day"})
    n, status, got = Notifier(admin.ctx), [500], []
    import json
    import notify

    def handler(request):
        got.append(json.loads(request.content))
        return httpx.Response(status[0])

    def tick(text):
        monkeypatch.setattr(notify, "time", SimpleNamespace(time=lambda: at(text)))
        monkeypatch.setattr(report, "time", notify.time)

        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                await n.queue_report()
                await n.flush(client)
        asyncio.run(go())

    tick("2026-12-24T12:00")
    tick("2026-12-25T07:59")
    assert not got, "vừa bật thì đợi kỳ kế tiếp"
    tick("2026-12-25T10:00")
    assert admin.ctx.history.get("report_sent") == "day:2026-12-23", "máy nhận lỗi thì chưa coi là đã gửi"
    status[0] = 200
    tick("2026-12-25T11:00")
    tick("2026-12-25T12:00")
    assert len(got) == 2 and "key" not in got[1]
    assert got[1]["event"] == "report" and got[1]["report"]["start"] == "2026-12-24" and "Báo cáo ngày" in got[1]["text"]
    assert admin.ctx.history.get("report_sent") == "day:2026-12-24"


def sample(size, sent, uptime=1000):
    return f'''vector_uptime_seconds {uptime}
vector_component_sent_bytes_total{{component_id="s3_firewall_r1",protocol="https"}} {sent}
vector_component_sent_bytes_total{{component_id="local_firewall",protocol="file"}} {sent * 10}
vector_http_client_requests_sent_total{{component_id="s3_firewall_r1",method="PUT"}} 9
vector_http_client_responses_total{{component_id="s3_firewall_r1",status="503"}} 6
vector_http_client_responses_total{{component_id="s3_firewall_r1",status="200"}} 3
slc_raw_bytes_total{{source="hn"}} {size}
slc_parse_errors_total{{source="hn"}} 1
'''


def test_bytes_and_requests_are_counted(tmp_path):
    m = VectorMonitor()
    m.update(parse(sample(500, 100, uptime=30)))
    m.update(parse(sample(700, 150)))
    m.update(parse(sample(40, 20)))  # Vector chạy lại
    tally, *rest = m.take()
    assert tally["raw:hn"] == [740, 0, 1] and tally["bytes:s3_firewall"] == [170, 0, 0]
    assert tally["json:local_firewall"] == [1700, 0, 0] and tally["req:s3_firewall"] == [9, 0, 6]
    h = History(str(tmp_path / "h.db"))
    h.record(tally, *rest)
    assert set(h.totals("24h")) <= {"s3_firewall", "local_firewall"}, "biểu đồ theo phút không giữ các số này"
    upgraded = VectorMonitor()
    upgraded.update(parse(sample(9000, 9000)))
    assert "raw:hn" not in upgraded.tally, "không biết phần đã đếm từ trước thuộc giờ nào"


def test_upgrade_folds_existing_minutes(tmp_path):
    path = str(tmp_path / "h.db")
    h, now = History(path), int(time.time()) // 60 * 60
    h.run("DELETE FROM kv")
    h.run("INSERT INTO counts VALUES (?, ?, ?, ?, ?)", [("src:hn", now - 86400 * d, 3, 1, 0) for d in range(5)], many=True)
    h.close()
    for _ in range(2):  # mở lại không cộng thêm lần nữa
        h = History(path)
        assert sum(r[2] for r in h.hourly(0, now + 1)) == 15 == h.totals("30d")["src:hn"]["count"]
        h.close()


def test_files_and_purges_are_reported(admin):
    import os
    admin.put("/api/local-storage", json={"enabled": True, "retention_days": 1})
    folder = admin.root / "LOG_DIR/firewall/unknown"
    old, new = (datetime.now(ZoneInfo("UTC")) - timedelta(days=d) for d in (3, 0))
    for when, size in ((old, 100), (new, 40)):
        (folder / f"firewall-{when:%Y-%m-%d-%H}.json.gz").write_bytes(b"x" * size)
    os.utime(folder / f"firewall-{old:%Y-%m-%d-%H}.json.gz", (time.time() - 3 * 86400,) * 2)
    admin.ctx.retention._measured_at = 0
    assert admin.post("/api/local-storage/cleanup").status_code == 200
    rows = {(r[0], r[1]): r[2:] for r in admin.ctx.history.hourly(0, 1e10)}
    hour = lambda w: int(w.timestamp()) // 3600 * 3600
    assert rows["file:unknown", hour(old)] == (100, 0, 1) and rows["file:unknown", hour(new)] == (40, 0, 1)
    assert admin.ctx.monitor.tally["purged:retention"] == [100, 0, 1] and "purged:early" not in admin.ctx.monitor.tally
    (folder / f"firewall-{new:%Y-%m-%d-%H}.json.gz").write_bytes(b"x" * 90)
    admin.post("/api/local-storage/cleanup")
    rows = {(r[0], r[1]): r[2:] for r in admin.ctx.history.hourly(0, 1e10)}
    assert rows["file:unknown", hour(new)] == (90, 0, 1), "file đang ghi thì cập nhật, không cộng dồn"


def test_forecast():
    class H:
        rows = []

        def hourly(self, start, end):
            return [r for r in self.rows if start <= r[1] < end]
    from state import LocalStorage
    cfg, h, now = LocalStorage(enabled=True, retention_days=10), H(), 100 * 86400 + 5000
    stats = {"used": 500, "free": 500, "sources": [{"size": 400}]}
    assert report._forecast(cfg, stats, h, now)["enough"] is None
    h.rows = [("file:hn", (100 - d) * 86400, 70, 0, 1) for d in range(1, 9)]
    r = report._forecast(cfg, stats, h, now)
    assert (r["per_day"], r["needed"], r["enough"]) == (70, 700, True), "900 là ngưỡng, trừ 100 của thứ khác"
    r = report._forecast(cfg.model_copy(update={"source_retention": {"hn": 20}}), stats, h, now)
    assert not r["enough"] and round((r["full_at"] - now) / 86400, 2) == 5.71
