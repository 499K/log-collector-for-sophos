import json
import shutil
import stat

import pytest
import yaml

import destinations
import main
from conftest import KEY
from state import Store

S3 = {
    "id": "s3-main", "type": "aws_s3", "role": "primary",
    "settings": {"bucket": "my-logs", "access_key_id": "AKIASECRETID", "secret_access_key": "SECRETKEYVALUE"},
}
CENTRAL = {"id": "hq", "client_id": "cid", "client_secret": "x", "enabled": False}
HTTP = {
    "id": "siem", "type": "http",
    "settings": {"uri": "https://siem.example/in", "headers": {"X-Api-Key": "HEADERSECRET"}},
}


@pytest.fixture
def s3_result(monkeypatch):
    box = {"status": "ok", "message": ""}

    async def fake(_):
        return box
    monkeypatch.setattr(destinations, "test", fake)
    return box


def rendered(c):
    return yaml.safe_load((c.root / "CONFIG_DIR" / "vector.yaml").read_text())


PUBLIC = {"/api/login", "/api/logout", "/api/recover", "/api/session"}
VIEWER = {
    ("GET", "/api/report"), ("GET", "/api/report.csv"),
    ("GET", "/api/status"), ("GET", "/api/centrals"), ("GET", "/api/firewall"), ("GET", "/api/local-storage"),
    ("GET", "/api/local-storage/stats"), ("GET", "/api/local-storage/files"), ("GET", "/api/local-storage/purge-history"), ("GET", "/api/destinations"),
    ("GET", "/api/history"), ("POST", "/api/me/password"),
}


def api_routes():
    # Đọc danh sách route thật để route mới quên phân quyền cũng bị bắt.
    routes = [(m, r.path) for r in main.app.routes if r.path.startswith("/api/") for m in r.methods]
    assert len(routes) >= 40
    return routes


def test_every_api_route_needs_login(client):
    for method, path in api_routes():
        if path not in PUBLIC:
            assert client.request(method, path, json={}).status_code == 401, (method, path)
    assert client.get("/healthz").json() == {"status": "ok"}


def test_viewer_only_reads(admin):
    assert admin.post("/api/users", json={"username": "xem", "password": "viewer-password", "role": "viewer"}).status_code == 201
    assert admin.post("/api/login", json={"username": "XEM", "password": "viewer-password"}).json()["role"] == "viewer"
    for method, path in api_routes():
        if path in PUBLIC:
            continue
        code = admin.request(method, path, json={}, params={"name": "blocked"}).status_code
        assert (code != 403) == ((method, path) in VIEWER), (method, path, code)


def test_every_change_is_audited():
    assert {r for r in api_routes() if r[0] != "GET"} == set(main.ACTIONS)


def test_forged_cookie_rejected(client):
    client.cookies.set("slc_session", "root:0.forged.sig")
    assert client.get("/api/status").status_code == 401


def test_login_rate_limit(client):
    def attempt():
        return client.post("/api/login", json={"username": "root", "password": "wrong"}).status_code

    assert [attempt() for _ in range(6)] == [401] * 5 + [429]
    client.ctx.limiter.failures.pop("ip:testclient")
    assert attempt() == 429, "khoá theo tài khoản, đổi IP cũng không thử tiếp được"


def test_strangers_cannot_lock_out_a_known_browser(admin):
    def attempt(password="wrong", username="root"):
        return admin.post("/api/login", json={"username": username, "password": password}).status_code

    known = admin.cookies["slc_device"]
    admin.cookies.clear()
    assert [attempt() for _ in range(6)] == [401] * 5 + [429]
    assert attempt("root-password") == 429, "trình duyệt lạ vẫn bị khoá"
    admin.cookies.set("slc_device", known)
    assert attempt("root-password") == 200
    admin.cookies.clear()
    admin.cookies.set("slc_device", known)
    assert [attempt() for _ in range(6)] == [401] * 5 + [429], "trình duyệt quen cũng chỉ được sai 5 lần"
    for username, cookie in (("khac", known), ("root", known[:-1] + "x"), ("root", "root:abc")):
        admin.cookies.clear()
        admin.cookies.set("slc_device", cookie)
        assert attempt(username=username) == 429, "cookie của tài khoản khác hoặc giả mạo không được đếm riêng"
    admin.cookies.clear()
    admin.cookies.set("slc_session", known)
    assert admin.get("/api/status").status_code == 401, "không dùng thay session được"


def test_strangers_cannot_block_a_password_change(admin):
    for _ in range(5):
        admin.ctx.limiter.attempt("user:root")
    assert admin.post("/api/me/password", json={"old": "root-password", "new": "another-password"}).status_code == 200


def test_files_of_one_day(admin):
    folder = admin.root / "LOG_DIR/firewall/hn"
    folder.mkdir()
    for name in ("firewall-2026-01-02-03.json.gz", "firewall-2026-01-03-00.json.gz"):
        (folder / name).write_bytes(b"abc")
    assert [d["day"] for d in admin.get("/api/local-storage/stats").json()["days"]] == ["2026-01-03", "2026-01-02"]
    assert admin.get("/api/local-storage/files?day=2026-01-02").json() == [
        {"source": "hn", "type": "", "name": "firewall-2026-01-02-03.json.gz", "size": 3}]
    assert admin.get("/api/local-storage/files?day=../../etc").status_code == 422


def test_recover_needs_the_token(client):
    body = {"username": "root", "password": "root-password"}
    assert client.get("/api/session").json() == {"user": None, "has_users": False}
    assert client.post("/api/recover", json={**body, "token": "x"}).status_code == 401
    assert client.post("/api/recover", json={**body, "token": "a" * 64, "password": "short"}).status_code == 422
    assert client.post("/api/recover", json={**body, "token": "a" * 64}).status_code == 200
    assert client.get("/api/session").json()["user"] == {"username": "root", "role": "admin"}
    stored = (client.root / "DATA_DIR" / "state.json").read_text()
    assert "root-password" not in stored


def test_old_session_dies_when_the_account_changes(admin):
    def change(**kw):
        return admin.put("/api/users/root", json={"role": "admin", **kw}).status_code

    cookie = admin.cookies["slc_session"]
    assert admin.post("/api/me/password", json={"old": "wrong", "new": "another-password"}).status_code == 422
    assert admin.post("/api/me/password", json={"old": "root-password", "new": "another-password"}).status_code == 200
    assert admin.get("/api/status").status_code == 200, "phiên đang dùng được cấp lại"
    fresh = admin.cookies["slc_session"]
    admin.cookies.clear()
    admin.cookies.set("slc_session", cookie)
    assert admin.get("/api/status").status_code == 401
    admin.cookies.clear()
    admin.cookies.set("slc_session", fresh)
    assert admin.put("/api/users/root", json={"role": "viewer"}).status_code == 422, "Admin cuối cùng"
    assert admin.delete("/api/users/root").status_code == 422
    assert change(password="third-password") == 200
    assert admin.get("/api/status").status_code == 401


def test_audit_log(admin, s3_result):
    admin.post("/api/destinations", json=HTTP)
    admin.post("/api/destinations", json={**HTTP, "id": "BAD ID"})
    admin.post("/api/login", json={"username": "root", "password": "wrong"})
    admin.post("/api/login", json={"username": "my-real-password", "password": "x"})
    rows = [(r["username"], r["action"], r["detail"]) for r in admin.get("/api/audit").json()]
    assert rows == [
        ("root", "Đăng nhập sai mật khẩu", ""), ("root", "Thêm đích", "siem"),
        ("root", "Tạo hoặc cứu tài khoản Admin bằng ADMIN_TOKEN", "root")]


def test_backup_and_restore(admin, s3_result):
    import time
    admin.post("/api/destinations", json=HTTP)
    admin.post("/api/centrals", json=CENTRAL)
    admin.post("/api/centrals", json={**CENTRAL, "id": "fresh", "client_id": "c2"})
    for central, age in zip(admin.ctx.store.state.centrals, (90000, 60)):
        central.cursors.events, central.last_success_at = "cursor", time.time() - age
    history, minute = admin.ctx.history, int(time.time()) // 60 * 60
    history.record({"src:hn": [7, 0, 0], "raw:hn": [700, 0, 1]}, {}, {}, minute)
    history.run("INSERT INTO incidents VALUES ('vector_down', 'vector', 1000, NULL, 'critical', 'x')")
    history.add_gap("s3-main", "firewall", 5, now=7200 + 1800)
    history.clear_gap("s3-main", "firewall", 7200, "backfilled")
    assert admin.post("/api/backup", json={"password": "short"}).status_code == 422
    r = admin.post("/api/backup", json={"password": "mật khẩu backup", "metrics": True})
    raw = r.content
    assert r.status_code == 200 and b"HEADERSECRET" not in raw and b"siem.example" not in raw

    admin.delete("/api/destinations/siem")
    admin.delete("/api/centrals/fresh")
    admin.post("/api/destinations", json={**HTTP, "id": "newer"})
    for table in ("counts", "hourly", "incidents", "gap_log"):
        history.run(f"DELETE FROM {table}")
    history.record({"src:hn": [2, 0, 0]}, {}, {}, minute)
    worker = admin.ctx.centrals["hq"]

    def send(path, content=raw, password="mật khẩu backup"):
        from urllib.parse import quote
        return admin.post(path, content=content, headers={"X-Backup-Password": quote(password)})

    assert send("/api/restore", password="wrong-password").status_code == 422
    assert send("/api/restore", content=raw[:-30] + b'AAAA' + raw[-26:]).status_code == 422
    assert send("/api/restore", content=b"[]").status_code == 422
    plan = send("/api/restore/preview").json()
    assert plan["new"]["destinations"] == ["siem"] and plan["current"]["destinations"] == ["newer"]
    assert plan["stale_centrals"] == ["hq"] and plan["metrics"]
    assert admin.get("/api/destinations").json()[0]["id"] == "newer", "xem trước không đổi gì"

    assert send("/api/restore").status_code == 200
    state = admin.ctx.store.state
    assert [d.id for d in state.destinations] == ["siem"] and state.destinations[0].settings.headers == {"X-Api-Key": "HEADERSECRET"}
    assert state.destinations[0].revision > 2, "không dùng lại buffer cũ"
    assert [(c.id, c.cursors.events) for c in state.centrals] == [("hq", None), ("fresh", "cursor")]
    assert set(admin.ctx.centrals) == {"hq", "fresh"} and admin.ctx.centrals["hq"] is not worker
    assert history.totals("24h")["src:hn"]["count"] == 7
    totals = {r[0]: r[2:] for r in history.hourly(minute - 3600, minute + 60)}
    assert totals["src:hn"] == (7, 0, 0) and totals["raw:hn"] == (700, 0, 1)
    assert history.incidents(0, 1e10)[0]["ended"] and history.gap_results(0, 9000) == [("s3-main", "firewall", 7200, "backfilled")]
    history.load({"counts": [["src:hn", minute, 9, 0, 0]], "created_at": 0})
    assert {r[0]: r[2] for r in history.hourly(minute - 3600, minute + 60)}["src:hn"] == 9, "file backup của bản cũ chỉ có số theo phút"
    old = json.loads((admin.root / "DATA_DIR" / "state-before-restore.json").read_text())
    assert [d["id"] for d in old["destinations"]] == ["newer"]


def test_first_run_reports_no_storage(admin):
    texts = [a["text"] for a in admin.get("/api/status").json()["alerts"]]
    assert any("Chưa có đích lưu trữ" in t for t in texts)


def test_secrets_never_leave_the_api(admin, s3_result):
    assert admin.post("/api/destinations", json=S3).status_code == 201
    assert admin.post("/api/destinations", json=HTTP).status_code == 201
    admin.post("/api/centrals", json={**CENTRAL, "client_secret": "CENTRALSECRET"})
    for path in ("/api/destinations", "/api/config", "/api/centrals", "/api/status"):
        body = admin.get(path).text
        for secret in ("AKIASECRETID", "SECRETKEYVALUE", "HEADERSECRET", "CENTRALSECRET"):
            assert secret not in body, (path, secret)
    bad = {**S3, "id": "BAD ID"}
    r = admin.post("/api/destinations", json=bad)
    assert r.status_code == 422 and "SECRETKEYVALUE" not in r.text
    for name in ("CONFIG_DIR/vector.yaml", "DATA_DIR/state.json"):
        assert stat.S_IMODE((admin.root / name).stat().st_mode) == 0o600


def test_masked_value_keeps_old_secret(admin, s3_result):
    admin.post("/api/destinations", json=HTTP)
    view = admin.get("/api/destinations").json()[0]
    view["settings"]["uri"] = "https://siem.example/v2"
    assert admin.put("/api/destinations/siem", json=view).status_code == 200
    saved = Store(str(admin.root / "DATA_DIR" / "state.json"), KEY).state.destinations[0].settings.model_dump()
    assert saved == {**saved, "uri": "https://siem.example/v2", "headers": {"X-Api-Key": "HEADERSECRET"}}


def test_s3_must_pass_test_before_enabling(admin, s3_result):
    s3_result["status"] = "rejected"
    assert admin.post("/api/destinations", json=S3).status_code == 422
    assert admin.post("/api/destinations?force=true", json=S3).status_code == 422
    s3_result["status"] = "unreachable"
    assert admin.post("/api/destinations", json=S3).status_code == 409
    assert admin.get("/api/destinations").json() == []
    assert admin.post("/api/destinations?force=true", json=S3).status_code == 201


def test_revision_is_never_reused(admin, s3_result):
    def sinks():
        return {s for s in rendered(admin)["sinks"] if s.startswith("s3_firewall")}

    admin.post("/api/destinations", json=S3)
    assert sinks() == {"s3_firewall_r1"}
    view = admin.get("/api/destinations").json()[0]
    admin.put("/api/destinations/s3-main", json=view)
    assert sinks() == {"s3_firewall_r1"}, "không đổi gì thì giữ nguyên"
    admin.put("/api/destinations/s3-main", json={**view, "enabled": False})
    assert sinks() == set()
    admin.put("/api/destinations/s3-main", json={**view, "enabled": True})
    assert sinks() == {"s3_firewall_r2"}
    admin.delete("/api/destinations/s3-main")
    admin.post("/api/destinations", json=S3)
    assert sinks() == {"s3_firewall_r3"}, "tạo lại không được trùng buffer cũ"


def test_only_one_primary(admin, s3_result):
    admin.post("/api/destinations", json=S3)
    assert admin.post("/api/destinations", json={**S3, "id": "other"}).status_code == 422


@pytest.mark.parametrize("settings", [
    {"uri": "https://x/SECRET[files.http_token]"},
    {"uri": "https://x/{{ host }}"},
    {"uri": "https://x/a%20b"},
    {"uri": "https://user:pw@x/"},
    {"uri": "file:///etc/passwd"},
    {"uri": "https://x/", "headers": {"X-A": "a\r\nX-B: 1"}},
])
def test_values_vector_would_interpret_are_rejected(admin, settings):
    assert admin.post("/api/destinations", json={**HTTP, "settings": settings}).status_code == 422


def test_reset_cursor_on_new_client_id(admin):
    admin.post("/api/centrals", json=CENTRAL)
    admin.ctx.store.state.centrals[0].cursors.events = "old"
    worker = admin.ctx.centrals["hq"]
    view = admin.get("/api/centrals").json()[0]
    admin.put("/api/centrals/hq", json={**view, "poll_interval_sec": 90})
    assert admin.ctx.store.state.centrals[0].cursors.events == "old" and worker.generation == 0
    admin.ctx.store.state.centrals[0].cursors.alerts = "old"
    admin.put("/api/centrals/hq", json={**view, "log_types": ["events", "audit"]})
    cursors = admin.ctx.store.state.centrals[0].cursors
    assert (cursors.events, cursors.alerts, worker.generation) == ("old", None, 1), "tắt một loại chỉ xoá cursor của loại đó"
    assert admin.put("/api/centrals/hq", json={**view, "log_types": []}).status_code == 422
    admin.put("/api/centrals/hq", json={**view, "log_types": ["events", "audit"], "client_id": "new"})
    saved = admin.ctx.store.state.centrals[0]
    assert saved.cursors.events is None and saved.client_secret == "x" and worker.generation == 2


def test_many_sources(admin):
    assert admin.post("/api/centrals", json=CENTRAL).status_code == 201
    assert admin.post("/api/centrals", json={**CENTRAL, "id": "copy"}).status_code == 422, "trùng Client ID"
    assert admin.post("/api/centrals", json={**CENTRAL, "id": "b", "client_id": "b"}).status_code == 201
    assert set(admin.ctx.centrals) == {"hq", "b"}
    fw = {"sources": [{"id": "fw-hn", "ips": ["10.0.0.1"]}, {"id": "fw-hcm", "ips": ["10.0.0.1"], "device_ids": ["X"]}]}
    assert admin.put("/api/firewall", json=fw).status_code == 200
    ip = {"ips": ["10.0.0.1"]}
    for bad in (
        [{"id": "hq", **ip}], [{"id": "unknown", **ip}], [{"id": "a", "ips": ["x"]}], [{"id": "a", "ips": []}],
        [{"id": "a", **ip}, {"id": "b2", **ip}], [{"id": "a", **ip, "device_ids": ['X"']}],
        [{"id": "a", **ip, "device_ids": ["X"]}, {"id": "b2", "ips": ["10.0.0.2"], "device_ids": ["X"]}],
    ):
        assert admin.put("/api/firewall", json={"sources": bad}).status_code == 422
    status = admin.get("/api/status").json()
    assert [s["id"] for s in status["firewalls"] + status["centrals"]] == ["fw-hn", "fw-hcm", "hq", "b"]
    assert admin.delete("/api/centrals/hq").status_code == 200
    assert set(admin.ctx.centrals) == {"b"}


def test_migrates_schema_v1():
    from state import State, migrate
    old = {"schema_version": 1, "central": {"client_id": "c", "client_secret": "s", "cursors": {"events": "e", "alerts": None}}}
    new = State.model_validate(migrate(old))
    assert new.centrals[0].id == "central" and new.centrals[0].cursors.events == "e"
    assert State.model_validate(migrate({"schema_version": 1, "central": {}})).centrals == []


def test_migrates_schema_v2():
    from state import State, migrate

    def s3(name, **settings):
        return {"id": name, "type": "aws_s3", "settings": {**S3["settings"], **settings}}

    new = State.model_validate(migrate({
        "schema_version": 2,
        "firewall": {"sources": [{"id": "hn", "ip": "10.0.0.1", "enabled": True}, {"id": "all", "ip": "", "enabled": True}]},
        "destinations": [s3("old", batch_max_bytes=10485760, batch_timeout_secs=300), s3("own", batch_max_bytes=10485760, batch_timeout_secs=60)],
    }))
    assert [(f.id, f.ips, f.device_ids) for f in new.firewall.sources] == [("hn", ["10.0.0.1"], []), ("all", [], [])]
    assert [(d.settings.batch_max_bytes, d.settings.batch_timeout_secs) for d in new.destinations] == [(52428800, 900), (10485760, 60)]


def test_state_survives_restart(admin, s3_result):
    admin.put("/api/local-storage", json={"enabled": True, "retention_days": 30})
    admin.post("/api/destinations", json=HTTP)
    assert Store(str(admin.root / "DATA_DIR" / "state.json"), KEY).state == admin.ctx.store.state


def test_every_alert_opens_a_node(admin, s3_result):
    admin.post("/api/destinations", json=S3)
    admin.post("/api/destinations", json=HTTP)
    monitor = admin.ctx.monitor
    monitor.discard_alerts = {"s3_firewall": 1, "local_central": 1}
    monitor.error_alerts = {"dest_siem": 1}
    targets = {a["text"]: a["target"] for a in admin.get("/api/status").json()["alerts"]}
    assert set(targets.values()) <= {"local", "s3", "vector", "central", "dest:siem"}
    assert targets["Đích siem đang gửi lỗi. Vector vẫn thử lại nếu lỗi là mất kết nối, HTTP 5xx hoặc 429."] == "dest:siem"


def sample(ip="10.0.0.9", device="SER-1", name="SF01V"):
    return json.dumps({"ip": ip, "device_id": device, "device_name": name, "message": "raw log"}).encode()


def decide(c, action, device="SER-1", ip="10.0.0.9", **kw):
    return c.post("/api/firewall/decide", json={"ip": ip, "device_id": device, "action": action, **kw})


def test_unknown_firewall_waits_for_a_decision(admin):
    pending = admin.ctx.pending
    for _ in range(5):
        pending.add(sample())
    for junk in (b"{", b"[]", b"1", sample(ip="x"), sample(device='a"b')):
        pending.add(junk)
    (d,) = admin.get("/api/firewall/pending").json()
    assert (d["name"], len(d["samples"]), d["same_device"], d["same_ip"]) == ("SF01V", 3, None, [])
    alert = next(a for a in admin.get("/api/status").json()["alerts"] if a["target"] == "pending")
    assert "10.0.0.9" in alert["text"] and "SER-1" in alert["text"]

    assert decide(admin, "allow").status_code == 422, "chưa đặt tên"
    assert decide(admin, "allow", id="hn").status_code == 200
    assert admin.get("/api/firewall/pending").json() == []
    assert 'includes(["10.0.0.9"], .host) && includes(["SER-1"], device)' in rendered(admin)["transforms"]["fw_id"]["source"]
    pending.add(sample())
    assert not pending.devices, "mẫu tới muộn sau khi đã cho phép"


def test_merge_move_and_deny(admin):
    pending = admin.ctx.pending
    decide(admin, "allow", id="hn")
    pending.add(sample(device="SER-2"))
    assert admin.get("/api/firewall/pending").json()[0]["same_ip"] == ["hn"]
    decide(admin, "merge", device="SER-2", id="hn")
    pending.add(sample(ip="10.0.0.10"))
    assert admin.get("/api/firewall/pending").json()[0]["same_device"] == "hn"
    decide(admin, "replace_ip", ip="10.0.0.10", id="hn")
    (fw,) = admin.get("/api/firewall").json()["sources"]
    assert (fw["ips"], fw["device_ids"]) == (["10.0.0.10"], ["SER-1", "SER-2"])
    assert decide(admin, "merge", id="missing").status_code == 404

    pending.add(sample(device="BAD"))
    decide(admin, "deny", device="BAD")
    pending.add(sample(device="BAD"))
    assert not pending.devices
    admin.put("/api/firewall", json={"sources": []})
    assert admin.get("/api/firewall").json()["denied"] == [{"ip": "10.0.0.9", "device_id": "BAD"}], "PUT không xoá danh sách từ chối"
    decide(admin, "ask_again", device="BAD")
    pending.add(sample(device="BAD"))
    assert len(pending.devices) == 1


def test_pending_list_is_bounded_and_persisted(admin):
    from pending import MAX_DEVICES, Pending
    for i in range(MAX_DEVICES + 5):
        admin.ctx.pending.add(sample(device=f"S{i}"))
    assert len(admin.ctx.pending.devices) == MAX_DEVICES and ("10.0.0.9", "S0") not in admin.ctx.pending.devices
    admin.ctx.pending.save()
    assert len(Pending(admin.ctx.store, admin.ctx.history).devices) == MAX_DEVICES


def test_s3_only_blocks_when_local_does_not_store(admin, s3_result):
    def buffers():
        return {n: s["buffer"]["when_full"] for n, s in rendered(admin)["sinks"].items() if n.startswith("s3_")}

    admin.post("/api/destinations", json=S3)
    assert buffers() == {"s3_firewall_r1": "block", "s3_central_r1": "block"}
    local = {"enabled": True, "streams": ["firewall"]}
    admin.put("/api/local-storage", json=local)
    assert buffers() == {"s3_firewall_r2": "drop_newest", "s3_central_r2": "block"}
    admin.put("/api/local-storage", json={**local, "retention_days": 20})
    assert set(buffers()) == {"s3_firewall_r2", "s3_central_r2"}, "đổi thứ khác thì giữ sink"
    assert admin.ctx.monitor.flows == {"s3_firewall_r2": ["pick_s3-main_firewall"]}


def test_choosing_sources_keeps_the_sink(admin, s3_result):
    admin.post("/api/destinations", json=S3)
    view = admin.get("/api/destinations").json()[0]
    admin.put("/api/destinations/s3-main", json={**view, "sources": ["hn"]})
    cfg = rendered(admin)
    assert "s3_firewall_r1" in cfg["sinks"]
    assert cfg["transforms"]["pick_s3-main_firewall"]["condition"] == 'includes(["hn"], .collector_source)'


def test_gap_is_backfilled_from_local(admin, s3_result, monkeypatch):
    import gzip
    import os
    import time
    from datetime import datetime, timezone

    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from urllib.parse import unquote

    uploads, failures = [], [503]

    class S3Server(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_PUT(self):
            body = b""
            if self.headers.get("transfer-encoding") == "chunked" or "aws-chunked" in self.headers.get("content-encoding", ""):
                while size := int(self.rfile.readline().split(b";")[0], 16):
                    body += self.rfile.read(size)
                    self.rfile.readline()
                while self.rfile.readline().strip():
                    pass
            else:
                body = self.rfile.read(int(self.headers["content-length"]))
            if failures:
                self.send_response(failures.pop())
            else:
                uploads.append((unquote(self.path.split("?")[0]), gzip.decompress(body)))
                self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), S3Server)
    Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    admin.put("/api/local-storage", json={"enabled": True})
    admin.post("/api/destinations", json={**S3, "settings": {**S3["settings"], "key_prefix": "p"}})
    assert admin.post("/api/destinations/s3-main/backfill").status_code == 422, "không thiếu gì"

    now = time.time()
    closed = datetime.fromtimestamp(now - 7200, timezone.utc)
    name = f"firewall-{closed:%Y-%m-%d-%H}.json.gz"
    for source in ("hn", "hcm"):
        folder = admin.root / "LOG_DIR" / "firewall" / source
        folder.mkdir()
        (folder / name).write_bytes(gzip.compress(source.encode()))
        os.utime(folder / name, (now - 7000,) * 2)
    admin.ctx._record_gap("s3_central", 1)
    admin.ctx.history.add_gap("s3-main", "firewall", 5, now=(now - 7200) // 3600 * 3600 + 1800)
    assert any("thiếu log" in a["text"] for a in admin.get("/api/status").json()["alerts"])

    assert admin.post("/api/destinations/s3-main/backfill").status_code == 202
    while (status := admin.get("/api/status").json())["backfill"]["running"]:
        time.sleep(0.05)
    assert status["backfill"]["files"] == 2 and "chưa đóng file" in status["backfill"]["message"]
    assert sorted(uploads) == [
        (f"/my-logs/p/firewall-logs/source={s}/year={closed:%Y}/month={closed:%m}/day={closed:%d}/backfill-{name}", s.encode())
        for s in ("hcm", "hn")]
    size = sum(os.path.getsize(admin.root / "LOG_DIR/firewall" / s / name) for s in ("hn", "hcm"))
    assert admin.ctx.monitor.tally["req:backfill:s3-main"] == [3, 0, 1], "một lần S3 trả 503 rồi thử lại"
    assert admin.ctx.monitor.tally["bytes:backfill:s3-main"] == [size, 0, 0]
    assert [r[3] for r in admin.ctx.history.gap_results(0, now)] == ["backfilled"]
    server.shutdown()
    assert {g["stream"] for g in status["gaps"]} == {"central"}, "giờ hiện tại vẫn còn phải đẩy"


def test_parallel_logins_cannot_skip_the_limit(client):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(30) as pool:
        codes = list(pool.map(lambda i: client.post("/api/login", json={"username": "x", "password": f"wrong-{i}"}).status_code, range(30)))
    assert sorted(codes) == [401] * 5 + [429] * 25


def test_successful_logins_are_not_counted_as_failures(admin):
    codes = [admin.post("/api/login", json={"username": "root", "password": "root-password"}).status_code for _ in range(8)]
    assert codes == [200] * 8


def test_logout_kills_the_cookie(admin):
    from auth import Sessions
    cookie = admin.cookies["slc_session"]
    assert admin.post("/api/logout").status_code == 200
    admin.cookies.set("slc_session", cookie)
    assert admin.get("/api/status").status_code == 401
    assert Sessions(admin.ctx.store, admin.ctx.history, "s" * 64).revoked, "vẫn nhớ sau khi app khởi động lại"
    assert main.app.state.ctx.history.audit_log()[0]["username"] == "root"


def test_stale_firewall_list_does_not_overwrite(admin):
    hn = {"id": "hn", "ips": ["10.0.0.1"], "device_ids": ["A"]}
    stale = admin.put("/api/firewall", json={"sources": [hn]}).json()
    admin.post("/api/firewall/decide", json={"ip": "10.0.0.2", "device_id": "B", "action": "allow", "id": "sg"})
    assert admin.put("/api/firewall", json=stale).status_code == 409
    fresh = admin.get("/api/firewall").json()
    assert [s["id"] for s in fresh["sources"]] == ["hn", "sg"]
    assert admin.put("/api/firewall", json=fresh).status_code == 200


def test_buffers_larger_than_the_disk_are_refused(admin, s3_result, monkeypatch):
    gib = 1024**3
    monkeypatch.setattr(main.shutil, "disk_usage", lambda _: shutil._ntuple_diskusage(20 * gib, 5 * gib, 15 * gib))
    s3 = {**S3, "buffer": {"max_size_bytes": {"firewall": 18 * gib, "central": gib}}}
    assert admin.post("/api/destinations", json=s3).status_code == 201
    before = rendered(admin)
    big = {**HTTP, "buffer": {"max_size_bytes": {"firewall": 2 * gib, "central": gib}}}
    r = admin.post("/api/destinations", json=big)
    assert r.status_code == 422 and "Các buffer cần" in r.json()["detail"]
    assert rendered(admin) == before and len(admin.ctx.store.state.destinations) == 1
    assert admin.post("/api/destinations", json={**big, "enabled": False}).status_code == 201, "đích tắt không dùng buffer"
    assert admin.put("/api/local-storage", json={"enabled": True}).status_code == 422, "Local cũng cần buffer"

    # Ổ bị thu nhỏ: báo đỏ, nhưng vẫn sửa được việc khác và vẫn giảm được buffer.
    monkeypatch.setattr(main.shutil, "disk_usage", lambda _: shutil._ntuple_diskusage(10 * gib, gib, 9 * gib))
    assert "buffer_over_disk" in [a["code"] for a in admin.get("/api/status").json()["alerts"]]
    assert admin.post("/api/centrals", json=CENTRAL).status_code == 201
    smaller = {**s3, "buffer": {"max_size_bytes": {"firewall": gib, "central": gib}}}
    assert admin.put("/api/destinations/s3-main", json=smaller).status_code == 200
    assert "buffer_over_disk" not in [a["code"] for a in admin.get("/api/status").json()["alerts"]]
