"""Đích nháp, tên đích và câu báo lỗi (v0.8)."""
import json

import pytest
from conftest import KEY
from test_api import CENTRAL, HTTP, S3, rendered, s3_result  # noqa: F401

import vault
from state import SECRET_FIELDS, State, Store, make_id, migrate

DRAFTS = ("aws_s3", "splunk_hec", "elasticsearch", "syslog", "http")


def draft(kind="aws_s3", name="Kho nháp", **kw):
    return {"name": name, "type": kind, "enabled": False, "settings": {}, **kw}


def saved(c):
    return {d["id"]: d for d in c.get("/api/destinations").json()}


def codes(c):
    return {a["code"] for a in c.get("/api/status").json()["alerts"]}


@pytest.mark.parametrize("kind", DRAFTS)
def test_a_name_is_enough_while_off(admin, kind):
    before = codes(admin)
    r = admin.post("/api/destinations", json=draft(kind, settings={"tls_verify": True, "port": ""} if kind == "syslog" else {}))
    assert r.status_code == 201 and r.json()["missing"] and r.json()["id"] == "kho-nhap"
    assert "kho-nhap" not in json.dumps(rendered(admin)) and codes(admin) == before
    r = admin.put("/api/destinations/kho-nhap", json={**r.json(), "enabled": True})
    assert r.status_code == 422 and r.json()["detail"].startswith("Chưa đủ thông tin để bật. ") and "chưa nhập" in r.json()["detail"]
    assert r.json()["fields"] == saved(admin)["kho-nhap"]["missing"] and not saved(admin)["kho-nhap"]["enabled"]
    for action in ("test", "backfill"):
        r = admin.post(f"/api/destinations/kho-nhap/{action}")
        assert r.status_code == 422 and "chưa cấu hình xong" in r.json()["detail"], action


def test_filled_fields_are_still_checked_while_off(admin):
    for settings, message in (
        ({"bucket": "Sai Tên"}, "Bucket: chỉ gồm chữ thường, số, dấu chấm và gạch ngang, 3 đến 63 ký tự"),
        ({"batch_max_bytes": 1}, "Gom tối đa (MB): phải từ 1 trở lên"), ({"batch_timeout_secs": 9999}, "Gửi chậm nhất sau (giây): tối đa 3600"),
        ({"key_prefix": "a%b"}, "Prefix: không được chứa % hoặc {{"),
    ):
        r = admin.post("/api/destinations", json=draft(settings=settings))
        assert r.status_code == 422 and r.json() == {"detail": message, "fields": [*settings]}


def test_messages_are_vietnamese_and_hold_no_value(admin):
    s3 = {**S3, "settings": {"access_key_id": "AKIASECRETID"}}
    r = admin.post("/api/destinations", json=s3)
    assert r.json() == {"detail": "Chưa đủ thông tin để bật. Bucket: chưa nhập; Secret access key: chưa nhập", "fields": ["bucket", "secret_access_key"]}
    checks = (
        ("post", "/api/destinations", {**HTTP, "settings": {"uri": "SECRETVALUE"}}, "URI: phải là URL"),
        ("post", "/api/destinations", {**HTTP, "settings": {"uri": "https://x/", "headers": {"a b": "SECRETVALUE"}}}, "Header: tên header"),
        ("post", "/api/destinations", {"type": "syslog", "name": "x", "settings": {"host": "a", "port": ""}}, "Port: chưa nhập"),
        ("post", "/api/destinations", {"type": "http"}, "Tên: chưa nhập"),
        ("post", "/api/destinations", {**HTTP, "buffer": {"max_size_bytes": {"firewall": 5}}}, "Buffer: phải từ 0.25 trở lên"),
        ("post", "/api/centrals", {**CENTRAL, "poll_interval_sec": 1}, "Lấy log mới mỗi (giây): phải từ 30 trở lên"),
        ("post", "/api/centrals", {**CENTRAL, "log_types": []}, "Loại log cần lấy: chọn ít nhất 1 mục"),
        ("put", "/api/firewall", {"sources": [{"id": "a", "ips": ["SECRETVALUE"]}]}, "IP: phải là địa chỉ IPv4"),
        ("put", "/api/firewall", {"sources": [{"id": "A B", "ips": ["10.0.0.1"]}]}, "Tên: chỉ gồm chữ thường"),
        ("put", "/api/webhook", {"url": "ftp://SECRETVALUE"}, "URL: phải là URL"),
        ("put", "/api/local-storage", {"retention_days": 0}, "Số ngày lưu: phải từ 1 trở lên"),
        ("post", "/api/users", {"username": "x", "password": "", "role": "viewer"}, "Mật khẩu: chưa nhập"),
    )
    for method, path, body, message in checks:
        r = getattr(admin, method)(path, json=body)
        assert r.status_code == 422 and message in r.json()["detail"], (path, r.json())
        assert "SECRETVALUE" not in r.text and "pattern" not in r.text and "should" not in r.text


def test_draft_never_takes_the_primary_place(admin, s3_result):
    r = admin.post("/api/destinations", json=draft(role="primary", settings={"bucket": "my-logs"}))
    assert r.json()["role"] == "secondary"
    assert admin.post("/api/destinations", json=S3).status_code == 201, "vẫn thêm được đích chính"
    full = {**r.json(), "role": "primary", "settings": S3["settings"]}
    r = admin.put("/api/destinations/kho-nhap", json=full)
    assert r.status_code == 422 and "1 đích S3 role primary" in r.json()["detail"]
    admin.delete("/api/destinations/s3-main")
    assert admin.put("/api/destinations/kho-nhap", json={**full, "enabled": True}).status_code == 200
    assert any(n.startswith("s3_firewall") for n in rendered(admin)["sinks"])


def test_partly_typed_secret_is_masked_sealed_and_kept(admin):
    admin.post("/api/destinations", json=draft(settings={"access_key_id": "AKIAPARTIAL"}))
    view = saved(admin)["kho-nhap"]
    text = (admin.root / "DATA_DIR" / "state.json").read_text()
    assert view["settings"]["access_key_id"] == "********" and "AKIAPARTIAL" not in text and "enc:v1:" in text
    admin.put("/api/destinations/kho-nhap", json={**view, "settings": {**view["settings"], "bucket": "my-logs"}})
    (dest,) = Store(str(admin.root / "DATA_DIR" / "state.json"), KEY).state.destinations
    assert (dest.settings.access_key_id, dest.settings.bucket, dest.missing) == ("AKIAPARTIAL", "my-logs", ["secret_access_key"])


def test_backup_and_restore_with_a_draft(admin):
    admin.post("/api/destinations", json=draft(settings={"access_key_id": "AKIAPARTIAL"}))
    raw, headers = admin.post("/api/backup", json={"password": "backup-password"}).content, {"X-Backup-Password": "backup-password"}
    admin.delete("/api/destinations/kho-nhap")
    assert admin.post("/api/restore/preview", content=raw, headers=headers).json()["new"]["destinations"] == ["Kho nháp"]
    assert admin.post("/api/restore", content=raw, headers=headers).status_code == 200
    assert admin.ctx.store.state.destinations[0].settings.access_key_id == "AKIAPARTIAL"


def test_renaming_does_not_touch_vector(admin, s3_result):
    admin.post("/api/destinations", json={**S3, "id": "", "name": "Kho Đà Nẵng"})
    path = admin.root / "CONFIG_DIR/vector.yaml"
    before, revision = (path.stat().st_mtime_ns, path.read_text()), admin.ctx.store.state.destinations[0].revision
    r = admin.put("/api/destinations/kho-da-nang", json={**saved(admin)["kho-da-nang"], "name": "Kho Huế"})
    assert (r.json()["id"], r.json()["name"], r.json()["revision"]) == ("kho-da-nang", "Kho Huế", revision)
    assert (path.stat().st_mtime_ns, path.read_text()) == before
    admin.ctx.monitor.error_alerts = {"s3_firewall": 1}
    assert any("Đích S3 Kho Huế (log firewall) đang gửi lỗi" in a["text"] for a in admin.get("/api/status").json()["alerts"])
    assert {d["name"] for d in admin.get("/api/report").json()["s3"]} == {"Kho Huế"}


def test_report_ignores_a_draft(admin):
    admin.post("/api/destinations", json=draft())
    assert admin.get("/api/report").json()["s3"] == []


def test_ids_are_made_from_the_first_name(admin):
    assert [admin.post("/api/destinations", json=draft("http", n)).json()["id"] for n in ("SIEM Trụ sở", "siem trụ sở!", "日本", "???")] == [
        "siem-tru-so", "siem-tru-so-2", "dich", "dich-2"]
    long = make_id("a" * 64, {"a" * 32})
    assert make_id("a" * 64, set()) == "a" * 32 and long == "a" * 28 + "-2"


@pytest.mark.parametrize("routing,streams", [
    ({}, {"firewall", "central"}), ({"streams": ["firewall"]}, {"firewall"}), ({"streams": ["central"]}, {"central"}),
    ({"streams": ["firewall"], "sources": ["hn"]}, {"firewall"}),
])
def test_routing_reaches_vector(admin, s3_result, routing, streams):
    admin.post("/api/destinations", json={**HTTP, **routing})
    picks = {n.rsplit("_", 1)[1]: t["condition"] for n, t in rendered(admin)["transforms"].items() if n.startswith("pick_siem_")}
    assert set(picks) == streams
    assert set(picks.values()) == {'includes(["hn"], .collector_source)' if routing.get("sources") else "true"}


def test_reads_the_state_of_v07(tmp_path):
    old = {"schema_version": 4, "last_revision": 7, "destinations": [
        {"id": "s3-main", "type": "aws_s3", "enabled": True, "role": "primary", "revision": 7, "streams": ["firewall"], "sources": ["hn"],
         "drop_message": True, "buffer": {"max_size_bytes": {"firewall": 5368709120, "central": 536870912}},
         "settings": {**S3["settings"], "region": "ap-south-1", "key_prefix": "p", "auth_mode": "static", "batch_max_bytes": 52428800, "batch_timeout_secs": 900}}]}
    path = tmp_path / "state.json"
    path.write_text(json.dumps(vault.seal(old, SECRET_FIELDS, KEY)))
    (dest,) = Store(str(path), KEY).state.destinations
    want = old["destinations"][0]
    assert {k: v for k, v in dest.model_dump().items() if k != "name"} == want and (dest.title, dest.missing) == ("s3-main", [])
    assert State.model_validate(migrate(old)).schema_version == 5
