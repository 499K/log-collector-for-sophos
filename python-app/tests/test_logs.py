import asyncio
import functools
import json
import logging
import re
from pathlib import Path

import httpx
import pytest

import logs
import main

FW = {"sources": [{"id": "hn", "ips": ["10.0.0.1"]}, {"id": "tat", "ips": ["10.0.0.2"], "enabled": False}]}


def frame(second, text, nanos=0):
    line = f"2026-12-25T10:00:{second:02}.{nanos:09}Z {text}\n".encode()
    return b"\x02\0\0\0" + len(line).to_bytes(4) + line


OUTPUT = {
    "slc-web-collector-1": frame(1, "INFO:     Uvicorn running") + frame(3, "2026-12-25T10:00:03Z ERROR main: hỏng")
    + frame(3, "Traceback (most recent call last):", 1) + frame(3, "  ValueError: mat-khau-s3", 2) + frame(5, "2026-12-25T10:00:05Z DEBUG central: ok"),
    "slc-vector-1": frame(2, "2026-12-25T10:00:02.123Z  WARN vector::x: chậm") + frame(4, "2026-12-25T10:00:04.123Z  INFO vector::app: xong"),
}


@pytest.fixture
def docker(monkeypatch):
    """docker-proxy giả, trả dữ liệu thành từng mẩu cắt ngang khung."""
    async def pieces(data):
        for i in range(0, len(data), 7):
            yield data[i:i + 7]

    def reply(request):
        data = OUTPUT.get(request.url.path.split("/")[2])
        return httpx.Response(200, content=pieces(data)) if data else httpx.Response(404)
    monkeypatch.setattr(httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=httpx.MockTransport(reply)))


def read(level="INFO", search="", limit=100):
    return asyncio.run(logs.read("http://x", "slc", logs.SERVICES, 0, level, search, limit, ["mat-khau-s3"]))


def test_reads_docker_frames(docker):
    r = read()
    assert [(x["service"], x["level"]) for x in r["rows"]] == [
        ("vector", "INFO"), ("web-collector", "ERROR"), ("vector", "WARNING"), ("web-collector", "INFO")]
    assert r["rows"][1]["text"] == "main: hỏng\nTraceback (most recent call last):\n  ValueError: ********", "traceback đi cùng dòng lỗi, secret đã che"
    assert r["missing"] == ["docker-proxy"] and not r["truncated"]


def test_filters_and_limit(docker):
    assert len(read("DEBUG")["rows"]) == 5
    assert [x["level"] for x in read("WARNING")["rows"]] == ["ERROR", "WARNING"]
    assert [x["service"] for x in read(search="valueerror")["rows"]] == ["web-collector"]
    assert not read(search="mat-khau")["rows"], "không dò được secret bằng ô tìm"
    r = read(limit=1)
    assert r["truncated"] and [x["text"] for x in r["rows"]] == ["vector::app: xong"]


def test_every_secret_is_hidden(admin):
    admin.post("/api/centrals", json={"id": "hq", "client_id": "id", "client_secret": 'CENTRAL"SECRET', "enabled": False})
    admin.post("/api/destinations", json={"id": "siem", "type": "http", "settings": {"uri": "https://x/", "headers": {"X-Key": "HEADERSECRET"}}})
    admin.put("/api/webhook", json={"url": "https://hook.example/TOKEN123"})
    text = logs.hide(r'CENTRAL"SECRET CENTRAL\"SECRET HEADERSECRET https://hook.example/TOKEN123 ingest-token ' + "a" * 64 + "s" * 64, admin.ctx.secrets())
    assert not set(text) - set("* "), text


def test_debug_covers_our_loggers_only(admin):
    names = {n for f in Path(main.__file__).parent.glob("*.py") for n in re.findall(r'getLogger\("(\w+)"\)', f.read_text())}
    assert names - {"httpx"} <= set(logs.OURS)
    assert admin.post("/api/logs/debug", json={"on": True}).json()["debug_until"]
    assert logging.getLogger("central").isEnabledFor(logging.DEBUG)
    for name in ("httpx", "botocore"):  # hai thư viện này in cả credential
        assert not logging.getLogger(name).isEnabledFor(logging.DEBUG)
    assert admin.post("/api/logs/debug", json={"on": False}).json()["debug_until"] is None
    assert not logging.getLogger("central").isEnabledFor(logging.DEBUG)


def test_request_log_cannot_be_forged(admin, caplog):
    admin.get("/api/khong-co%0AERROR gia?password=bi-mat")
    line = next(r.getMessage() for r in caplog.records if r.name == "http")
    assert "\n" not in line and "bi-mat" not in line and "404" in line


def test_page_without_container_monitoring(admin):
    r = admin.get("/api/logs").json()
    assert (r["enabled"], r["rows"]) == (False, []) and admin.get("/api/logs.txt").status_code == 409


def test_live_view_is_temporary(admin, monkeypatch):
    admin.put("/api/firewall", json=FW)
    config = lambda: (admin.root / "CONFIG_DIR/vector.yaml").read_text()
    before = config()
    assert admin.post("/api/firewall/tat/live").status_code == 422 and admin.post("/api/firewall/x/live").status_code == 404
    admin.post("/api/firewall/hn/live")
    assert "fw_live_out" in config() and "fw_live" not in admin.get("/api/config").json()["yaml"]
    for source in ("hn", "khac"):
        admin.ctx.pending.add(json.dumps({"live": source, "ip": "10.0.0.1", "raw": "a=1", "fields": {"a": "1"}, "parsed": True, "long": False}).encode())
    r = admin.get("/api/firewall/hn/live").json()
    assert r["count"] == 1 and r["lines"][0]["fields"] == {"a": "1"} and not admin.ctx.pending.devices
    assert not admin.get("/api/firewall/tat/live").json()["lines"]
    admin.delete("/api/firewall/hn/live")
    assert config() == before and admin.ctx.live is None


def test_live_view_stops_by_itself(admin, monkeypatch):
    monkeypatch.setattr(main, "LIVE_SECS", 0.05)
    admin.put("/api/firewall", json=FW)
    admin.post("/api/firewall/hn/live")
    admin.portal.call(asyncio.sleep, 0.3)
    assert admin.ctx.live is None and "fw_live" not in (admin.root / "CONFIG_DIR/vector.yaml").read_text()
