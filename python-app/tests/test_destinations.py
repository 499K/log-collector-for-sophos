"""Nút Test đích, với máy chủ giả lập chạy trên localhost."""
import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest
from pydantic import TypeAdapter

import destinations
from state import Destination

adapter = TypeAdapter(Destination)


@pytest.fixture
def server():
    """Ghi lại request, trả mã trong server.code."""
    seen = SimpleNamespace(code=200, requests=[])

    class Handler(BaseHTTPRequestHandler):
        def handle_any(self):
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            seen.requests.append((self.command, self.path, dict(self.headers), body))
            self.send_response(seen.code)
            self.end_headers()
        do_GET = do_POST = do_PUT = handle_any

        def log_message(self, *_):
            pass

    http = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    seen.url = f"http://127.0.0.1:{http.server_port}"
    yield seen
    http.shutdown()
    http.server_close()


def run(kind, **settings):
    return asyncio.run(destinations.test(adapter.validate_python({"id": "d", "type": kind, "settings": settings})))


@pytest.mark.parametrize("code,status", [(200, "ok"), (403, "rejected"), (503, "unreachable")])
def test_splunk(server, code, status):
    server.code = code
    assert run("splunk_hec", endpoint=server.url, token="tok", index="sophos")["status"] == status
    (method, path, headers, body), = server.requests
    assert (method, path, headers["Authorization"]) == ("POST", "/services/collector/event", "Splunk tok")
    event = json.loads(body)
    assert event["index"] == "sophos" and "sourcetype" not in event


def test_elasticsearch_checks_every_endpoint(server):
    ok = dict(endpoints=[server.url, server.url], auth_mode="api_key", api_key="key")
    assert run("elasticsearch", **ok)["status"] == "ok"
    assert [r[2]["Authorization"] for r in server.requests] == ["ApiKey key"] * 2
    assert run("elasticsearch", endpoints=[server.url], auth_mode="basic", username="u", password="p")["status"] == "ok"
    assert server.requests[-1][2]["Authorization"].startswith("Basic ")
    server.code = 401
    r = run("elasticsearch", **ok)
    assert r["status"] == "rejected" and server.url in r["message"]


def test_http_uses_the_method_and_headers(server):
    assert run("http", uri=server.url + "/in", method="put", headers={"X-Key": "secret"})["status"] == "ok"
    method, path, headers, body = server.requests[0]
    assert (method, path, headers["X-Key"], json.loads(body)) == ("PUT", "/in", "secret", destinations.TEST_EVENT)


def test_syslog(server):
    port = int(server.url.rsplit(":", 1)[1])
    assert run("syslog", host="127.0.0.1", port=port)["status"] == "ok"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        assert run("syslog", host="127.0.0.1", port=udp.getsockname()[1], mode="udp")["status"] == "ok"
        assert udp.recv(100) == destinations.TEST_EVENT["message"].encode()
    r = run("syslog", host="127.0.0.1", port=port, tls=True)
    assert r["status"] == "unreachable", "máy chủ này không nói TLS"


def test_nobody_listening_or_too_slow(monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    for kind, settings in (("http", {"uri": f"http://127.0.0.1:{port}/"}), ("syslog", {"host": "127.0.0.1", "port": port})):
        assert run(kind, **settings)["status"] == "unreachable"
    monkeypatch.setattr(destinations, "TIMEOUT", 0.2)
    with socket.socket() as slow:
        slow.bind(("127.0.0.1", 0))
        slow.listen()
        assert run("http", uri=f"http://127.0.0.1:{slow.getsockname()[1]}/")["status"] == "unreachable"
