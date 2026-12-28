"""Giả lập S3, Sophos API, SIEM và webhook cho e2e. Chỉ dùng thư viện chuẩn, chạy trong container python."""
import gzip
import http.server
import json
import os
import ssl
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

DATA = "/e2e"
STARTED = int(time.time())
RECENT = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(STARTED - 60))


def setting(name: str) -> str:
    """run.py đổi hành vi bằng cách ghi file trong ctl/."""
    with open(f"{DATA}/ctl/{name}") as f:
        return f.read().strip()


def aws_chunked(raw: bytes) -> bytes:
    """boto3 upload_file gửi body theo kiểu aws-chunked."""
    out = b""
    while raw:
        size, _, raw = raw.partition(b"\r\n")
        size = int(size.split(b";")[0], 16)
        if not size:
            break
        out, raw = out + raw[:size], raw[size + 2:]
    return out


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def body(self) -> bytes:
        if self.headers.get("transfer-encoding") != "chunked":
            return self.rfile.read(int(self.headers.get("content-length") or 0))
        out = b""
        while size := int(self.rfile.readline().split(b";")[0], 16):
            out += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return out

    def reply(self, code: int, body: bytes = b"{}", kind: str = "application/json", **headers) -> None:
        self.send_response(code)
        for key, value in {"content-type": kind, "content-length": str(len(body)), **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self) -> None:
        host, url, body = self.headers.get("host", "").split(":")[0], urlsplit(self.path), self.body()
        if host == "id.sophos.com":
            self.reply(200, b'{"access_token":"t","expires_in":3600}')
        elif url.path == "/whoami/v1":
            region = "https://api-xx01.central.sophos.com"
            self.reply(200, json.dumps({"id": "tenant-1", "idType": "tenant", "apiHosts": {"dataRegion": region}}).encode())
        elif url.path.startswith("/siem/v1/"):
            self.siem_page(url)
        elif url.path == "/audit/v1/audit-events":
            items = [{"id": f"audit-{i}", "occurredAt": RECENT, "itemType": kind, "description": "LOGIN"} for i, kind in ((1, "user"), (2, "taegis"))]
            self.reply(200, json.dumps({"items": items, "pages": {"nextKey": None}}).encode())
        elif url.path == "/graphql":
            detection = {"id": "detection-1", "status": "OPEN", "metadata": {"title": "tên có dấu", "severity": 0.1, "created_at": {"seconds": STARTED - 60}}}
            case = {"id": "case-1", "title": "tên có dấu", "updatedAt": RECENT}
            data = {"detectionSearch": {"alerts": {"list": [detection]}}} if b"detectionSearch" in body else {"cases": {"cases": [case]}}
            self.reply(200, json.dumps({"data": data}).encode())
        elif host.endswith("amazonaws.com"):
            self.s3(url.path, body)
        else:
            if self.headers.get("content-encoding") == "gzip":
                body = gzip.decompress(body)
            with open(f"{DATA}/received/{url.path.strip('/').replace('/', '_') or 'root'}.log", "ab") as f:
                f.write(body.rstrip(b"\n") + b"\n")
            if key := self.headers.get("x-api-key"):
                with open(f"{DATA}/received/api-key", "w") as f:
                    f.write(key)
            self.reply(200)

    do_GET = do_POST = do_PUT = handle_any

    def siem_page(self, url) -> None:
        """Hai log ở trang đầu, một trang rỗng, rồi hết. cursor do bên gọi giữ."""
        kind, page = url.path.split("/")[-1], int(parse_qs(url.query).get("cursor", ["0"])[0])
        items = [{"id": f"{kind}-{i}", "name": "tên có dấu", "message": "M"} for i in (1, 2)] if page == 0 else []
        self.reply(200, json.dumps({"items": items, "has_more": page < 2, "next_cursor": str(min(page + 1, 3))}).encode())

    def s3(self, path: str, body: bytes) -> None:
        code = int(setting("s3"))
        if self.headers.get("x-amz-decoded-content-length"):
            body = aws_chunked(body)
        with open(f"{DATA}/received/s3.log", "a") as f:
            f.write(f"{code} {len(body)} {path}\n")
        if code != 200:
            self.reply(code, b'<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>x</Message></Error>', "application/xml")
            return
        target = f"{DATA}/s3/{path.removeprefix('/e2e-logs').lstrip('/')}"
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as f:
            f.write(body)
        self.reply(200, b"", ETag='"x"')


tls = http.server.ThreadingHTTPServer(("", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(f"{DATA}/pki/fake.crt", f"{DATA}/pki/fake.key")
tls.socket = context.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=tls.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("", 9000), Handler).serve_forever()
