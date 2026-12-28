#!/usr/bin/env python3
"""Chạy thử toàn hệ thống bằng Docker, với S3, Sophos, SIEM và webhook giả lập.

    sudo python3 e2e/run.py          # khoảng 13 phút
    sudo python3 e2e/run.py --ui     # thêm phần giao diện, cần Node.js và Playwright

Cần Linux, Docker Compose, openssl và quyền root (setup.sh cần). Mọi thứ nằm trong một thư mục tạm và project
Docker riêng, không đụng tới bản đang chạy trên cùng máy.
"""
import argparse
import glob
import gzip
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PROJECT = "slc-e2e"
URL = "https://localhost:18443"
IP = {"fw-a": "172.31.78.21", "fw-b": "172.31.78.22"}
PASSWORD = "root-password"
failures = []


# ---------- Công cụ ----------

def sh(*args, **kwargs) -> str:
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, **kwargs)
    if r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))[:200]}\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    return r.stdout.strip()


def check(name: str, ok, info="") -> None:
    print("ĐẠT " if ok else "HỎNG", name, "" if ok else info, flush=True)
    if not ok:
        failures.append(name)


def wait(condition, seconds: float = 40):
    """Trả về giá trị đầu tiên khác rỗng của condition, hoặc None khi hết giờ."""
    end = time.time() + seconds
    while time.time() < end:
        try:
            if value := condition():
                return value
        except (OSError, KeyError, IndexError, ValueError, TypeError, StopIteration, RuntimeError):  # app hoặc Vector đang khởi động lại
            pass
        time.sleep(0.5)
    return None


class Api:
    def __init__(self, ca: Path):
        context = ssl.create_default_context(cafile=ca)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def raw(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
        request = urllib.request.Request(URL + path, method=method, data=body, headers=headers or {})
        try:
            with self.opener.open(request, timeout=60) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def __call__(self, method: str, path: str, body=None):
        data = None if body is None else json.dumps(body).encode()
        code, content = self.raw(method, path, data, {"content-type": "application/json"})
        return code, json.loads(content or b"null")


class Rig:
    def __init__(self, root: Path):
        self.root, self.app, self.logs = root, root / "app", root / "logs"
        self.key = root / "key"
        self.env = {**os.environ, "E2E_DIR": str(root), "COMPOSE_PROJECT_NAME": PROJECT}

    def compose(self, *args) -> str:
        files = ["-f", self.app / "docker-compose.yml", "-f", self.app / "e2e/compose.yml"]
        if "docker-compose.lxc.yml" in (self.app / ".env").read_text():
            files += ["-f", self.app / "docker-compose.lxc.yml"]
        return sh("docker", "compose", *files, *args, cwd=self.app, env=self.env)

    def python(self, service: str, code: str) -> str:
        return sh("docker", "exec", f"{PROJECT}-{service}-1", "python", "-c", code)

    def prepare(self) -> None:
        shutil.copytree(REPO, self.app, ignore=shutil.ignore_patterns(
            ".git", ".env", "app-data", "shared-config", "tls", ".venv", "node_modules", "__pycache__"))
        for name in ("ctl", "s3", "received", "pki", "logs", "app/app-data"):
            (self.root / name).mkdir()
        shutil.copy(REPO / "e2e/fake.py", self.root)
        self.s3_replies(200)
        self.make_pki()
        # tmpfs nhỏ để thử đầy đĩa mà không đụng tới đĩa thật.
        sh("mount", "-t", "tmpfs", "-o", "size=8m", "tmpfs", self.app / "app-data")
        self.admin_token = secrets.token_hex(32)
        example = (REPO / ".env.example").read_text()
        for key, value in {
            "ADMIN_TOKEN": self.admin_token, "SESSION_SECRET": secrets.token_hex(32),
            "LOCAL_LOG_DIR": self.logs, "COLLECTOR_FQDN": "collector.test", "SECRET_KEY_DIR": self.key,
        }.items():
            example = "\n".join(f"{key}={value}" if line.startswith(f"{key}=") else line for line in example.splitlines())
        (self.app / ".env").write_text(example + "\nCOMPOSE_PROFILES=containers\n")
        (self.app / "app-data/state.json").write_text(json.dumps(OLD_STATE))

    def make_pki(self) -> None:
        """CA của các máy chủ giả lập, và CA riêng của từng Firewall."""
        pki = self.root / "pki"

        def issue(ca: str, name: str, san: str = "") -> None:
            if not (pki / f"{ca}.key").exists():
                sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={ca}",
                   "-addext", "keyUsage=critical,keyCertSign", "-keyout", pki / f"{ca}.key", "-out", pki / f"{ca}.crt")
            sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}", "-keyout", pki / f"{name}.key", "-out", pki / "csr")
            (pki / "ext").write_text(f"basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n{san and 'subjectAltName=' + san}\n")
            sh("openssl", "x509", "-req", "-in", pki / "csr", "-CA", pki / f"{ca}.crt", "-CAkey", pki / f"{ca}.key", "-days", "2",
               "-set_serial", secrets.randbits(60), "-extfile", pki / "ext", "-out", pki / f"{name}.crt")

        names = ("*.s3.ap-southeast-1.amazonaws.com", "s3.ap-southeast-1.amazonaws.com", "*.sophos.com", "*.central.sophos.com", "*.taegis.sophos.com")
        issue("fake-ca", "fake", ",".join(f"DNS:{n}" for n in names))
        for name in ("fw-a", "fw-b", "stranger"):
            issue(f"{name}-ca", name)

    def s3_replies(self, code: int) -> None:
        (self.root / "ctl/s3").write_text(str(code))

    def remove(self) -> None:
        self.compose("down", "-v", "--remove-orphans", "-t", "5")
        sh("umount", self.app / "app-data")
        shutil.rmtree(self.root)

    # ---------- Gửi và đọc log ----------

    def send(self, client: str, marker: str, device: str = "", count: int = 1, tcp: bool = False, text: str = "") -> None:
        line = text or f'<30>device_name="FW {client}" {f"device_id={device} " if device else ""}log_type="Firewall" src_ip="10.0.0.5" marker="{marker}"'
        self.python(client, f"""
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if {tcp} else socket.SOCK_DGRAM)
s.connect(("vector", 514))
for _ in range({count}): s.send({line.encode()!r} + (b"\\n" if {tcp} else b""))
s.close()""")

    def send_tls(self, client: str, marker: str, device: str, cert: str = "") -> None:
        self.python(client, f"""
import socket, ssl
c = ssl.create_default_context(cafile="/e2e/app/tls/server/ca.crt")
if {cert!r}: c.load_cert_chain("/e2e/pki/{cert}.crt", "/e2e/pki/{cert}.key")
try:
    s = c.wrap_socket(socket.create_connection(("vector", 6514)), server_hostname="collector.test")
    s.sendall(b'<30>device_id={device} log_type="Firewall" marker="{marker}"\\n')
    s.settimeout(1); s.recv(1)
except OSError: pass""")

    @staticmethod
    def rows(pattern: str) -> list[dict]:
        out = []
        for path in glob.glob(pattern, recursive=True):
            raw, text = Path(path).read_bytes(), b""
            while raw:
                d = zlib.decompressobj(31)
                try:
                    text += d.decompress(raw)
                except zlib.error:  # Vector đang ghi dở
                    break
                raw = d.unused_data
            out += [json.loads(line) for line in text.split(b"\n") if line.startswith(b"{") and line.endswith(b"}")]
        return out

    def in_s3(self, stream: str = "firewall") -> list[dict]:
        return self.rows(f"{self.root}/s3/p/{stream}-logs/**/*.gz")

    def source_of(self, marker: str) -> set[str]:
        return {r["collector_source"] for r in self.in_s3() if r.get("sophos", {}).get("marker") == marker}

    def hooks(self) -> list[dict]:
        path = self.root / "received/hook.log"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


SMALL = {"firewall": 268435488, "central": 268435488}
S3_SETTINGS = {
    "bucket": "e2e-logs", "region": "ap-southeast-1", "key_prefix": "p", "auth_mode": "static",
    "access_key_id": "AKIAE2EFAKE", "secret_access_key": "E2ESECRETS3", "batch_max_bytes": 10485760, "batch_timeout_secs": 3,
}
# Bản dùng schema 2 đang chạy, một Firewall khai báo bằng IP.
OLD_STATE = {
    "schema_version": 2, "last_revision": 1, "centrals": [],
    "firewall": {"sources": [{"id": "fw-a", "name": "Hà Nội", "ip": IP["fw-a"], "enabled": True}]},
    "local_storage": {"enabled": True},
    "destinations": [{
        "id": "s3-main", "type": "aws_s3", "role": "primary", "enabled": True, "revision": 1,
        "buffer": {"max_size_bytes": SMALL}, "settings": S3_SETTINGS,
    }],
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ui", action="store_true", help="thử cả giao diện bằng Playwright")
    parser.add_argument("--no-build", action="store_true", help=f"dùng image {PROJECT}-web-collector có sẵn")
    parser.add_argument("--keep", action="store_true", help="giữ lại container và thư mục tạm để xem lỗi")
    args = parser.parse_args()
    if os.geteuid():
        sys.exit("Cần quyền root: sudo python3 e2e/run.py")
    if sh("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}"):
        sys.exit(f"Lần chạy trước còn container. Xoá bằng: docker compose -p {PROJECT} down -v")

    rig = Rig(Path(tempfile.mkdtemp(prefix="slc-e2e-")))
    print("Thư mục tạm:", rig.root)
    try:
        rig.prepare()
        sh("bash", rig.app / "setup.sh", stdin=subprocess.DEVNULL)
        files = [rig.app / f for f in (".env", "shared-config/vector.yaml", "shared-config/secrets/http_token", "tls/server/server.crt")] + [rig.key / "runtime.dat"]
        before = [f.read_bytes() for f in files]
        sh("bash", rig.app / "setup.sh", stdin=subprocess.DEVNULL)
        check("chạy setup.sh lần hai không ghi đè gì", before == [f.read_bytes() for f in files])
        crt = rig.app / "tls/server/server.crt"
        check("certificate máy chủ hạn 820 ngày và do CA của collector ký",
              sh("openssl", "x509", "-in", crt, "-noout", "-checkend", 819 * 86400) and
              subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-checkend", str(825 * 86400)], capture_output=True).returncode == 1 and
              sh("openssl", "verify", "-CAfile", rig.app / "tls/server/ca.crt", crt))
        rig.compose("up", "-d", "--no-build" if args.no_build else "--build")
        Scenarios(rig).run(args.ui)
    except Exception as e:
        failures.append(repr(e))
        raise
    finally:
        if failures:
            print(subprocess.run(f"docker logs {PROJECT}-web-collector-1 2>&1 | grep -v '^INFO: ' | tail -30; docker logs {PROJECT}-vector-1 2>&1 | grep -E 'ERROR|WARN' | tail",
                                 shell=True, capture_output=True, text=True).stdout)
        if not args.keep:
            rig.remove()
    print(f"\n{len(failures)} mục hỏng" if failures else "\nTất cả đều đạt")
    sys.exit(bool(failures))


class Scenarios:
    def __init__(self, rig: Rig):
        self.rig = rig
        self.api = Api(rig.app / "tls/server/ca.crt")

    def status(self) -> dict:
        return self.api("GET", "/api/status")[1]

    def alert_codes(self) -> set[str]:
        return {a["code"] for a in self.status()["alerts"]}

    def sink(self, name: str) -> dict:
        return next(s for s in self.status()["sinks"] if s["name"] == name)

    def reloads(self) -> float:
        text = self.rig.python("web-collector", "import urllib.request as u; print(u.urlopen('http://vector:9598/metrics').read().decode())")
        return sum(float(line.split()[1]) for line in text.splitlines() if line.startswith("vector_reloaded_total"))

    def apply(self, method: str, path: str, body=None):
        """Gọi API rồi đợi Vector nạp cấu hình mới."""
        before = self.reloads()
        code, content = self.api(method, path, body)
        if code >= 400 or not wait(lambda: self.reloads() > before):
            raise RuntimeError(f"{method} {path}: HTTP {code} {content}, hoặc Vector không nạp cấu hình")
        time.sleep(1)
        return content

    def firewalls(self, sources: list[dict], **ports) -> None:
        self.apply("PUT", "/api/firewall", {"sources": sources, **ports})

    def ready(self) -> None:
        check("app và Vector chạy", wait(lambda: self.api("GET", "/healthz")[0] == 200 and self.login() and self.status()["vector_healthy"], 90))

    def login(self) -> bool:
        if self.api("POST", "/api/login", {"username": "root", "password": PASSWORD})[0] == 200:
            return True
        return self.api("POST", "/api/recover", {"token": self.rig.admin_token, "username": "root", "password": PASSWORD})[0] == 200

    def run(self, ui: bool) -> None:
        check("chưa đăng nhập thì trả 401", wait(lambda: self.api("GET", "/api/status")[0] == 401, 60))
        self.ready()
        self.upgrade()
        self.unknown_firewalls()
        self.log_formats()
        self.central()
        self.access()
        self.secrets_at_rest()
        self.reboot()
        self.lost_key()
        self.monitoring()
        self.live_view()
        self.system_logs()
        self.diagnose()
        self.floods()
        self.full_app_disk()
        self.tls()
        if ui:
            self.browser()
        self.s3_outage()
        self.report()
        self.vector_killed()
        self.restore()
        logs = subprocess.run(["docker", "logs", f"{PROJECT}-web-collector-1"], capture_output=True, text=True)
        # full_app_disk cố ý làm đầy đĩa, lost_key cố ý bỏ khoá, nên các lỗi này là đúng.
        odd = [t for t in (logs.stdout + logs.stderr).split("Traceback")[1:] if not re.search("No space left|disk is full|disk I/O error|file khoá", t)]
        check("log của app không có lỗi lạ", not odd, "".join(odd)[-1500:])

    def upgrade(self) -> None:
        # Vector đã nạp cấu hình do app chuyển đổi từ bản cũ. Có thể phải qua một lần ghi lại file.
        wait(lambda: self.sink("s3_firewall"), 90)
        self.rig.send("fw-a", "nang-cap", "SER-A", 3)
        check("nâng cấp từ schema 2, Firewall cũ vẫn nhận log", wait(lambda: self.rig.source_of("nang-cap") == {"fw-a"}))

    def unknown_firewalls(self) -> None:
        rig = self.rig
        self.firewalls([{"id": "fw-a", "name": "Hà Nội", "ips": [IP["fw-a"]], "device_ids": ["SER-A"]}])
        rig.send("fw-a", "nat", "SER-A2", 4)
        rig.send("fw-b", "la", "SER-B", 4, tcp=True)
        check("thiết bị lạ hiện trong danh sách chờ", wait(lambda: self.status()["pending"] == 2))
        device = next(d for d in self.api("GET", "/api/firewall/pending")[1] if d["ip"] == IP["fw-b"])
        check("có tên, Device ID và tối đa 3 mẫu log", (device["name"], device["device_id"], len(device["samples"])) == ("FW fw-b", "SER-B", 3), device)
        self.apply("POST", "/api/firewall/decide", {"ip": IP["fw-b"], "device_id": "SER-B", "action": "allow", "id": "fw-b"})
        self.apply("POST", "/api/firewall/decide", {"ip": IP["fw-a"], "device_id": "SER-A2", "action": "merge", "id": "fw-a"})
        rig.send("fw-b", "la-2", "SER-B")
        rig.send("fw-a", "nat-2", "SER-A2")
        check("cho phép và gộp có hiệu lực", wait(lambda: rig.source_of("la-2") == {"fw-b"} and rig.source_of("nat-2") == {"fw-a"}))
        check("log trước khi cho phép không được lưu", not rig.source_of("la") and not rig.source_of("nat"))

    def log_formats(self) -> None:
        rig = self.rig
        for i, head in enumerate(("<30>", "<30>Dec 25 10:00:00 fw1 ")):
            for tcp in (False, True):
                rig.send("fw-a", "", text=f'{head}device_name="SFW" device_id=SER-A log_type="Firewall" src_ip="10.0.0.5" marker="dang-{i}{tcp}"', tcp=tcp)
        rows = lambda: [r["sophos"] for r in rig.in_s3() if r.get("sophos", {}).get("marker", "").startswith("dang-")]
        check("các dạng header syslog cho kết quả giống nhau", wait(lambda: len(rows()) == 4)
              and all(r["device_name"] == "SFW" and r["src_ip"] == "10.0.0.5" for r in rows()), rows())
        self.firewalls([{**s, "device_ids": []} for s in self.api("GET", "/api/firewall")[1]["sources"]])
        rig.send("fw-a", "", text="garbage no kv here")
        check("log không parse được vẫn được lưu", wait(lambda: any(r.get("parse_error") and "garbage" in r["message"] for r in rig.in_s3())))

    def central(self) -> None:
        rig = self.rig
        for name in ("hq", "branch"):
            self.apply("POST", "/api/centrals", {"id": name, "client_id": f"{name}-id", "client_secret": f"E2ESECRET{name}", "poll_interval_sec": 60})
        found = lambda: sorted((r["collector_source"], r["id"]) for r in rig.in_s3("central"))
        check("hai Central, mỗi nguồn có đủ năm loại log", wait(lambda: len(found()) == 14), found())
        self.api("POST", "/api/centrals/hq/sync")
        time.sleep(8)
        check("chu kỳ thứ hai không trùng log", len(found()) == 14, found())
        kinds = sorted({path.split("type%3D")[1].split("/")[0] for path in glob.glob(f"{rig.root}/s3/p/central-logs/source%3Dhq/**/*.gz", recursive=True)})
        check("mỗi loại log Central một thư mục trên S3", kinds == ["central_alert", "central_audit", "central_case", "central_detection", "central_event"], kinds)
        local = lambda: {(s["source"], s["type"]) for s in self.api("GET", "/api/local-storage/stats")[1]["sources"] if s["stream"] == "central"}
        check("và một thư mục trên Local", wait(lambda: {("hq", k) for k in kinds} <= local()), local())
        rig.compose("stop", "vector")
        self.api("POST", "/api/centrals/hq/reset-cursor")
        self.api("POST", "/api/centrals/hq/sync")
        cursors = lambda: json.loads((rig.app / "app-data/state.json").read_text())["centrals"][0]["cursors"]
        error = wait(lambda: next(c for c in self.status()["centrals"] if c["id"] == "hq")["last_error"])
        check("Vector dừng thì cursor không tiến", error and not cursors()["events"], (error, cursors()))
        rig.compose("start", "vector")
        # Gọi lại nhiều lần, vì Vector cần vài giây mới mở cổng.
        ok = wait(lambda: self.api("POST", "/api/centrals/hq/sync") and len(found()) == 21, 60)
        check("Vector chạy lại thì lấy đủ log", ok, found())

    def access(self) -> None:
        rig, api = self.rig, self.api
        dest = api("GET", "/api/destinations")[1][0]
        before = self.reloads()
        for seconds in (4, 5, 2):
            dest["settings"]["batch_timeout_secs"] = seconds
            api("PUT", "/api/destinations/s3-main", dest)
            time.sleep(4)
        check("lưu ba lần liên tiếp, Vector nạp đủ ba lần", wait(lambda: self.reloads() - before == 3), self.reloads() - before)
        big = {**dest, "buffer": {"max_size_bytes": {"firewall": 2**50, "central": 2**40}}}
        code, reloads = api("PUT", "/api/destinations/s3-main", big), self.reloads()
        check("buffer lớn hơn ổ thì bị từ chối, Vector giữ nguyên cấu hình", code[0] == 422 and "Các buffer cần" in str(code[1])
              and "1125899906842624" not in (rig.app / "shared-config/vector.yaml").read_text() and self.reloads() == reloads, code)
        config = api("GET", "/api/config")[1]["yaml"]
        check("trang cấu hình không lộ secret", "E2ESECRET" not in config and "e2e-logs" in config)
        code = """
import urllib.request as u, urllib.error
for token in (open("/app/config/secrets/http_token").read(), "sai", "SECRET[files.http_token]"):
    r = u.Request("http://vector:8080/ingest", b'{"sophos_source":"central_event"}\\n', {"Authorization": "Bearer " + token})
    try: print(u.urlopen(r).status)
    except urllib.error.HTTPError as e: print(e.code)"""
        check("/ingest chỉ nhận đúng token", rig.python("web-collector", code).split() == ["200", "401", "401"])
        api("POST", "/api/users", {"username": "xem", "password": "viewer-password", "role": "viewer"})
        viewer = Api(rig.app / "tls/server/ca.crt")
        viewer("POST", "/api/login", {"username": "xem", "password": "viewer-password"})
        codes = [viewer(m, p, b)[0] for m, p, b in (
            ("GET", "/api/status", None), ("GET", "/api/config", None), ("GET", "/api/firewall/pending", None), ("PUT", "/api/firewall", {"sources": []}))]
        check("Viewer chỉ xem được trạng thái", codes == [200, 403, 403, 403], codes)

    def secrets_at_rest(self) -> None:
        """Secret của đích đổi trên UI mà Vector không phải khởi động lại, và ngoài vector.yaml thì không file nào giữ bản đọc được."""
        rig, name = self.rig, f"{PROJECT}-vector-1"
        started = lambda: sh("docker", "inspect", "-f", "{{.State.StartedAt}}", name)
        before, key_file = started(), rig.root / "received/api-key"
        http = {"id": "siem", "type": "http", "settings": {"uri": "http://fake:9000/siem", "headers": {}}}
        for method, path, value in (("POST", "/api/destinations", '''E2ESECRET'a"b: #$HOME\\n{}'''), ("PUT", "/api/destinations/siem", "E2ESECRETmoi")):
            http["settings"]["headers"] = {"X-Api-Key": value}
            self.apply(method, path, http)
            rig.send("fw-a", "doi-secret", "SER-A")
            check("đích nhận đúng secret, kể cả ký tự đặc biệt", wait(lambda: key_file.read_text() == value), key_file.exists() and key_file.read_text())
        check("đổi secret trên UI thì Vector không khởi động lại", started() == before)
        places = [p for d in ("app-data", "shared-config") for p in (rig.app / d).rglob("*") if p.is_file()]
        text = {str(p): p.read_bytes() for p in places}
        for service in ("vector", "web-collector"):
            text[f"inspect {service}"] = sh("docker", "inspect", f"{PROJECT}-{service}-1").encode()
            r = subprocess.run(["docker", "logs", f"{PROJECT}-{service}-1"], capture_output=True)
            text[f"logs {service}"] = r.stdout + r.stderr
        leaks = [name for name, content in text.items() if b"E2ESECRET" in content or b"AKIAE2EFAKE" in content]
        config = rig.app / "shared-config/vector.yaml"  # Vector tự chạy được khi app hỏng, nên file này giữ secret của các đích
        check("chỉ vector.yaml có secret đọc được", leaks == [str(config)] and len(text) > 6, leaks)
        mounts = {s: sh("docker", "inspect", "-f", "{{range .Mounts}}{{.Source}}:{{.RW}} {{end}}", f"{PROJECT}-{s}-1").split() for s in ("vector", "web-collector", "docker-proxy")}
        check("chỉ web-collector thấy khoá, và chỉ đọc", [s for s, m in mounts.items() if any(str(rig.key) in x for x in m)] == ["web-collector"]
              and f"{rig.key}:false" in mounts["web-collector"], mounts)
        modes = [(p.stat().st_mode & 0o777, p.stat().st_uid) for p in (rig.key, rig.key / "runtime.dat", config)]
        check("chỉ user của app và root đọc được khoá và vector.yaml", modes == [(0o700, 65532), (0o400, 65532), (0o600, 65532)], modes)

    def reboot(self) -> None:
        """Máy chủ khởi động lại mà app không chạy được: Vector phải tự nhận log, dù các đích có secret."""
        rig, name = self.rig, f"{PROJECT}-vector-1"
        in_local = lambda marker: any(r.get("sophos", {}).get("marker") == marker for r in rig.rows(f"{rig.logs}/**/*.gz"))

        def alone(marker: str) -> bool:
            began = time.time()
            rig.compose("start", "vector")
            in_s3 = wait(lambda: rig.send("fw-a", marker, "SER-A") or rig.source_of(marker), 60)
            print(f"      log đầu tiên tới S3 {time.time() - began:.0f} giây sau khi chạy Vector")
            restarts = sh("docker", "inspect", "-f", "{{.RestartCount}}", name)
            rig.compose("stop", "vector")  # dừng thì Vector mới ghi hết phần gzip còn trong bộ nhớ ra file Local
            return in_s3 and in_local(marker) and restarts == "0"

        self.apply("POST", "/api/destinations", {"id": "splunk", "type": "splunk_hec", "settings": {"endpoint": "http://fake:9000", "token": "E2ESECRETSPLUNK"}})
        kinds = {d["type"] for d in self.api("GET", "/api/destinations")[1]}
        rig.compose("stop", "vector", "web-collector")
        check("máy khởi động lại, app dừng, có S3 + HTTP + Splunk: Vector vẫn ghi Local và S3", kinds == {"aws_s3", "http", "splunk_hec"} and alone("app-dung"), kinds)
        key = rig.key / "runtime.dat"
        good = key.read_bytes()
        key.unlink()
        rig.compose("start", "web-collector")
        wait(lambda: int(sh("docker", "inspect", "-f", "{{.RestartCount}}", f"{PROJECT}-web-collector-1")) > 0)
        check("app hỏng, chạy lại liên tục: Vector vẫn ghi Local và S3", alone("app-hong"))
        rig.compose("stop", "web-collector")
        key.write_bytes(good)
        os.chown(key, 65532, 65532)
        key.chmod(0o400)
        rig.compose("start", "web-collector", "vector")
        self.ready()
        check("app chạy lại", wait(lambda: self.status()["vector_healthy"], 60))
        self.apply("DELETE", "/api/destinations/splunk")
        rig.compose("restart", "vector")
        check("chỉ Vector khởi động lại", wait(lambda: self.saved("vector-restart"), 60))

    def lost_key(self) -> None:
        rig, key, state = self.rig, self.rig.key / "runtime.dat", self.rig.app / "app-data/state.json"
        good, logs = key.read_bytes(), lambda: subprocess.run(["docker", "logs", "--tail", "40", f"{PROJECT}-web-collector-1"], capture_output=True, text=True).stderr
        for what, content, message in (("mất", None, "Không đọc được file khoá"), ("sai", secrets.token_bytes(32), "sai file khoá")):
            rig.compose("stop", "web-collector")
            before = state.read_bytes()
            key.unlink(missing_ok=True)
            if content:
                key.write_bytes(content)
                os.chown(key, 65532, 65532)
            rig.compose("start", "web-collector")
            check(f"{what} khoá: app dừng, báo rõ, giữ nguyên state.json", wait(lambda: message in logs()) and state.read_bytes() == before, logs()[-500:])
            if not content:
                refused = subprocess.run(["bash", str(rig.app / "setup.sh")], stdin=subprocess.DEVNULL, capture_output=True, text=True)
                check("setup.sh không tạo khoá mới đè lên dữ liệu đã mã hoá", refused.returncode == 1 and not key.exists(), refused.stderr)
        check("trong lúc đó Vector vẫn lưu log", self.saved("mat-khoa"))
        rig.compose("stop", "web-collector")
        key.write_bytes(good)
        os.chown(key, 65532, 65532)
        key.chmod(0o400)
        rig.compose("start", "web-collector")
        self.ready()
        self.apply("DELETE", "/api/destinations/siem")
        check("trả lại khoá thì dùng tiếp được", [d["id"] for d in self.api("GET", "/api/destinations")[1]] == ["s3-main"])

    def monitoring(self) -> None:
        host = wait(lambda: self.status()["host"])
        total = int(Path("/proc/meminfo").read_text().split()[1]) * 1024
        check("số liệu đúng là của máy chủ", host and host["memory_total"] == total and host["cpus"] == os.cpu_count(), host)
        names = wait(lambda: {c["service"]: c for c in self.status()["containers"]})
        check("thấy các container của project, có CPU và RAM", names and {"vector", "web-collector", "docker-proxy"} <= set(names)
              and names["vector"].get("memory_limit") == 2 * 1024**3, names)
        probe = lambda service: self.rig.python(service, """
import urllib.request as u, urllib.error, json
base = "http://docker-proxy:2375"
def code(path, method="GET"):
    try: return u.urlopen(u.Request(base + path, method=method), timeout=5).status
    except urllib.error.HTTPError as e: return e.code
    except OSError: return 0
i = json.load(u.urlopen(base + "/containers/json"))[0]["Id"]
print(code("/containers/json"), *(code(p) for p in (f"/containers/{i}/json", f"/containers/{i}/archive?path=/etc", f"/containers/{i}/logs?stdout=1", "/images/json", "/info")),
      code(f"/containers/{i}/restart", "POST"), code(f"/containers/{i}", "DELETE"))""")
        codes = probe("web-collector").split()
        by_name = self.rig.python("web-collector", f"""
import urllib.request as u, urllib.error
for name in ("{PROJECT}-vector-1", "{PROJECT}-fake-1", "{PROJECT}-vector-1/../{PROJECT}-fake-1"):
    try: print(u.urlopen("http://docker-proxy:2375/containers/" + name + "/logs?stdout=1&tail=1", timeout=5).status)
    except urllib.error.HTTPError as e: print(e.code)""").split()
        check("proxy chỉ cho đọc log của ba container của collector", by_name == ["200", "403", "403"], by_name)
        check("proxy chặn mọi lệnh khác của Docker", codes[0] == "200" and set(codes[1:]) <= {"403", "405"}, codes)
        try:
            probe("fw-a")
            check("container khác không gọi được proxy", False)
        except RuntimeError:
            check("container khác không gọi được proxy", True)

    def live_view(self) -> None:
        rig, path = self.rig, "/api/firewall/fw-a/live"
        config = lambda: (rig.app / "shared-config/vector.yaml").read_text()
        before = config()
        self.apply("POST", path)
        rig.send("fw-a", "truc-tiep", "SER-A")
        rig.send("fw-a", "", text="khong phai key value")
        rig.send("fw-b", "khong-xem", "SER-B")
        rows = wait(lambda: len(r := self.api("GET", path)[1]["lines"]) == 2 and r)
        good, broken = (next((r for r in rows or [] if r["parsed"] is ok), {}) for ok in (True, False))
        check("xem trực tiếp: log thô cạnh kết quả parse, chỉ của Firewall đã chọn",
              rows and 'marker="truc-tiep"' in good["raw"] and good["fields"]["marker"] == "truc-tiep" and good["ip"] == IP["fw-a"]
              and broken["raw"] == "khong phai key value" and not broken["fields"], rows)
        self.apply("DELETE", path)
        check("dừng xem thì cấu hình Vector trở lại như cũ", config() == before)
        check("log vẫn được lưu bình thường trong lúc xem", wait(lambda: rig.source_of("truc-tiep") == {"fw-a"}))

    def system_logs(self) -> None:
        read = lambda query="": self.api("GET", "/api/logs?" + query)[1]
        r = read()
        text = lambda r: "\n".join(row["text"] for row in r["rows"])
        check("nhật ký có đủ ba container", {row["service"] for row in r["rows"]} == {"web-collector", "vector", "docker-proxy"} and not r["missing"], r["missing"])
        check("nhật ký ghi thay đổi cấu hình và kết quả nạp", all(t in text(r) for t in ("Sửa đích", "Vector đã nạp cấu hình mới", "sync xong")), text(r)[:1500])
        check("lọc theo mức và container", {(row["service"], row["level"]) for row in read("service=web-collector&level=WARNING")["rows"]} <= {("web-collector", "WARNING"), ("web-collector", "ERROR")})
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", f"{PROJECT}-web-collector-1")
        Path(f"/proc/{pid}/fd/1").write_text("INFO thu: E2ESECRETS3 E2ESECREThq\n")
        found = wait(lambda: [row["text"] for row in read("search=thu:")["rows"]])
        check("secret trong nhật ký được che", found == ["thu: ******** ********"], found)
        code, content = self.api.raw("GET", "/api/logs.txt")
        check("tải nhật ký, không lộ secret", code == 200 and b"E2ESECRET" not in content and content.count(b"\n") > 20)
        self.api("POST", "/api/logs/debug", {"on": True})
        check("bật DEBUG thì có thêm chi tiết", wait(lambda: any(row["level"] == "DEBUG" for row in read("level=DEBUG&service=web-collector")["rows"])))
        self.api("POST", "/api/logs/debug", {"on": False})

    def diagnose(self) -> None:
        rig = self.rig
        env = {**rig.env, "COMPOSE_FILE": f"{rig.app}/docker-compose.yml:{rig.app}/e2e/compose.yml"}

        def run() -> tuple[int, list[str], bytes]:
            r = subprocess.run(["bash", str(rig.app / "diagnose.sh")], capture_output=True, text=True, env=env)
            path = sorted(rig.app.glob("diagnose-*.tar.gz"))[-1]
            with tarfile.open(path) as tar:
                content = b"".join(tar.extractfile(m).read() for m in tar if m.isfile())
            private = path.stat().st_mode & 0o077 == 0
            path.unlink()
            return r.returncode, [line for line in r.stdout.splitlines() if line.startswith("LỖI")] + ([] if private else ["file đọc được bởi user khác"]), content

        # Bộ thử không mở cổng nào của Vector ra máy chủ, nên bốn dòng về cổng là đúng.
        _, errors, content = run()
        check("diagnose.sh không báo lỗi thừa", all("Cổng " in e or "rmem_max" in e or "Kernel" in e or "Đĩa" in e for e in errors), errors)
        known = [b"E2ESECRET", b"AKIAE2EFAKE", rig.admin_token.encode(), (rig.app / "shared-config/secrets/http_token").read_bytes()]
        check("file kết quả có log và không có secret", b"vector::app" in content and b"fw_gate" in content and not any(k in content for k in known),
              [k[:9] for k in known if k in content])
        path = rig.app / "shared-config/vector.yaml"
        good = path.read_bytes()
        rig.compose("stop", "web-collector")
        path.write_bytes(good.replace(b"%slc.blocked = false", b"%slc.blocked = khong_co("))
        code, errors, content = run()
        path.write_bytes(good)
        rig.compose("start", "web-collector")
        self.ready()
        check("chỉ ra đúng chỗ hỏng khi UI không chạy", code == 1 and any("web-collector" in e for e in errors)
              and any("Cấu hình Vector không hợp lệ" in e for e in errors) and b"khong_co" in content, errors)

    def floods(self) -> None:
        """Từ fw-b, để khoá đăng nhập theo IP không ảnh hưởng tới các bước khác."""
        codes = self.rig.python("fw-b", """
import collections, concurrent.futures as f, json, ssl, urllib.request as u, urllib.error
context = ssl._create_unverified_context()
def attempt(i):
    r = u.Request("https://web-collector:8443/api/login", json.dumps({"username": "ke-la", "password": f"sai-{i}"}).encode(), {"content-type": "application/json"})
    try: return u.urlopen(r, context=context, timeout=30).status
    except urllib.error.HTTPError as e: return e.code
with f.ThreadPoolExecutor(60) as pool: print(json.dumps(collections.Counter(pool.map(attempt, range(200)))))""")
        check("200 lần đăng nhập sai cùng lúc: chỉ 5 lần được thử", json.loads(codes) == {"401": 5, "429": 195}, codes)
        check("chưa mất log UDP thì không báo", "udp_dropped" not in self.alert_codes())
        self.rig.send("fw-b", "don-dap", "SER-B", 60_000)
        check("mất log UDP thì có cảnh báo", wait(lambda: "udp_dropped" in self.alert_codes()), self.alert_codes())

    def full_app_disk(self) -> None:
        rig, filler = self.rig, self.rig.app / "app-data/day-dia"
        self.firewalls([{"id": name, "ips": [IP[name]], "device_ids": [device]} for name, device in (("fw-a", "SER-A"), ("fw-b", "SER-B"))])
        with open(filler, "wb", buffering=0) as f:  # có buffer thì close() lại báo đĩa đầy
            try:
                while True:
                    f.write(b"x" * 4096)
            except OSError:
                pass
        rig.send("fw-b", "x", "SER-DAY-DIA", 3)
        check("đĩa đầy vẫn thấy Firewall lạ", wait(lambda: self.status()["pending"] == 1))
        check("đĩa đầy thì có cảnh báo", wait(lambda: "data_unwritable" in self.alert_codes(), 75), self.alert_codes())
        rig.send("fw-b", "x", "SER-DAY-DIA-2", 3)
        check("sau khi ghi lỗi vẫn nhận Firewall lạ tiếp theo", wait(lambda: self.status()["pending"] == 2))
        check("log đã cho phép vẫn được lưu", self.saved("day-dia"))
        filler.unlink()
        check("có chỗ trống thì hết cảnh báo", wait(lambda: "data_unwritable" not in self.alert_codes(), 90), self.alert_codes())
        rig.compose("restart", "web-collector")
        self.ready()
        check("danh sách chờ còn nguyên sau khi khởi động lại", wait(lambda: self.status()["pending"] == 2), self.status()["pending"])
        for device in ("SER-DAY-DIA", "SER-DAY-DIA-2"):
            self.api("POST", "/api/firewall/decide", {"ip": IP["fw-b"], "device_id": device, "action": "deny"})

    def saved(self, marker: str) -> bool:
        self.rig.send("fw-a", marker, "SER-A", 2)
        return bool(wait(lambda: self.rig.source_of(marker) == {"fw-a"}))

    def tls(self) -> None:
        rig, ca = self.rig, lambda name: (self.rig.root / f"pki/{name}-ca.crt").read_text()
        sources = [
            {"id": "fw-a", "ips": [IP["fw-a"]], "device_ids": ["SER-A"], "ca_cert": ca("fw-a"), "tls_only": True},
            {"id": "fw-b", "ips": [IP["fw-b"]], "device_ids": ["SER-B"], "ca_cert": ca("fw-b")},
        ]
        self.firewalls(sources)
        rig.send_tls("fw-a", "tls-1", "SER-A")
        rig.send("fw-a", "khong-tls", "SER-A")
        check("nhận qua TLS, tls_only bỏ log ở cổng 514", wait(lambda: rig.source_of("tls-1") == {"fw-a"}) and not rig.source_of("khong-tls"))
        self.firewalls(sources, tls_verify=True)
        rig.send_tls("fw-a", "cert-dung", "SER-A", "fw-a")
        rig.send_tls("fw-b", "cert-dung-b", "SER-B", "fw-b")
        rig.send_tls("fw-a", "cert-la", "SER-A", "stranger")
        rig.send_tls("fw-a", "khong-cert", "SER-A")
        ok = wait(lambda: rig.source_of("cert-dung") == {"fw-a"} and rig.source_of("cert-dung-b") == {"fw-b"})
        check("chỉ nhận certificate do CA đã khai báo ký", ok and not rig.source_of("cert-la") and not rig.source_of("khong-cert"))

    def browser(self) -> None:
        self.rig.send("fw-b", "x", "SER-UI", 3)
        wait(lambda: self.status()["pending"] == 1)
        env = {**os.environ, "E2E_URL": URL, "E2E_PASSWORD": PASSWORD, "E2E_SHOTS": str(self.rig.root / "shots")}
        r = subprocess.run(["node", str(REPO / "e2e/ui.js")], capture_output=True, text=True, env=env)
        print(r.stdout.rstrip())
        check("giao diện", r.returncode == 0, r.stderr[-1500:])

    def s3_outage(self) -> None:
        """Webhook, Firewall im lặng, S3 hỏng tới khi đầy buffer, rồi đẩy bù."""
        rig, api = self.rig, self.api
        hook = {"enabled": True, "url": "http://fake:9000/hook", "heartbeat": True}
        check("test webhook", api("POST", "/api/webhook/test", hook)[1]["status"] == "ok")
        api("PUT", "/api/webhook", hook)
        self.firewalls([
            {"id": "fw-a", "ips": [IP["fw-a"]], "device_ids": ["SER-A"], "silent_minutes": 1},
            {"id": "fw-b", "ips": [IP["fw-b"]], "device_ids": ["SER-B"]},
        ])
        rig.send("fw-a", "truoc-im-lang", "SER-A")
        rig.send("fw-b", "truoc-su-co", "SER-B")
        wait(lambda: rig.source_of("truoc-su-co"))
        total = lambda: next(f["total"] for f in self.status()["firewalls"] if f["id"] == "fw-b")
        time.sleep(11)
        start, local, count = total(), self.sink("local_firewall")["sent"], 160_000
        rig.s3_replies(503)
        rig.python("fw-b", f"""
import socket
line = b'<30>device_id=SER-B log_type="Firewall" marker="lon" ' + b" ".join(b'f%d="value-%d-xxxxxxxx"' % (i, i) for i in range(25)) + b"\\n"
s = socket.create_connection(("vector", 514))
for _ in range({count // 100}): s.sendall(line * 100)
s.close()""")
        check("S3 hỏng, Vector vẫn nhận đủ", wait(lambda: total() - start >= count, 120), total() - start)
        check("Local ghi đủ khi S3 hỏng", wait(lambda: self.sink("local_firewall")["sent"] - local >= count, 60), self.sink("local_firewall")["sent"] - local)
        check("đếm được log S3 thiếu, và ghi lại giờ thiếu", wait(lambda: self.sink("s3_firewall")["dropped_by_policy"] > 0 and self.status()["gaps"], 90))
        check("có cảnh báo đầy buffer", wait(lambda: "buffer_full_s3_firewall" in self.alert_codes()), self.alert_codes())
        firing = lambda event, text: any(h["event"] == event and text in h["text"] for h in rig.hooks())
        check("webhook báo Firewall im lặng và buffer đầy", wait(lambda: firing("firing", "im lặng") and firing("firing", "đã đầy"), 150), rig.hooks())
        rig.s3_replies(200)
        check("S3 chạy lại thì gửi hết buffer", wait(lambda: self.sink("s3_firewall")["buffer_bytes"] < 1e6, 120), self.sink("s3_firewall"))
        rig.send("fw-a", "het-im-lang", "SER-A")
        self.backfill()
        check("webhook báo hết", wait(lambda: firing("resolved", "im lặng") and firing("resolved", "đã đầy"), 150), rig.hooks())
        check("webhook có heartbeat", firing("heartbeat", ""))

        rig.s3_replies(403)
        lost = sum(g["lost"] for g in self.status()["gaps"])
        rig.send("fw-b", "bi-tu-choi", "SER-B", 7)
        check("S3 trả 403 thì báo đỏ và ghi giờ thiếu", wait(
            lambda: "rejected_s3_firewall" in self.alert_codes() and sum(g["lost"] for g in self.status()["gaps"]) - lost >= 7, 90), self.status()["gaps"])

        s3_log = rig.root / "received/s3.log"
        lost, refused = sum(g["lost"] for g in self.status()["gaps"]), s3_log.read_text().count("403 ")
        rig.compose("stop", "web-collector")
        rig.send("fw-b", "app-dang-tat", "SER-B", 9)
        wait(lambda: s3_log.read_text().count("403 ") > refused)
        time.sleep(3)
        rig.s3_replies(200)
        rig.compose("start", "web-collector")
        wait(lambda: api("GET", "/healthz")[0] == 200)
        check("S3 từ chối log lúc app đang tắt, app chạy lại vẫn ghi giờ thiếu", wait(
            lambda: sum(g["lost"] for g in self.status()["gaps"]) - lost >= 9, 60), (lost, self.status()["gaps"]))

    def backfill(self) -> None:
        """Giờ hiện tại chưa đóng file nên chưa đẩy bù được: tạo một giờ thiếu ở hai giờ trước."""
        rig, at = self.rig, datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
        path = rig.logs / f"firewall/fw-b/firewall-{at:%Y-%m-%d-%H}.json.gz"
        path.write_bytes(gzip.compress(json.dumps({"collector_source": "fw-b", "sophos": {"marker": "day-bu"}}).encode() + b"\n"))
        os.utime(path, (time.time() - 7000,) * 2)
        rig.python("web-collector", f"""
import sys; sys.path.insert(0, "/app")
from history import History
History("/app/data/history.db").run("INSERT INTO gaps VALUES ('s3-main', 'firewall', {int(at.timestamp())}, 9)")""")
        code = self.api("POST", "/api/destinations/s3-main/backfill")[0]
        check("đẩy bù từ Local", code == 202 and wait(lambda: rig.source_of("day-bu") == {"fw-b"}), self.status()["backfill"])

    def today(self) -> dict:
        day = datetime.now(timezone(timedelta(hours=7))).date()
        return self.api("GET", f"/api/report?date={day}")[1]

    @staticmethod
    def recorded() -> None:
        """Đợi app đọc Vector (10 giây) rồi ghi vào lịch sử (đầu mỗi phút)."""
        time.sleep(11)
        time.sleep(63 - time.time() % 60)

    def report(self) -> None:
        def s3_puts() -> list[tuple[int, int]]:
            lines = [line.split() for line in (self.rig.root / "received/s3.log").read_text().splitlines()]
            return [(int(code), int(size)) for code, size, path in lines if "backfill-" not in path and "_healthcheck" not in path]

        def numbers(r: dict) -> list[int]:
            fw, s3 = next(s for s in r["sources"] if s["id"] == "fw-b"), [d for d in r["s3"] if not d["backfill"]]
            return [fw["logs"], fw["raw_bytes"], *(sum(d[k] for d in s3) for k in ("bytes", "requests", "failed"))]

        self.recorded()
        before, seen = numbers(self.today()), len(s3_puts())
        self.rig.s3_replies(503)
        line = '<30>device_id=SER-B log_type="Firewall" marker="bao-cao" name="tên có dấu"'
        # TCP: 500 gói UDP dồn cùng lúc có thể bị kernel bỏ vài gói khi rmem_max còn mặc định.
        self.rig.send("fw-b", "", text=line, count=500, tcp=True)
        wait(lambda: any(code == 503 for code, _ in s3_puts()[seen:]))
        self.rig.s3_replies(200)
        wait(lambda: self.rig.source_of("bao-cao") == {"fw-b"})
        self.recorded()
        r, puts = self.today(), s3_puts()[seen:]
        got = [b - a for a, b in zip(before, numbers(r))]
        want = [500, 500 * len(line.encode()), sum(n for code, n in puts if code == 200), len(puts), sum(code != 200 for code, _ in puts)]
        check("báo cáo khớp số log, byte gốc, byte và số request S3", got == want and want[4], (got, want))
        silent = [i for i in r["incidents"] if (i["code"], i["target"]) == ("firewall_silent", "firewall:fw-a")]
        check("báo cáo có lần im lặng đã kết thúc", len(silent) >= 1 and silent[-1]["ended"], silent)
        s3 = [d for d in r["s3"] if d["stream"] == "firewall"][0]
        check("báo cáo có giờ thiếu log và phần đẩy bù", s3["lost"] > 0 and s3["hours_missing"] and any(d["backfill"] and d["requests"] for d in r["s3"]), r["s3"])
        check("báo cáo có file Local và tỉ lệ nén", r["local"]["files_created"] > 0 and r["local"]["bytes_written"] > 0, r["local"])
        viewer = Api(self.rig.app / "tls/server/ca.crt")
        viewer("POST", "/api/login", {"username": "xem", "password": "viewer-password"})
        check("Viewer không nhận được phần thay đổi cấu hình", "changes" in r and "changes" not in viewer("GET", "/api/report")[1])

    def vector_killed(self) -> None:
        name = f"{PROJECT}-vector-1"
        before = next(c for c in self.status()["containers"] if c["service"] == "vector")["restarts"]
        # docker kill thì Docker coi là người dùng chủ động dừng và không chạy lại.
        sh("kill", "-9", sh("docker", "inspect", "-f", "{{.State.Pid}}", name))
        wait(lambda: not self.status()["vector_healthy"], 15)
        check("Vector bị kill thì tự chạy lại", wait(lambda: self.status()["vector_healthy"] and self.saved("sau-kill"), 60))
        check("UI thấy Vector vừa chạy lại", wait(
            lambda: next(c for c in self.status()["containers"] if c["service"] == "vector")["restarts"] > before), self.status()["containers"])
        self.rig.compose("stop", "fw-b")
        check("container dừng thì có cảnh báo", wait(lambda: "container_down_fw-b" in self.alert_codes()), self.alert_codes())
        self.rig.compose("start", "fw-b")

    def restore(self) -> None:
        rig, headers = self.rig, {"X-Backup-Password": "backup-password"}
        if time.time() % 60 > 45:  # tránh lúc app đang ghi số của phút mới
            time.sleep(25)
        before = self.today()
        code, backup = self.api.raw("POST", "/api/backup", json.dumps({"password": "backup-password", "metrics": True}).encode(), {"content-type": "application/json"})
        check("file backup không chứa secret dạng đọc được", code == 200 and b"E2ESECRET" not in backup)
        rig.compose("stop", "web-collector")
        for f in (rig.app / "app-data").iterdir():
            f.unlink()
        rig.compose("start", "web-collector")
        self.ready()
        check("app trống sau khi xoá app-data", not self.api("GET", "/api/destinations")[1])
        check("sai mật khẩu thì không mở được", self.api.raw("POST", "/api/restore/preview", backup, {"X-Backup-Password": "sai-mat-khau"})[0] == 422)
        check("Restore", self.api.raw("POST", "/api/restore", backup, headers)[0] == 200)
        self.ready()
        history = self.api("GET", "/api/history?name=src:*&span=24h&totals=true")[1]["totals"]
        check("nguồn, đích, lịch sử trở lại", [d["id"] for d in self.api("GET", "/api/destinations")[1]] == ["s3-main"]
              and history.get("src:fw-b", {}).get("count", 0) >= 160_000, history)
        after, pick = self.today(), lambda r: ([(s["id"], s["raw_bytes"]) for s in r["sources"] if s["id"] == "fw-b"], [(d["id"], d["stream"], d["lost"], d["hours_backfilled"]) for d in r["s3"]])
        check("báo cáo không đổi sau khi Restore", pick(after) == pick(before) and after["incident_count"] >= before["incident_count"], (pick(before), pick(after)))
        time.sleep(6)
        check("log mới tới S3", self.saved("sau-restore"))


if __name__ == "__main__":
    main()
