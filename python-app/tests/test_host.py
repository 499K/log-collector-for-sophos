import asyncio
import sqlite3
import time

import main
from alerts import alerts
from host import ContainerMonitor, HostMonitor, _up_seconds


def codes(ctx):
    return {a["code"] for a in alerts(ctx, None)}


def write_proc(root, busy, idle, available=4000, uptime=99999):
    (root / "stat").write_text(f"cpu  {busy} 0 0 {idle} 0 0 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0 0 0\ncpu1 1 0 0 1 0 0 0 0 0 0\nintr 5\n")
    (root / "meminfo").write_text(f"MemTotal:       10000 kB\nMemFree:        100 kB\nMemAvailable:   {available} kB\nHugePages_Total:       0\n")
    (root / "loadavg").write_text("0.50 0.25 0.10 1/99 6\n")
    (root / "uptime").write_text(f"{uptime}.12 1.0\n")


def test_host_numbers_and_alerts(admin, tmp_path):
    host, now = HostMonitor(str(tmp_path)), time.time()
    admin.ctx.host = host
    for i in range(61):
        write_proc(tmp_path, busy=i * 95, idle=i * 5, available=500, uptime=600)
        host.sample(now - 600 + i * 10)
    assert host.current["cpu_percent"] == 95 and host.current["cpus"] == 2 and host.current["memory_percent"] == 95
    assert host.current["memory_total"] == 10000 * 1024
    assert {"host_cpu", "host_memory", "host_boot"} <= codes(admin.ctx)
    admin.ctx.history.record_host(host.average(1, 60), host.average(2, 60))
    points = admin.get("/api/history", params={"name": "host:cpu"}).json()["points"]
    assert points[-1][1] == 95 and points[0][1] is None
    assert admin.get("/api/status").json()["host"]["memory_percent"] == 95

    write_proc(tmp_path, busy=1, idle=1)  # máy khởi động lại, số đếm về 0
    host.sample(now)
    assert host.current["cpu_percent"] == 95


def test_lxc_uses_its_own_numbers(tmp_path, monkeypatch):
    monkeypatch.setattr("os.sched_getaffinity", lambda pid: {0, 1}, raising=False)
    write_proc(tmp_path, busy=0, idle=1)  # của máy vật lý
    lxc = tmp_path / "lxc"
    lxc.mkdir()
    write_proc(lxc, busy=0, idle=0, available=7500, uptime=600)
    (lxc / "cpu.stat").write_text("usage_usec 1000000\nuser_usec 5\n")
    host = HostMonitor(str(tmp_path), str(lxc))
    host.sample(1000)
    (lxc / "cpu.stat").write_text("usage_usec 6000000\nuser_usec 5\n")
    host.sample(1010)  # bận 5 giây trong 10 giây của 2 nhân
    now = host.current
    assert (now["cpu_percent"], now["cpus"], now["memory_percent"], now["uptime"], now["shared_load"]) == (25, 2, 25, 600.12, True)


def test_a_short_cpu_peak_is_not_an_alert(admin, tmp_path):
    host = admin.ctx.host = HostMonitor(str(tmp_path))
    for i in range(3):
        write_proc(tmp_path, busy=i * 99, idle=i)
        host.sample(time.time() - 20 + i * 10)
    assert not {"host_cpu", "host_memory", "host_boot"} & codes(admin.ctx)


def test_docker_uptime_text():
    texts = ["Up Less than a second", "Up 5 seconds", "Up About a minute (healthy)", "Up 3 minutes", "Up About an hour", "Up 2 weeks"]
    assert [_up_seconds(t) for t in texts] == [0, 5, 60, 180, 3600, 1209600]
    assert _up_seconds("Exited (0) 3 minutes ago") is None


def test_container_alerts(admin, monkeypatch):
    monkeypatch.setenv("COMPOSE_PROFILES", "containers")
    m = admin.ctx.containers = ContainerMonitor()
    now, idle = time.time(), {"cpu_percent": 1, "memory_used": 10, "memory_limit": 100}
    m.update([("vector", "running", "Up 2 hours", idle), ("web-collector", "running", "Up 2 hours (healthy)", idle)], now)
    before = codes(admin.ctx)
    assert not any(c.startswith("container") for c in before)
    m.update([("vector", "running", "Up 2 hours", {**idle, "memory_used": 90}), ("web-collector", "running", "Up 2 hours (unhealthy)", idle)], now)
    assert codes(admin.ctx) - before == {"container_memory_vector", "container_unhealthy_web-collector"}
    for _ in range(3):
        m.update([("vector", "restarting", "Restarting (137) 2 seconds ago", {})], now)
        assert "container_down_vector" in codes(admin.ctx) or len(m.restarts["vector"]) >= 3
        m.update([("vector", "running", "Up 1 second", idle)], now)
    found = [a for a in alerts(admin.ctx, None) if a["code"] == "container_restarts_vector"]
    assert found and "137" in found[0]["text"]
    m.update([("vector", "running", "Up 11 minutes", idle)], now + 660)
    assert codes(admin.ctx) == before


def test_background_task_is_restarted(admin, monkeypatch):
    ctx, runs, real_sleep = admin.ctx, [], asyncio.sleep
    monkeypatch.setattr(main.asyncio, "sleep", lambda _: real_sleep(0.01))

    async def broken():
        runs.append(1)
        if len(runs) <= 3:
            raise RuntimeError("hỏng")
        await asyncio.Event().wait()

    async def start():
        return ctx.keep("thử", broken)

    task = admin.portal.call(start)
    deadline = time.time() + 5
    while len(runs) < 4 and time.time() < deadline:
        time.sleep(0.01)
    assert len(runs) == 4 and "task_thử" in codes(ctx)
    r = admin.get("/healthz")
    assert r.status_code == 503 and "thử" not in r.text
    ctx.crashes["thử"] = [time.time() - main.CRASH_WINDOW - 1] * 3
    assert "task_thử" not in codes(ctx) and admin.get("/healthz").status_code == 200
    admin.portal.call(task.cancel)
    time.sleep(0.05)
    assert "thử" not in ctx.crashes


def test_full_disk_loses_nothing_and_is_reported(admin, monkeypatch):
    ctx = admin.ctx
    db = ctx.history.db

    class Full:
        def __enter__(self): return db.__enter__()
        def __exit__(self, *a): return db.__exit__(*a)
        def close(self): db.close()

        def execute(self, sql, args=()):
            if not sql.startswith("SELECT"):
                raise sqlite3.OperationalError("database or disk is full")
            return db.execute(sql, args)
        executemany = execute

    ctx.history.db = Full()
    ctx.pending.add(b'{"ip":"10.9.9.9","device_id":"X1","device_name":"la","message":"m"}')
    ctx.pending.save()
    ctx.history.add_gap("a", "firewall", 5, now=7300, late=10)
    assert "data_unwritable" in codes(ctx)
    assert admin.post("/api/login", json={"username": "root", "password": "root-password"}).status_code == 200, "vẫn đăng nhập được"
    ctx.history.db = db
    assert ctx.pending._dirty
    ctx.pending.save()
    ctx.history._flush_gaps()
    assert ctx.history.get("pending")[0]["device_id"] == "X1" and ctx.history.gaps("a")[0]["lost"] == 5
    assert "data_unwritable" not in codes(ctx)


def test_certificate_expiry_is_reported(admin):
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    name, key, now = x509.Name([]), ec.generate_private_key(ec.SECP256R1()), datetime.now(timezone.utc)

    def level(days):
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(days=90)).not_valid_after(now + timedelta(days=days)).sign(key, hashes.SHA256()))
        (admin.root / "TLS_DIR" / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return next((a["level"] for a in alerts(admin.ctx, None) if a["code"] == "certificate"), None)

    assert [level(d) for d in (40, 20, 3, -1)] == [None, "warning", "critical", "critical"]
