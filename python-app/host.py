"""Theo dõi máy chủ và các container của collector."""
import asyncio
import json
import logging
import os
import re
import time
from collections import deque

import httpx

log = logging.getLogger("host")

HOST_INTERVAL = 10
CPU_WINDOW = 600
CONTAINER_INTERVAL = 15
RESTART_WINDOW = 600

UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800, "month": 2592000, "year": 31536000}
UP_RE = re.compile(r"^Up (?:About )?(Less than a|an?|\d+) (\w+?)s?\b")
EXIT_RE = re.compile(r"^(?:Exited|Restarting) \((\d+)\)")
HEALTH_RE = re.compile(r"\((healthy|unhealthy|health: starting)\)")


class HostMonitor:
    """/proc trong container vẫn là số liệu của cả máy chủ, nên không cần mount hay thêm quyền.

    Trừ khi máy chủ là LXC container: khi đó /proc là của máy vật lý, còn số của máy chủ nằm trong thư mục lxc
    (xem docker-compose.lxc.yml). Riêng load average vẫn là của máy vật lý."""

    def __init__(self, proc: str = "/proc", lxc: str = "/host"):
        self.proc = proc
        self.lxc = lxc if os.path.exists(f"{lxc}/cpu.stat") else None
        self.current = None
        self.samples = deque()  # (thời điểm, % CPU, % RAM) trong CPU_WINDOW gần nhất
        self._cpu = None  # (busy, total) của lần đọc trước

    async def run_forever(self) -> None:
        while True:
            try:
                self.sample(time.time())
            except (OSError, ValueError, KeyError, IndexError):  # không phải Linux
                self.current = None
            await asyncio.sleep(HOST_INTERVAL)

    def _read(self, name: str, root: str | None = None) -> str:
        with open(f"{root or self.proc}/{name}", encoding="ascii") as f:
            return f.read()

    def _cpu_time(self, now: float) -> tuple[int, float, float]:
        """Số nhân, thời gian bận và tổng thời gian. Chỉ dùng hiệu giữa hai lần đọc nên đơn vị nào cũng được."""
        if self.lxc:
            cpus = len(os.sched_getaffinity(0))
            return cpus, int(self._read("cpu.stat", self.lxc).split()[1]) / 1e6, now * cpus
        stat = self._read("stat").splitlines()
        ticks = [int(v) for v in stat[0].split()[1:9]]  # guest đã nằm trong user
        cpus = sum(re.match(r"cpu\d", line) is not None for line in stat)
        return cpus, sum(ticks) - ticks[3] - ticks[4], sum(ticks)  # trừ idle và iowait

    def sample(self, now: float) -> None:
        cpus, busy, total = self._cpu_time(now)
        before, self._cpu = self._cpu, (busy, total)
        if not before or total <= before[1]:
            return
        cpu = 100 * max(0, busy - before[0]) / (total - before[1])
        memory = {k: int(v.split()[0]) * 1024 for k, v in (line.split(":") for line in self._read("meminfo", self.lxc).splitlines())}
        used = memory["MemTotal"] - memory["MemAvailable"]
        self.samples.append((now, cpu, 100 * used / memory["MemTotal"]))
        while now - self.samples[0][0] > CPU_WINDOW:
            self.samples.popleft()
        self.current = {
            "cpu_percent": round(cpu, 1),
            "cpus": cpus,
            "load": [float(v) for v in self._read("loadavg").split()[:3]],
            "memory_used": used,
            "memory_total": memory["MemTotal"],
            "memory_percent": round(100 * used / memory["MemTotal"], 1),
            "uptime": float(self._read("uptime", self.lxc).split()[0]),
            "shared_load": bool(self.lxc),
        }

    def average(self, column: int, seconds: float) -> float | None:
        """Trung bình của cột trong khoảng gần nhất. None khi chưa có đủ số liệu cho cả khoảng đó."""
        now = time.time()
        if not self.samples or self.samples[0][0] > now - seconds + 2 * HOST_INTERVAL:
            return None
        values = [s[column] for s in self.samples if s[0] >= now - seconds]
        return sum(values) / len(values) if values else None


def _up_seconds(status: str) -> int | None:
    m = UP_RE.match(status)
    if not m or m[2] not in UNITS:
        return None
    return (int(m[1]) if m[1].isdigit() else 0 if m[1].startswith("Less") else 1) * UNITS[m[2]]


class ContainerMonitor:
    """Đọc qua proxy chỉ mở vài đường dẫn chỉ đọc của Docker API. Tắt khi .env không bật profile containers."""

    def __init__(self, url: str = "http://docker-proxy:2375"):
        self.enabled = "containers" in os.environ.get("COMPOSE_PROFILES", "").split(",")
        self.project = os.environ.get("PROJECT_NAME", "")
        self.url = url
        self.containers = []
        self.error = None
        self._up = {}  # service -> số giây đã chạy ở lần đọc trước
        self._restarting = set()
        self.restarts = {}  # service -> các thời điểm thấy chạy lại
        self.killed_at = {}  # service -> lần cuối thấy mã 137

    async def run_forever(self) -> None:
        if not self.enabled:
            await asyncio.Event().wait()
        async with httpx.AsyncClient(base_url=self.url, timeout=10) as client:
            while True:
                try:
                    await self.poll(client)
                    self.error = None
                except (httpx.HTTPError, ValueError, KeyError) as e:
                    self.error = type(e).__name__
                    self.containers = []
                await asyncio.sleep(CONTAINER_INTERVAL)

    async def poll(self, client: httpx.AsyncClient) -> None:
        # Lọc ngay trong câu hỏi: app không nhận thông tin container của hệ thống khác trên cùng máy.
        filters = json.dumps({"label": [f"com.docker.compose.project={self.project}"]})
        r = await client.get("/containers/json", params={"all": "1", "filters": filters})
        r.raise_for_status()
        rows = [c for c in r.json() if c["Labels"].get("com.docker.compose.oneoff") != "True"]
        usage = await asyncio.gather(*(self._usage(client, c) for c in rows))
        self.update([(c["Labels"]["com.docker.compose.service"], c["State"], c["Status"], u) for c, u in zip(rows, usage)], time.time())

    @staticmethod
    async def _usage(client: httpx.AsyncClient, container: dict) -> dict:
        if container["State"] != "running":
            return {}
        try:
            r = await client.get(f"/containers/{container['Id']}/stats", params={"stream": "false"})
            s = r.raise_for_status().json()
            cpu, before, memory = s["cpu_stats"], s["precpu_stats"], s["memory_stats"]
            system = cpu["system_cpu_usage"] - before.get("system_cpu_usage", 0)
            busy = cpu["cpu_usage"]["total_usage"] - before["cpu_usage"]["total_usage"]
            detail = memory.get("stats", {})
            # Bỏ cache đọc file, giống cách docker stats tính. Tên trường khác nhau giữa cgroup v1 và v2.
            cache = detail.get("total_inactive_file", detail.get("inactive_file", 0))
            return {
                "cpu_percent": round(100 * busy / system * cpu.get("online_cpus", 1), 1) if system > 0 else 0,
                "memory_used": memory["usage"] - cache, "memory_limit": memory["limit"],
            }
        except (httpx.HTTPError, ValueError, KeyError):  # container vừa dừng giữa hai lần gọi
            return {}

    def update(self, rows: list[tuple], now: float) -> None:
        self.containers = []
        for service, state, status, usage in sorted(rows, key=lambda r: r[0]):
            up, before = _up_seconds(status), self._up.get(service)
            # Docker API không cho biết số lần chạy lại nếu không mở thêm quyền, nên suy ra từ thời gian chạy.
            if (up is not None and before is not None and up < before) or (state == "restarting" and service not in self._restarting):
                self.restarts.setdefault(service, []).append(now)
            (self._restarting.add if state == "restarting" else self._restarting.discard)(service)
            if up is not None:
                self._up[service] = up
            if (m := EXIT_RE.match(status)) and m[1] == "137":
                self.killed_at[service] = now
            health = HEALTH_RE.search(status)
            recent = self.restarts[service] = [t for t in self.restarts.get(service, []) if now - t < RESTART_WINDOW]
            self.containers.append({
                "service": service, "state": state, "status": status, "health": health[1] if health else None,
                "restarts": len(recent), "killed": now - self.killed_at.get(service, 0) < RESTART_WINDOW, **usage,
            })
