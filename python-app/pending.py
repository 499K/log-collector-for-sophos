"""Firewall chưa được phép: nhận mẫu log từ Vector và giữ danh sách chờ người dùng quyết định."""
import asyncio
import json
import logging
import sqlite3
import time

from pydantic import ValidationError

from state import Device, Firewall

log = logging.getLogger("pending")

PORT = 9100
MAX_DEVICES = 50
MAX_SAMPLES = 3
MAX_AGE = 7 * 86400
SAVE_INTERVAL = 10
LINE_LIMIT = 256 * 1024  # một dòng xem trực tiếp có cả log thô lẫn kết quả parse


def allowed(firewall: Firewall, ip: str, device_id: str) -> bool:
    """Cùng quy tắc với VRL trong vector_config._match. Firewall đang tắt cũng coi là đã có quyết định."""
    return any(
        (not s.ips or ip in s.ips) and (not s.device_ids or device_id in s.device_ids) for s in firewall.sources
    )


class Pending:
    def __init__(self, store, history):
        self.store = store
        self.history = history
        self.devices = {(d["ip"], d["device_id"]): d for d in history.get("pending", [])}
        self._dirty = False
        self.on_live = lambda row: None  # một dòng log của Firewall đang được xem trực tiếp

    async def run_forever(self, host: str = "0.0.0.0", port: int | None = None) -> None:
        server = await asyncio.start_server(self._read, host, PORT if port is None else port, limit=LINE_LIMIT)
        async with server:
            while True:
                await asyncio.sleep(SAVE_INTERVAL)
                self.prune()
                if self._dirty:
                    self.save()

    async def _read(self, reader, writer) -> None:
        try:
            while line := await reader.readline():
                self.add(line)
        except (ValueError, ConnectionError) as e:  # dòng quá dài, hoặc Vector ngắt kết nối
            log.warning("Ngắt kết nối nhận mẫu log: %s", e)
        finally:
            writer.close()

    def add(self, line: bytes) -> None:
        try:
            raw = json.loads(line)
            if "live" in raw:
                self.on_live(raw)
                return
            d = Device(ip=raw["ip"], device_id=raw["device_id"])
            name, message = str(raw["device_name"])[:64], str(raw["message"])[:2048]
        except (ValueError, KeyError, TypeError, ValidationError):
            return
        firewall, key, now = self.store.state.firewall, (d.ip, d.device_id), time.time()
        # Mẫu còn trên đường khi người dùng vừa quyết định xong.
        if d in firewall.denied or allowed(firewall, *key):
            return
        if key not in self.devices and len(self.devices) >= MAX_DEVICES:
            del self.devices[min(self.devices, key=lambda k: self.devices[k]["last_seen"])]
        entry = self.devices.setdefault(key, {**d.model_dump(), "name": "", "first_seen": now, "samples": []})
        entry |= {"last_seen": now, "name": name or entry["name"]}
        entry["samples"] = [*entry["samples"], message][-MAX_SAMPLES:]
        self._dirty = True

    def prune(self) -> None:
        """Bỏ thiết bị đã được quyết định, hoặc lâu không thấy."""
        firewall, now = self.store.state.firewall, time.time()
        gone = [
            key for key, d in self.devices.items()
            if now - d["last_seen"] > MAX_AGE or allowed(firewall, *key) or Device(ip=key[0], device_id=key[1]) in firewall.denied
        ]
        for key in gone:
            del self.devices[key]
        if gone:
            self.save()

    def save(self) -> None:
        """Không ghi được, ví dụ đĩa đầy, thì danh sách vẫn nằm trong RAM và vòng sau ghi lại."""
        try:
            self.history.set("pending", list(self.devices.values()))
            self._dirty = False
        except sqlite3.Error as e:
            self._dirty = True
            log.warning("Chưa lưu được danh sách Firewall chờ: %s", e)

    def relation(self, d: dict) -> dict:
        """Gợi ý cho UI: thiết bị quen đổi IP, hay thiết bị mới sau một IP đã được phép."""
        sources = self.store.state.firewall.sources
        return {
            "same_device": next((s.id for s in sources if d["device_id"] and d["device_id"] in s.device_ids), None),
            "same_ip": [s.id for s in sources if d["ip"] in s.ips],
        }
