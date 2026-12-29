"""Nhật ký vận hành: định dạng log của app, mức DEBUG có hẹn giờ, và đọc log container qua docker-proxy."""
import asyncio
import json
import logging
import re
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterable

import httpx

VERSION = "0.8.3"
SERVICES = ("web-collector", "vector", "docker-proxy")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
DEBUG_SECS = 3600
MAX_TEXT = 8 * 1024
MAX_BYTES = 8 * 1024**2  # tổng chữ giữ trong RAM cho một container
# Chỉ log của app: ở mức DEBUG, httpx và botocore in cả URL webhook, header và credential.
OURS = ("alerts", "audit", "auth", "backfill", "central", "history", "host", "http", "main", "notify", "pending", "retention", "vector")

# Vector, app và socket-proxy đều ghi giờ rồi tới mức. Dòng không có mức là phần tiếp của dòng trước, như traceback.
HEAD_RE = re.compile(r"(?:\S+Z +|time=\S+ level=)?(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|CRITICAL)\b:? *", re.A)
ALIASES = {"TRACE": "DEBUG", "WARN": "WARNING", "CRITICAL": "ERROR"}


def setup() -> None:
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s", "%Y-%m-%dT%H:%M:%SZ")
    formatter.converter = time.gmtime
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    logging.getLogger("httpx").setLevel(logging.WARNING)


class Debug:
    """Mức DEBUG tự tắt, để quên tắt cũng không đẩy mất log cũ. App khởi động lại thì tắt."""

    def __init__(self):
        self.until = None
        self._timer = None

    def set(self, on: bool) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None
        self.until = time.time() + DEBUG_SECS if on else None
        for name in OURS:
            logging.getLogger(name).setLevel(logging.DEBUG if on else logging.NOTSET)
        if on:
            self._timer = asyncio.get_running_loop().call_later(DEBUG_SECS, self.set, False)


class Kept:
    """Các dòng mới nhất, có giới hạn số dòng và dung lượng."""

    def __init__(self, limit: int):
        self.limit, self.rows, self.size, self.dropped = limit, deque(), 0, False

    def add(self, row: dict) -> None:
        self.rows.append(row)
        self.size += len(row["text"])
        while len(self.rows) > self.limit or self.size > MAX_BYTES:
            self.size -= len(self.rows.popleft()["text"])
            self.dropped = True


async def _lines(chunks: AsyncIterator[bytes]) -> AsyncIterator[tuple[str, str]]:
    """Docker gửi từng khung: 8 byte đầu (luồng, độ dài) rồi tới "<giờ> <nội dung>"."""
    buffer = bytearray()
    async for chunk in chunks:
        buffer += chunk
        start = 0
        while len(buffer) - start >= 8:
            end = start + 8 + int.from_bytes(buffer[start + 4:start + 8])
            if len(buffer) < end:
                break
            at, _, text = buffer[start + 8:end].decode("utf-8", "replace").partition(" ")
            yield at, text.rstrip("\r\n")
            start = end
        del buffer[:start]
        await asyncio.sleep(0)  # đọc hàng chục MB không được giữ event loop


async def _read(client: httpx.AsyncClient, project: str, service: str, since: float, keep: Callable[[dict], bool], kept: Kept) -> bool:
    """Trả về False khi không có container này."""
    params = {"stdout": "1", "stderr": "1", "timestamps": "1", "since": str(int(since))}
    row = None
    async with client.stream("GET", f"/containers/{project}-{service}-1/logs", params=params) as r:
        if r.status_code == 404:
            return False
        r.raise_for_status()
        async for at, text in _lines(r.aiter_bytes()):
            m = HEAD_RE.match(text)
            if m or row is None:
                if row and keep(row):
                    kept.add(row)
                level = ALIASES.get(m[1], m[1]) if m else "INFO"
                row = {"at": at, "service": service, "level": level, "text": text[m.end() if m else 0:][:MAX_TEXT]}
            elif len(row["text"]) < MAX_TEXT:
                row["text"] += "\n" + text[:MAX_TEXT]
        if row and keep(row):
            kept.add(row)
    return True


async def read(url: str, project: str, services: Iterable[str], since: float, level: str, search: str, limit: int, secrets: list[str]) -> dict:
    """Các dòng mới nhất khớp bộ lọc của mọi container, mới nhất trước. Secret được che trước khi lọc."""
    lowest, needle = LEVELS.index(level), search.lower()

    def keep(row: dict) -> bool:
        row["text"] = hide(row["text"], secrets)
        return LEVELS.index(row["level"]) >= lowest and needle in row["text"].lower()

    boxes = {service: Kept(limit) for service in services}
    async with httpx.AsyncClient(base_url=url, timeout=20) as client:
        found = await asyncio.gather(*(_read(client, project, s, since, keep, box) for s, box in boxes.items()))
    # Docker ghi giờ với số chữ số cố định, nên so sánh chuỗi là đúng thứ tự.
    rows = sorted((row for box in boxes.values() for row in box.rows), key=lambda r: r["at"], reverse=True)
    return {
        "rows": rows[:limit], "truncated": len(rows) > limit or any(b.dropped for b in boxes.values()),
        "missing": [s for s, ok in zip(boxes, found) if not ok],
    }


def hide(text: str, secrets: list[str]) -> str:
    for value in secrets:
        text = text.replace(value, "********")
    return text


def secret_values(fields: dict, names: set[str]) -> set[str]:
    """Mọi secret trong cấu hình, kể cả dạng đã escape như khi nằm trong JSON."""
    out = set()

    def walk(value, secret=False):
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, secret or key in names or key == "headers")
        elif isinstance(value, list):
            for item in value:
                walk(item, secret)
        elif secret and isinstance(value, str) and len(value) >= 6:  # ngắn hơn thì che nhầm chữ thường
            out.update((value, json.dumps(value)[1:-1]))

    walk(fields)
    return out
