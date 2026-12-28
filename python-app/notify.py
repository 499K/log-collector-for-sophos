"""Theo dõi cảnh báo: luôn ghi thành sự cố để báo cáo, và gửi tới webhook nếu bật."""
import asyncio
import json
import logging
import os
import sqlite3
import time
from collections import deque
from datetime import datetime, timezone

import httpx

import report
from alerts import SILENT, WEBHOOK_FAILED, alerts

log = logging.getLogger("notify")

INTERVAL = 15
STEADY_SECS = 60  # phải kéo dài chừng này mới báo, và phải hết chừng này mới coi là hết
REMIND_SECS = 86400
HEARTBEAT_SECS = 300
MAX_QUEUE = 200


class Notifier:
    def __init__(self, ctx):
        self.ctx = ctx
        self.active = ctx.history.get("webhook_active", {})  # "code|target" -> {level, text, target, since, seen, sent_at}
        self.queue = deque(ctx.history.get("webhook_queue", []), maxlen=MAX_QUEUE)
        self.last_error = None
        self.last_sent_at = None
        self._unsaved = []  # sự cố chưa ghi được vào history.db
        self._last_heartbeat = 0.0
        self._retry_at = 0.0
        self._failures = 0

    def config_changed(self) -> None:
        """Webhook mới phải nhận được các cảnh báo đang mở. Lỗi cũ không còn ý nghĩa."""
        self.queue.clear()
        self.last_error, self._retry_at, self._failures = None, 0.0, 0
        for a in self.active.values():
            a["sent_at"] = None
        self.save()

    async def run_forever(self) -> None:
        async with httpx.AsyncClient(timeout=10) as client, httpx.AsyncClient(timeout=10, verify=False) as insecure:
            while True:
                await asyncio.sleep(INTERVAL)
                try:
                    await self.collect()
                    webhook = self.ctx.store.state.webhook
                    if webhook.enabled:
                        await self.queue_report()
                        await self.flush(client if webhook.tls_verify else insecure)
                except Exception:  # hỏng một vòng không được làm mất cảnh báo về sau
                    log.exception("Vòng gửi cảnh báo lỗi")

    async def collect(self) -> None:
        try:
            stats = await asyncio.to_thread(self.ctx.retention.stats)
        except OSError:
            stats = None
        self.track(alerts(self.ctx, stats), time.time())

    def track(self, current: list[dict], now: float) -> None:
        changed, webhook = bool(self._unsaved), self.ctx.store.state.webhook
        for a in current:
            if a["code"] == WEBHOOK_FAILED:
                continue
            entry = self.active.setdefault(f"{a['code']}|{a['target']}", {"since": now, "sent_at": None})
            entry |= {"level": a["level"], "text": a["text"], "target": a["target"], "seen": now}
            if not entry.get("started") and now - entry["since"] >= STEADY_SECS:
                entry["started"] = int(a.get("since") or entry["since"])
                self._unsaved.append(("INSERT OR IGNORE INTO incidents VALUES (?, ?, ?, NULL, ?, ?)",
                                      [(a["code"], a["target"], entry["started"], a["level"], a["text"])]))
                changed = True
                log.warning("Sự cố bắt đầu (%s): %s", a["level"], a["text"])
            if not webhook.enabled:
                continue
            overdue = entry["sent_at"] and a["level"] == "critical" and now - entry["sent_at"] >= REMIND_SECS
            if overdue or (not entry["sent_at"] and now - entry["since"] >= STEADY_SECS):
                self.put("firing", entry, now)
                entry["sent_at"] = now
                changed = True
        for key, entry in list(self.active.items()):
            code, _, target = key.partition("|")
            ended = entry["seen"]
            if code == SILENT and entry.get("started"):
                last = self.ctx.monitor.last_seen.get(target.removeprefix("firewall:"))
                fw = next((s for s in self.ctx.store.state.firewall.sources if f"firewall:{s.id}" == target), None)
                if fw and fw.enabled and fw.silent_minutes and last and last <= entry["started"]:
                    continue  # Vector hoặc app vừa chạy lại, nhưng vẫn chưa có log mới
                ended = max(entry["started"], min(last or ended, now))
            if now - entry["seen"] >= STEADY_SECS:
                if entry.get("started"):
                    log.info("Sự cố đã hết: %s", entry["text"])
                    self._unsaved.append(("UPDATE incidents SET ended = ?, level = ?, text = ? WHERE code = ? AND target = ? AND started = ?",
                                          [(int(ended), entry["level"], entry["text"], code, target, entry["started"])]))
                if webhook.enabled and entry["sent_at"]:
                    self.put("resolved", entry, now)
                del self.active[key]
                changed = True
        if webhook.enabled and webhook.heartbeat and now - self._last_heartbeat >= HEARTBEAT_SECS:
            self._last_heartbeat = now
            self.put("heartbeat", {"level": "info", "target": "", "text": "Collector đang chạy"}, now)
        if changed:
            self.save()

    def save(self) -> None:
        # Ghi hàng chờ trước: lỡ dừng ở giữa thì báo hai lần, còn hơn mất cảnh báo.
        try:
            self.ctx.history.set("webhook_queue", [p for p in self.queue if p["event"] != "heartbeat"])
            self.ctx.history.run_all([
                *self._unsaved, ("INSERT OR REPLACE INTO kv VALUES (?, ?)", [("webhook_active", json.dumps(self.active, ensure_ascii=False))]),
            ])
            self._unsaved = []
        except sqlite3.Error as e:  # đĩa đầy: vẫn phải gửi được cảnh báo về chính việc đó, vòng sau ghi lại
            log.warning("Chưa lưu được trạng thái cảnh báo: %s", e)

    async def queue_report(self) -> None:
        """Mỗi kỳ gửi một lần. Vừa bật thì đợi kỳ kế tiếp, không gửi ngay kỳ đã qua."""
        period, history = self.ctx.store.state.webhook.report, self.ctx.history
        if period == "off" or any(p["event"] == "report" for p in self.queue):
            return
        start = report.due(period, time.time(), self.ctx.tz)
        key = f"{period}:{start}"
        sent = history.get("report_sent")
        if sent is None or not sent.startswith(period):
            history.set("report_sent", key)
        elif sent != key:
            built = await report.build(self.ctx, period, start)
            level, text, numbers = report.digest(built)
            self.queue.append({**self.payload("report", {"level": level, "target": "", "text": text}, time.time()), "report": numbers, "key": key})
            self.save()

    def put(self, event: str, entry: dict, now: float) -> None:
        self.queue.append(self.payload(event, entry, now))

    @staticmethod
    def payload(event: str, entry: dict, now: float) -> dict:
        def iso(t: float) -> str:
            return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")

        return {
            "event": event, "level": entry["level"], "target": entry["target"], "text": entry["text"],
            "at": iso(now), "since": iso(entry.get("since", now)),
            "host": os.environ.get("COLLECTOR_FQDN", ""), "source": "sophos-log-collector",
        }

    async def flush(self, client: httpx.AsyncClient) -> None:
        now = time.time()
        while self.queue and now >= self._retry_at:
            payload = {k: v for k, v in self.queue[0].items() if k != "key"}
            error = await self.send(client, self.ctx.store.state.webhook, payload)
            if error:
                self._failures += 1
                self._retry_at = now + min(15 * 2**self._failures, 600)
                self.last_error = error
                log.warning("Gửi webhook lỗi, thử lại sau %d giây: %s", self._retry_at - now, error)
                return
            sent = self.queue.popleft()
            log.debug("Đã gửi webhook: %s", sent["event"])
            self.last_error, self._failures, self.last_sent_at = None, 0, time.time()
            if sent["event"] == "report":
                self.ctx.history.set("report_sent", sent["key"])
            if sent["event"] != "heartbeat":
                self.save()

    @staticmethod
    async def send(client: httpx.AsyncClient, webhook, payload: dict) -> str:
        """Trả về lỗi, hoặc chuỗi rỗng. Không đưa URL vào lỗi, vì nhiều dịch vụ đặt token ngay trong URL."""
        headers = {webhook.header_name: webhook.header_value} if webhook.header_name else {}
        try:
            r = await client.post(webhook.url, json=payload, headers=headers)
        except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as e:
            return f"không kết nối được ({type(e).__name__})"
        return "" if r.is_success else f"máy nhận trả HTTP {r.status_code}"

    async def test(self, webhook) -> str:
        entry = {"level": "info", "target": "", "text": "Thử gửi cảnh báo từ Sophos Log Collector"}
        async with httpx.AsyncClient(timeout=10, verify=webhook.tls_verify) as client:
            return await self.send(client, webhook, self.payload("test", entry, time.time()))
