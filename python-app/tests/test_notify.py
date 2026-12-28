import asyncio
import time

import httpx

from alerts import WEBHOOK_FAILED
from notify import Notifier

HOOK = {"enabled": True, "url": "https://hook.example/T0KEN", "header_name": "X-Key", "header_value": "HEADERVALUE"}


def alert(code="local_disk", level="warning", text="Đĩa 81%"):
    return {"code": code, "level": level, "text": text, "target": "local"}


def events(n):
    out = [(p["event"], p["text"]) for p in n.queue]
    n.queue.clear()
    return out


def test_firing_once_then_resolved(admin):
    admin.put("/api/webhook", json=HOOK)
    n, t = Notifier(admin.ctx), 1_000_000.0
    n.track([alert()], t)
    n.track([alert(), alert(WEBHOOK_FAILED)], t + 30)
    assert events(n) == [], "chưa kéo dài đủ 1 phút"
    n.track([alert(text="Đĩa 82%")], t + 60)
    n.track([alert(text="Đĩa 83%")], t + 75)
    assert events(n) == [("firing", "Đĩa 82%")]
    n.track([], t + 90)
    n.track([alert(text="Đĩa 84%")], t + 105)
    assert events(n) == [], "chập chờn thì không báo lại"
    admin.ctx.history.set("webhook_queue", [])  # đã gửi hết
    restarted = Notifier(admin.ctx)
    restarted.track([], t + 200)
    assert events(restarted) == [("resolved", "Đĩa 82%")], "app khởi động lại vẫn báo đã hết"


def test_only_critical_is_repeated_daily(admin):
    admin.put("/api/webhook", json=HOOK)
    n, t = Notifier(admin.ctx), 1_000_000.0
    current = [alert(), alert("vector_down", "critical", "Vector")]
    for at in (0, 60, 3600, 86400 + 61):
        n.track(current, t + at)
    assert events(n) == [("firing", "Đĩa 81%"), ("firing", "Vector"), ("firing", "Vector")]


def test_failed_delivery_is_retried_in_order(admin):
    admin.put("/api/webhook", json=HOOK)
    n, status, got = Notifier(admin.ctx), [500], []

    def handler(request):
        got.append((request.headers["x-key"], request.url.path))
        return httpx.Response(status[0])

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            n.put("firing", alert(), time.time())
            await n.flush(client)
            assert len(n.queue) == 1 and "HTTP 500" in n.last_error
            await n.flush(client)
            assert len(got) == 1, "đợi rồi mới thử lại"
            status[0], n._retry_at = 200, 0
            await n.flush(client)
    asyncio.run(go())
    assert not n.queue and n.last_error is None and got[0] == ("HEADERVALUE", "/T0KEN")


def test_webhook_secrets_are_masked_and_kept(admin):
    r = admin.put("/api/webhook", json=HOOK)
    assert r.status_code == 200
    view = admin.get("/api/webhook")
    assert "T0KEN" not in view.text and "HEADERVALUE" not in view.text
    assert admin.put("/api/webhook", json={**view.json(), "heartbeat": True}).status_code == 200
    saved = admin.ctx.store.state.webhook
    assert (saved.url, saved.header_value, saved.heartbeat) == (HOOK["url"], "HEADERVALUE", True)
    assert admin.put("/api/webhook", json={"enabled": True, "url": "ftp://x"}).status_code == 422
    assert admin.put("/api/webhook", json={"enabled": True, "url": ""}).status_code == 422


def test_undelivered_alerts_survive_a_restart(admin):
    admin.put("/api/webhook", json=HOOK)
    n, t = Notifier(admin.ctx), 1_000_000.0
    n.track([alert()], t)
    n.track([alert()], t + 61)
    restarted = Notifier(admin.ctx)
    assert events(restarted) == [("firing", "Đĩa 81%")]
    restarted.queue.append(n.queue[0])

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
            await restarted.flush(client)
    asyncio.run(go())
    assert not Notifier(admin.ctx).queue, "đã gửi thì không gửi lại"
