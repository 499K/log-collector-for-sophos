import asyncio
import json
import re
import time

import httpx
import pytest

import central
from central import DAY, OVERLAP, CentralWorker, _epoch, _iso
from state import Central, Cursors, Store, Window


class Fake:
    """Sophos Central và Vector giả, thay cho mạng."""

    def __init__(self):
        self.tenant, self.region = "t1", "https://api-xx01.central.sophos.com"
        self.id_type = "tenant"
        self.requests, self.ingested = [], []
        self.ingest_status = 200
        self.fail = []  # mã lỗi trả lần lượt cho SIEM API
        self.on_page = None
        self.rows = {"audit": [], "detections": [], "cases": []}  # (thời điểm, dòng)
        self.broken = {}  # loại log -> Response lỗi
        self.queries = []

    def window(self, kind, start, end):
        self.queries.append((kind, start, end))
        return self.broken.get(kind) or [row for at, row in self.rows[kind] if start <= at < end]

    async def __call__(self, request):
        url = request.url
        if url.host == "id.sophos.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if url.path == "/whoami/v1":
            return httpx.Response(200, json={
                "id": self.tenant, "idType": self.id_type, "apiHosts": {"dataRegion": self.region}})
        if url.host == "vector":
            if self.ingest_status == 200:
                self.ingested += [json.loads(line) for line in request.content.splitlines()]
            return httpx.Response(self.ingest_status)
        if url.path == "/audit/v1/audit-events":
            rows = self.window("audit", _epoch(url.params["startDate"]), _epoch(url.params["endDate"]))
            if isinstance(rows, httpx.Response):
                return rows
            rows, at = rows[::-1], int(url.params.get("pageFromKey", 0))
            return httpx.Response(200, json={"items": rows[at:at + 2], "pages": {"nextKey": str(at + 2) if len(rows) > at + 2 else None}})
        if url.path == "/graphql":
            v = json.loads(request.content)["variables"]
            kind, args = ("detections", v["in"]) if "in" in v else ("cases", v["a"])
            times = [_epoch(t) for t in re.findall(r"'([^']+Z)'", args.get("cql_query") or args["query"])]
            rows = self.window(kind, *times)
            if isinstance(rows, httpx.Response):
                return rows
            page = args["offset"] if kind == "detections" else (args["pagination"]["offset"]["page"] - 1) * 2
            rows = rows[page:page + 2]
            return httpx.Response(200, json={"data": {"detectionSearch": {"alerts": {"list": rows}}} if kind == "detections" else {"cases": {"cases": rows}}})
        self.requests.append((url.path.split("/")[-1], dict(url.params)))
        if self.fail:
            return httpx.Response(self.fail.pop(0), headers={"Retry-After": "0"})
        if self.on_page:
            await self.on_page()
        kind, cursor = url.path.split("/")[-1], url.params.get("cursor")
        pages = {None: ("c1", True, 2), "c1": ("c2", False, 1), "c2": ("c2", False, 0)}
        nxt, more, count = pages[cursor]
        return httpx.Response(200, json={
            "next_cursor": nxt, "has_more": more, "items": [{"id": f"{kind}-{cursor}-{i}"} for i in range(count)]})


@pytest.fixture
def env(tmp_path, monkeypatch):
    fake, real = Fake(), httpx.AsyncClient
    monkeypatch.setattr(central.httpx, "AsyncClient",
                        lambda **kw: real(**kw, transport=httpx.MockTransport(fake)))
    (tmp_path / "token").write_text("x")
    store = Store(str(tmp_path / "state.json"), b"k" * 32)
    store.state.centrals = [Central(id="hq", client_id="x", client_secret="x", log_types=["events", "alerts"])]
    monkeypatch.setattr(central, "DETECTION_PAGE", 2)
    monkeypatch.setattr(central, "CASE_PAGE", 2)
    return fake, store, CentralWorker(store, "hq", str(tmp_path / "token"))


def test_two_cycles_no_duplicates(env):
    fake, store, w = env

    async def go():
        await w.sync()
        await w.sync()
    asyncio.run(go())
    assert w.last_error is None
    ids = [i["id"] for i in fake.ingested]
    assert len(ids) == len(set(ids)) == 6
    assert {i["sophos_source"] for i in fake.ingested} == {"central_event", "central_alert"}
    assert store.state.centrals[0].cursors == Cursors(events="c2", alerts="c2")
    for _, params in fake.requests:
        assert ("cursor" in params) != ("from_date" in params)


def test_vector_down_keeps_cursor(env):
    fake, store, w = env
    fake.ingest_status = 503
    asyncio.run(w.sync())
    assert store.state.centrals[0].cursors.events is None and "Vector" in w.last_error
    assert store.state.centrals[0].last_success_at is None
    fake.ingest_status = 200
    asyncio.run(w.sync())
    assert len(fake.ingested) == 6


def test_retries_429_and_renews_on_401(env):
    fake, _, w = env
    fake.fail = [429, 503, 401]
    asyncio.run(w.sync())
    assert w.last_error is None and len(fake.ingested) == 6


def test_reset_during_sync_wins(env):
    fake, store, w = env

    async def reset():
        fake.on_page = None
        async with store.edit() as draft:
            w.reset_cursors(draft.centrals[0])
    fake.on_page = reset
    asyncio.run(w.sync())
    assert store.state.centrals[0].cursors == Cursors()
    fake.requests.clear()
    asyncio.run(w.sync())
    assert "from_date" in fake.requests[0][1]
    assert store.state.centrals[0].cursors.events == "c2"


def test_settings_saved_during_sync_are_kept(env):
    fake, store, w = env

    async def save():
        fake.on_page = None
        async with store.edit() as draft:
            draft.centrals[0].poll_interval_sec = 300
    fake.on_page = save
    asyncio.run(w.sync())
    assert store.state.centrals[0].poll_interval_sec == 300
    assert store.state.centrals[0].cursors.events == "c2"


def test_tenant_change_resets_cursor(env):
    fake, store, w = env
    asyncio.run(w.sync())
    fake.tenant, w._session = "t2", None
    fake.requests.clear()
    asyncio.run(w.sync())
    assert "from_date" in fake.requests[0][1] and store.state.centrals[0].tenant_id == "t2"


@pytest.mark.parametrize("attr,value", [
    ("id_type", "partner"),
    ("region", "https://evil.example"),
    ("region", "https://api-x.central.sophos.com.evil.example"),
])
def test_rejects_bad_whoami(env, attr, value):
    fake, _, w = env
    setattr(fake, attr, value)
    asyncio.run(w.sync())
    assert w.last_error and not fake.requests


# Mẫu event rút gọn, đã thay ID và username bằng giá trị ví dụ.
SAMPLE = {
    "id": "00000000-0000-0000-0000-000000000001",
    "type": "Event::Endpoint::Threat::Detected",
    "name": "Malware detected: 'Trojan.Win32.Generic' at 'C:\\Users\\user1\\Downloads\\hoá đơn.exe'",
    "severity": "high",
    "source": "n/a",
    "when": "2026-12-25T04:15:22.123Z",
    "suser": "CORP\\user1",
    "origin": None,
}


def test_event_fields_reach_vector_unchanged(env):
    fake, _, w = env

    async def go():
        async with central.httpx.AsyncClient() as client:
            await w._ingest(client, "events", [SAMPLE])
    asyncio.run(go())
    assert fake.ingested == [{**SAMPLE, "sophos_source": "central_event", "collector_source": "hq"}]


def test_removed_source_stops_and_two_sources_are_separate(env, tmp_path):
    fake, store, w = env
    store.state.centrals.append(Central(id="branch", client_id="y", client_secret="y", log_types=["events"]))
    asyncio.run(CentralWorker(store, "branch", w.token_path).sync())
    assert store.state.centrals[1].cursors.events == "c2" and store.state.centrals[0].cursors.events is None
    assert {i["collector_source"] for i in fake.ingested} == {"branch"}

    async def remove():
        fake.on_page = None
        async with store.edit() as draft:
            draft.centrals.pop(0)
    fake.on_page = remove
    asyncio.run(w.sync())
    assert [c.id for c in store.state.centrals] == ["branch"] and not w.running


WINDOWED = ["detections", "audit", "cases"]


def detection(name, at):
    return at, {"id": name, "metadata": {"created_at": {"seconds": at}}}


def audit(name, at, kind="login"):
    return at, {"id": name, "occurredAt": _iso(at), "itemType": kind}


def case(at):
    return at, {"id": "case-1", "updatedAt": _iso(at).replace("Z", ".70846Z")}


def ids(fake, source):
    return [i["id"] for i in fake.ingested if i["sophos_source"] == source]


def test_windowed_types_page_dedupe_and_catch_late_rows(env):
    fake, store, w = env
    store.state.centrals[0].log_types = WINDOWED
    now = int(time.time())
    fake.rows["detections"] = [detection(f"d{i}", now - 900 + i) for i in range(5)]
    fake.rows["audit"] = [audit(f"a{i}", now - 900 + i) for i in range(5)] + [audit("noise", now - 60, "taegis")]
    fake.rows["cases"] = [case(now - 5 * DAY), case(now - 600)]
    asyncio.run(w.sync())
    assert w.last_error is None
    assert ids(fake, "central_detection") == [f"d{i}" for i in range(5)], "cũ nhất trước, đủ mọi trang"
    assert ids(fake, "central_audit") == [f"a{i}" for i in range(5)]
    assert ids(fake, "central_case") == ["case-1"] * 2, "mỗi lần case đổi là một dòng"
    assert w.status()["counts"] == {"events": 0, "alerts": 0, "detections": 5, "audit": 5, "cases": 2}

    # App khởi động lại: worker mới vẫn không gửi trùng, và lấy được dòng đến trễ.
    fake.ingested.clear()
    fake.rows["detections"].insert(0, detection("late", now - 1500))
    asyncio.run(CentralWorker(store, "hq", w.token_path).sync())
    assert [i["id"] for i in fake.ingested] == ["late"]


def test_window_after_long_downtime_goes_day_by_day(env):
    fake, store, w = env
    now = int(time.time())
    store.state.centrals[0].log_types = ["detections"]
    store.state.centrals[0].cursors.detections = Window(since=now - 3 * DAY - 100, seen={"old": now - 9 * DAY})
    fake.rows["detections"] = [detection("a", now - 3 * DAY), detection("b", now - DAY), detection("c", now - 30)]
    asyncio.run(w.sync())
    assert ids(fake, "central_detection") == ["a", "b", "c"]
    assert {end - start <= DAY for _, start, end in fake.queries} == {True} and len({q[1] for q in fake.queries}) == 4
    cursor = store.state.centrals[0].cursors.detections
    assert now - OVERLAP <= cursor.since <= now and set(cursor.seen) == {"c"}


def test_vector_down_keeps_window(env):
    fake, store, w = env
    store.state.centrals[0].log_types = ["detections"]
    fake.rows["detections"] = [detection("a", int(time.time()) - 30)]
    fake.ingest_status = 503
    asyncio.run(w.sync())
    assert store.state.centrals[0].cursors.detections is None and "Detection: Vector" in w.last_error
    fake.ingest_status = 200
    asyncio.run(w.sync())
    assert ids(fake, "central_detection") == ["a"]


@pytest.mark.parametrize("response,text", [
    (httpx.Response(403), "Detection: credential không có quyền"),
    (httpx.Response(200, json={"errors": [{"message": "failed to parse cql query"}], "data": None}), "Detection: Sophos báo lỗi: failed to parse"),
])
def test_one_failing_type_does_not_stop_the_others(env, response, text):
    fake, store, w = env
    store.state.centrals[0].log_types = ["events", "alerts", *WINDOWED]
    fake.broken["detections"] = response
    fake.rows["audit"] = [audit("a", int(time.time()) - 30)]
    asyncio.run(w.sync())
    assert w.last_error.startswith(text) and "Audit" not in w.last_error
    assert len(fake.ingested) == 7 and store.state.centrals[0].cursors.events == "c2"
    assert store.state.centrals[0].last_success_at, "SIEM vẫn chạy thì không báo sắp mất dữ liệu"


def test_only_selected_types_and_severity(env):
    fake, store, w = env
    store.state.centrals[0].log_types = ["detections"]
    store.state.centrals[0].detection_min_severity = 0.4
    seen, call = [], w._graphql
    w._graphql = lambda client, query, variables: seen.append(variables["in"]["cql_query"]) or call(client, query, variables)
    asyncio.run(w.sync())
    assert "severity >= 0.40 " in seen[0] and not fake.requests and {q[0] for q in fake.queries} == {"detections"}
