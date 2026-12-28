"""Kéo năm loại log từ Sophos Central rồi đẩy sang Vector: SIEM API, Audit API và GraphQL của XDR."""
import asyncio
import json
import logging
import random
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import httpx

from state import CENTRAL_TYPES, Central, Cursors, Store, Window

log = logging.getLogger("central")

TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
WHOAMI_URL = "https://api.central.sophos.com/whoami/v1"
INGEST_URL = "http://vector:8080/ingest"
REGION_RE = re.compile(r"https://api-[a-z0-9-]+\.central\.sophos\.com")
MAX_PAGES = 500
MAX_ATTEMPTS = 5
SIEM = ("events", "alerts")
LABELS = {"events": "Event", "alerts": "Alert", "detections": "Detection", "audit": "Audit", "cases": "Case"}
AUDIT_URL = "https://api.central.sophos.com/audit/v1/audit-events"  # chỉ có ở host chung, không có ở data region
GRAPHQL_URL = "https://api.taegis.sophos.com/graphql"
DAY = 86400
OVERLAP = 3600  # Detection có thể xuất hiện trễ hơn created_at, đã đo tới 9 phút
MAX_AGE = 89 * DAY  # Audit API chỉ cho hỏi 90 ngày
SPAN = {"detections": DAY, "audit": DAY, "cases": 30 * DAY}  # hỏi mỗi lần tối đa chừng này, để không giữ quá nhiều log trong RAM
INGEST_ROWS = 500
DETECTION_PAGE, CASE_PAGE = 1000, 100  # mức tối đa của API

DETECTIONS = """query($in: SearchRequestInput) { detectionSearch(in: $in) { alerts { list {
  id status resolution_reason sensor_types attack_technique_ids is_mdr
  metadata { title description severity confidence
    created_at { seconds } began_at { seconds } inserted_at { seconds } creator { detector { detector_id } } }
  event_ids { id } investigation_ids { id } entities { entities } key_entities { entity label }
} } } }"""
# severity của case là số, của event và alert là chữ: để cùng tên thì Elasticsearch từ chối log đến sau.
CASES = """query($a: CasesArguments!) { cases(arguments: $a) { cases {
  id shortId title case_severity: severity createdAt updatedAt createdById primaryStatus { name } primaryVerdict { name }
  closeReason riskScore managedBy detectionsCount eventsCount assetsCount tags assigneeId closedAt archivedAt
} } }"""


class CentralError(Exception):
    """Lỗi có thông báo hiển thị được cho người dùng."""


class Superseded(Exception):
    """Cursor đã bị reset, hoặc nguồn đã bị xoá, trong lúc đang sync."""


def _retry_delay(response: httpx.Response | None, attempt: int) -> float:
    retry_after = response.headers.get("Retry-After", "") if response is not None else ""
    if retry_after.isdigit():
        return min(int(retry_after), 300)
    return min(2**attempt, 60) + random.random()


async def _authenticate(client, client_id, client_secret, attempts=MAX_ATTEMPTS):
    r = await _request(client, "POST", TOKEN_URL, attempts, data={
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "token",
    })
    if r.status_code != 200:
        raise CentralError(f"Sophos từ chối credential (HTTP {r.status_code})")
    body = r.json()
    token = body["access_token"]

    r = await _request(client, "GET", WHOAMI_URL, attempts, headers={"Authorization": f"Bearer {token}"})
    if r.status_code != 200:
        raise CentralError(f"whoami trả HTTP {r.status_code}")
    who = r.json()
    if who.get("idType") != "tenant":
        raise CentralError("Chỉ hỗ trợ credential cấp tenant")
    region = (who.get("apiHosts") or {}).get("dataRegion") or ""
    # Token được gửi tới host này, nên chỉ chấp nhận đúng miền của Sophos.
    if not REGION_RE.fullmatch(region):
        raise CentralError(f"dataRegion không hợp lệ: {region!r}")
    return (token, int(body.get("expires_in", 3600))), who["id"], region


async def _request(client, method, url, attempts=MAX_ATTEMPTS, **kwargs) -> httpx.Response:
    """Thử lại khi mất mạng, 429 và 5xx. Mã khác trả về cho nơi gọi xử lý."""
    for attempt in range(1, attempts + 1):
        response, reason = None, ""
        try:
            response = await client.request(method, url, **kwargs)
            if response.status_code != 429 and response.status_code < 500:
                return response
            reason = f"HTTP {response.status_code}"
        except httpx.TransportError as e:
            reason = type(e).__name__
        if attempt < attempts:
            await asyncio.sleep(_retry_delay(response, attempt))
    raise CentralError(f"Không gọi được {httpx.URL(url).host}: {reason}")


def _ok(r: httpx.Response) -> dict:
    if r.status_code in (401, 403):
        raise CentralError(f"credential không có quyền, hoặc tenant không có license (HTTP {r.status_code})")
    if r.status_code != 200:
        raise CentralError(f"{r.url.host} trả HTTP {r.status_code}")
    return r.json()


async def test_credential(client_id: str, client_secret: str) -> dict:
    async with httpx.AsyncClient(timeout=5) as client:
        _, tenant, region = await _authenticate(client, client_id, client_secret, attempts=1)
    return {"tenant_id": tenant, "data_region": region}


def _iso(at: int) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp())


def _find(state, source_id: str) -> Central | None:
    return next((c for c in state.centrals if c.id == source_id), None)


class CentralWorker:
    """Kéo log của một nguồn Central. Mỗi nguồn có worker, token và cursor riêng."""

    def __init__(self, store: Store, source_id: str, token_path: str):
        self.store = store
        self.id = source_id
        self.generation = 0
        self.token_path = token_path
        self.wake = asyncio.Event()
        self.running = False
        self.last_run_at = None
        self.last_error = None
        self.last_counts = dict.fromkeys(CENTRAL_TYPES, 0)
        self.on_ingest = lambda size: None  # gọi với số byte log gốc mà Vector vừa nhận
        self._session = None  # (credential, hạn dùng, token, tenant_id, data_region)

    @property
    def config(self) -> Central:
        config = _find(self.store.state, self.id)
        if config is None:
            raise Superseded
        return config

    def reset_cursors(self, draft_central: Central) -> None:
        """Gọi khi đang ở trong store.edit(): lần sync đang chạy sẽ bỏ kết quả của nó."""
        self.generation += 1
        draft_central.cursors = Cursors()

    def status(self) -> dict:
        c = self.config
        return {
            "id": c.id,
            "enabled": c.enabled,
            "rate": sum(self.last_counts.values()) / c.poll_interval_sec if c.enabled else 0,
            "running": self.running,
            "last_run_at": self.last_run_at,
            "last_success_at": c.last_success_at,
            "log_types": c.log_types,
            "counts": self.last_counts,
            "last_error": self.last_error,
            "tenant_id": c.tenant_id,
            "data_region": c.data_region,
        }

    async def run_forever(self, delay: float = 0) -> None:
        await asyncio.sleep(delay)
        while True:
            if self.config.enabled and not self.running:
                await self.sync()
            try:
                await asyncio.wait_for(self.wake.wait(), self.config.poll_interval_sec)
            except TimeoutError:
                pass
            self.wake.clear()

    async def sync(self) -> None:
        """Một chu kỳ. Lỗi được ghi vào last_error, không ném ra ngoài."""
        self.running = True
        self.last_run_at = time.time()
        self.last_counts = dict.fromkeys(CENTRAL_TYPES, 0)
        kinds = self.config.log_types
        generation = self.generation
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                _, tenant, region = await self._login(client)
                async with self._edit(generation) as c:
                    if c.tenant_id and c.tenant_id != tenant:
                        self.reset_cursors(c)
                        generation = self.generation
                    c.tenant_id, c.data_region = tenant, region
                results = await asyncio.gather(
                    *(self._pull(client, kind, generation) for kind in kinds), return_exceptions=True
                )
            failed = {kind: r for kind, r in zip(kinds, results) if isinstance(r, BaseException)}
            for result in failed.values():
                if isinstance(result, Superseded):
                    raise result
            # Chỉ SIEM API mất log sau 24 giờ, nên loại khác lỗi không được làm cảnh báo mất dữ liệu.
            if not failed.keys() & (set(kinds) & set(SIEM) or set(kinds)):
                async with self._edit(generation) as c:
                    c.last_success_at = time.time()
            if failed:
                raise CentralError(self._explain(failed))
            if self.last_error:
                log.info("%s: sync đã chạy lại bình thường", self.id)
            self.last_error = None
            log.log(logging.INFO if any(self.last_counts.values()) else logging.DEBUG, "%s: sync xong, %s, %.1f giây",
                    self.id, ", ".join(f"{self.last_counts[k]} {LABELS[k]}" for k in kinds), time.time() - self.last_run_at)
        except Superseded:
            log.info("%s: bỏ kết quả sync vì vừa có yêu cầu lấy lại log cũ", self.id)
        except CentralError as e:
            self.last_error = str(e)
            log.warning("%s: sync lỗi: %s", self.id, e)
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            log.exception("%s: sync lỗi", self.id)
        finally:
            self.running = False

    def _explain(self, failed: dict[str, BaseException]) -> str:
        """Loại log nào lỗi gì. Cùng một lỗi thì chỉ viết một lần."""
        reasons = {}
        for kind, e in failed.items():
            if not isinstance(e, CentralError):
                log.error("%s %s: lỗi ngoài dự kiến", self.id, kind, exc_info=e)
            reasons.setdefault(str(e) if isinstance(e, CentralError) else f"{type(e).__name__}: {e}", []).append(LABELS[kind])
        return "; ".join(f"{', '.join(labels)}: {reason}" for reason, labels in reasons.items())

    @asynccontextmanager
    async def _edit(self, generation: int):
        async with self.store.edit() as draft:
            self._check(generation)
            c = _find(draft, self.id)
            if c is None:
                raise Superseded
            yield c

    def _check(self, generation: int) -> None:
        if generation != self.generation:
            raise Superseded

    async def _login(self, client: httpx.AsyncClient, renew: bool = False) -> tuple[str, str, str]:
        c = self.config
        credential = (c.client_id, c.client_secret)
        s = self._session
        if renew or not s or s[0] != credential or s[1] < time.time():
            (token, ttl), tenant, region = await _authenticate(client, *credential)
            self._session = s = (credential, time.time() + ttl - 60, token, tenant, region)
        return s[2:]

    async def _pull(self, client: httpx.AsyncClient, kind: str, generation: int) -> None:
        await (self._pull_siem if kind in SIEM else self._pull_window)(client, kind, generation)

    async def _pull_window(self, client: httpx.AsyncClient, kind: str, generation: int) -> None:
        """API lọc theo thời gian: mỗi lần hỏi lùi lại OVERLAP để không sót log đến trễ, rồi bỏ id đã lấy."""
        now, saved = int(time.time()), getattr(self.config.cursors, kind)
        # Lần đầu lấy cả case của 30 ngày: case đang mở có thể nhiều ngày không đổi.
        first = SPAN["cases"] if kind == "cases" else self.config.from_date_offset_minutes * 60
        since, seen = (max(saved.since, now - MAX_AGE), dict(saved.seen)) if saved else (now - first, {})
        fetch = getattr(self, f"_fetch_{kind}")
        while True:
            end = min(now, since + SPAN[kind])
            new = {key: (at, item) for key, at, item in await fetch(client, since, end) if key not in seen}
            log.debug("%s %s: %d dòng mới từ %s", self.id, kind, len(new), _iso(since))
            rows = [item for _, item in sorted(new.values(), key=lambda row: row[0])]
            for i in range(0, len(rows), INGEST_ROWS):
                self._check(generation)
                await self._ingest(client, kind, rows[i:i + INGEST_ROWS])
            since = max(since, min(end, now - OVERLAP))
            seen |= {key: at for key, (at, _) in new.items()}
            seen = {key: at for key, at in seen.items() if at >= since - OVERLAP}
            async with self._edit(generation) as c:
                setattr(c.cursors, kind, Window(since=since, seen=seen))
            self.last_counts[kind] += len(rows)
            if end == now:
                return

    async def _fetch_audit(self, client, start: int, end: int) -> list[tuple[str, int, dict]]:
        rows, params = [], {"startDate": _iso(start), "endDate": _iso(end), "pageSize": 500}
        for _ in range(MAX_PAGES):
            page = _ok(await self._call(client, "GET", AUDIT_URL, params=params))
            # Dòng taegis chỉ ghi dịch vụ nội bộ của Sophos gọi nhau, gần như không có nội dung.
            rows += [(i["id"], _epoch(i["occurredAt"]), i) for i in page.get("items") or [] if i.get("itemType") != "taegis"]
            params["pageFromKey"] = (page.get("pages") or {}).get("nextKey")
            if not params["pageFromKey"]:
                return rows
        raise CentralError(f"quá {MAX_PAGES} trang trong một lần hỏi")

    async def _fetch_detections(self, client, start: int, end: int) -> list[tuple[str, int, dict]]:
        cql = (f"FROM detection WHERE severity >= {self.config.detection_min_severity:.2f} "
               f"EARLIEST='{_iso(start)}' LATEST='{_iso(end)}' | sort by created_at asc")
        rows = []
        for page in range(MAX_PAGES):
            data = await self._graphql(client, DETECTIONS, {"in": {"limit": DETECTION_PAGE, "offset": page * DETECTION_PAGE, "cql_query": cql}})
            items = data["detectionSearch"]["alerts"]["list"] or []
            rows += [(i["id"], i["metadata"]["created_at"]["seconds"], i) for i in items]
            if len(items) < DETECTION_PAGE:
                return rows
        raise CentralError(f"quá {MAX_PAGES} trang trong một lần hỏi")

    async def _fetch_cases(self, client, start: int, end: int) -> list[tuple[str, int, dict]]:
        """Mỗi lần case thay đổi là một dòng mới, nên khoá gồm cả updatedAt."""
        query, rows = f"updatedAt >= '{_iso(start)}' and updatedAt < '{_iso(end)}'", []
        for page in range(1, MAX_PAGES + 1):
            data = await self._graphql(client, CASES, {"a": {"query": query, "pagination": {"offset": {"page": page, "perPage": CASE_PAGE}}}})
            items = data["cases"]["cases"] or []
            rows += [(f"{i['id']}@{i['updatedAt']}", _epoch(i["updatedAt"]), i) for i in items]
            if len(items) < CASE_PAGE:
                return rows
        raise CentralError(f"quá {MAX_PAGES} trang trong một lần hỏi")

    async def _graphql(self, client, query: str, variables: dict) -> dict:
        body = _ok(await self._call(client, "POST", GRAPHQL_URL, json={"query": query, "variables": variables}))
        if body.get("errors"):  # GraphQL báo lỗi trong body, với HTTP 200
            raise CentralError(f"Sophos báo lỗi: {str(body['errors'][0].get('message'))[:200]}")
        return body["data"]

    async def _pull_siem(self, client: httpx.AsyncClient, kind: str, generation: int) -> None:
        c = self.config
        cursor = getattr(c.cursors, kind)
        from_date = int(time.time()) - c.from_date_offset_minutes * 60
        for _ in range(MAX_PAGES):
            page = await self._page(client, kind, cursor, from_date)
            items = page.get("items") or []
            log.debug("%s %s: một trang có %d dòng, còn nữa: %s", self.id, kind, len(items), bool(page.get("has_more")))
            self._check(generation)
            if items:
                await self._ingest(client, kind, items)
            next_cursor = page.get("next_cursor")
            unchanged = not next_cursor or next_cursor == cursor
            if not unchanged:
                async with self._edit(generation) as c:
                    setattr(c.cursors, kind, next_cursor)
                cursor = next_cursor
            self.last_counts[kind] += len(items)
            if unchanged or not page.get("has_more"):
                return
        log.warning("%s %s: dừng ở %d trang, chu kỳ sau kéo tiếp", self.id, kind, MAX_PAGES)

    async def _page(self, client, kind, cursor, from_date) -> dict:
        params = {"limit": 1000, **({"cursor": cursor} if cursor else {"from_date": from_date})}
        r = await self._call(client, "GET", f"/siem/v1/{kind}", params=params)
        if r.status_code == 400 and cursor:
            raise CentralError("SIEM API từ chối vị trí đọc đã lưu (HTTP 400). Nếu lỗi lặp lại, hãy mở nguồn này, mục Nâng cao, bấm Lấy lại log cũ.")
        return _ok(r)

    async def _call(self, client, method: str, url: str, **kwargs) -> httpx.Response:
        """url bắt đầu bằng / là của data region. Token hết hạn thì đăng nhập lại một lần."""
        for renew in (False, True):
            token, tenant, region = await self._login(client, renew)
            r = await _request(client, method, f"{region}{url}" if url.startswith("/") else url, headers={
                "Authorization": f"Bearer {token}",
                "X-Tenant-ID": tenant,
            }, **kwargs)
            if r.status_code != 401:
                break
        return r

    async def _ingest(self, client, kind, items) -> None:
        body = "".join(
            json.dumps({**item, "sophos_source": CENTRAL_TYPES[kind], "collector_source": self.id}, ensure_ascii=False) + "\n"
            for item in items
        )
        with open(self.token_path, encoding="utf-8") as f:
            token = f.read().strip()
        try:
            r = await client.post(INGEST_URL, content=body.encode(), headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/x-ndjson",
            })
        except httpx.TransportError as e:
            raise CentralError(f"Không gửi được sang Vector: {type(e).__name__}") from e
        if r.status_code != 200:
            raise CentralError(f"Vector trả HTTP {r.status_code} khi nhận log Central")
        self.on_ingest(sum(len(json.dumps(item, ensure_ascii=False).encode()) for item in items))
