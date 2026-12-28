"""Đọc /health và Prometheus metrics của Vector, theo dõi log bị bỏ và reload."""
import asyncio
import logging
import re
import time

import httpx

log = logging.getLogger("vector")

HEALTH_URL = "http://vector:8686/health"
METRICS_URL = "http://vector:9598/metrics"
SOURCES_URL = "http://vector:9599/metrics"
POLL_INTERVAL = 10
RELOAD_WAIT = 15  # quá mức này thì ghi lại file, thêm một lần nữa vẫn chưa nạp thì cảnh báo
FRESH_SECS = 120  # Vector chạy chưa lâu hơn mức này thì số đếm của nó đều là mới
ALERT_WINDOW = 86400
ERROR_WINDOW = 120
DROP_WINDOW = 600

SAMPLE_RE = re.compile(r"^(\w+)(?:\{(.*)\})? (\S+)")
LABEL_RE = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
REVISION_RE = re.compile(r"_r\d+$")
SINK_RE = re.compile(r"(local|s3|dest)_(?!.*_shape_r\d+$)")
SOURCE_PREFIX = "source_count."
DATA_FILE = 128 * 1024**2  # disk buffer của Vector chia thành các file cỡ này
FULL_RATIO = 0.95
MARK_SECS = 600  # khoảng cách giữa hai mốc ghi thời điểm log vào buffer

COUNTERS = {
    "vector_component_received_events_total": "received",
    "vector_component_sent_events_total": "sent",
    "vector_component_errors_total": "errors",
    "vector_buffer_size_bytes": "buffer_bytes",
    "vector_buffer_max_size_bytes": "buffer_max_bytes",
    "vector_buffer_received_events_total": "buffered",
    "vector_buffer_received_bytes_total": "buffer_received_bytes",
    "vector_component_sent_bytes_total": "bytes",
    "vector_http_client_requests_sent_total": "requests",
}


def usable_buffer(max_bytes: float) -> float:
    """Vector nghẽn khi chỉ còn chỗ cho một file nữa, nên buffer nhỏ đầy sớm hơn max_size nhiều."""
    return max(1, max_bytes // DATA_FILE - 1) * DATA_FILE


def parse(text: str) -> dict:
    """Gộp metric theo component. Counter chưa xuất hiện coi như 0."""
    out = {"components": {}, "reloads": 0, "reload_errors": 0, "uptime": None, "blocked": {}, "udp_dropped": None, "raw": {}}

    def component(name: str) -> dict:
        return out["components"].setdefault(
            name, {**dict.fromkeys(COUNTERS.values(), 0), "discarded": 0, "dropped_by_policy": 0, "failed": 0}
        )

    for line in text.splitlines():
        m = SAMPLE_RE.match(line)
        if not m:
            continue
        name, labels, value = m[1], dict(LABEL_RE.findall(m[2] or "")), float(m[3])
        cid = labels.get("component_id")
        if cid in ("source_count", "fw_gate") and "output" in labels:
            cid = f"{cid}.{labels['output']}"
        if name == "slc_blocked_total":
            key = (labels.get("ip", ""), labels.get("device", ""))
            out["blocked"][key] = out["blocked"].get(key, 0) + value
        elif name in ("slc_raw_bytes_total", "slc_parse_errors_total"):
            out["raw"].setdefault(labels.get("source", ""), [0, 0])[name == "slc_parse_errors_total"] += value
        elif name == "slc_udp_dropped":
            out["udp_dropped"] = value
        elif name == "vector_reloaded_total":
            out["reloads"] += value
        elif name == "vector_uptime_seconds":
            out["uptime"] = value
        elif name == "vector_component_errors_total" and labels.get("error_code") in ("config_load", "reload"):
            out["reload_errors"] += value
        elif name == "vector_component_discarded_events_total" and cid:
            component(cid)["dropped_by_policy" if labels.get("intentional") == "true" else "discarded"] += value
        elif name == "vector_http_client_errors_total" and cid:
            # Mất kết nối tới đích HTTP/S3 không tính vào component_errors vì Vector còn thử lại.
            component(cid)["errors"] += value
            component(cid)["failed"] += value
        elif name == "vector_http_client_responses_total" and cid:
            component(cid)["failed"] += value * (not labels.get("status", "").startswith("2"))
            if labels.get("status", "").startswith("5") or labels.get("status") == "429":
                component(cid)["errors"] += value
        elif name in COUNTERS and cid:
            component(cid)[COUNTERS[name]] += value
    return out


def _revision(name: str) -> int:
    m = REVISION_RE.search(name)
    return int(m[0][2:]) if m else 0


class VectorMonitor:
    def __init__(self):
        self.healthy = False
        self.snapshot = parse("")
        self.discard_alerts = {}  # tên sink không kèm revision -> thời điểm tăng gần nhất
        self.error_alerts = {}
        self.flows = {}  # sink -> các transform đưa log vào sink đó, và sink có bỏ log khi buffer đầy không
        self.drops = {}  # tên sink không kèm revision -> số log bị bỏ vì buffer đầy
        self.drop_alerts = {}
        self.udp_drops = []  # (thời điểm, số log) trong DROP_WINDOW gần nhất
        # Gọi với (tên sink, số log, rejected=đích từ chối chứ không phải buffer đầy, since=log bị mất có thể cũ tới lúc nào).
        self.on_drop = None
        self.last_seen = {}  # nguồn -> lúc số log tăng gần nhất
        self.healthy_since = time.time()
        # component -> số đếm đã đưa vào tally, và "sinks" (xem _track). Giữ qua lần app khởi động lại.
        self.counted = {}
        self.tally = {}  # tên trong lịch sử -> [số log, bị bỏ, lỗi] từ lần ghi trước
        self._sampled = False
        self._updated_at = None
        self.rates = {}  # component -> {"received": log/giây, "sent": log/giây}
        self.last_render_at = None
        self.reload_failed = False
        self._pending = None  # (reloads, reload_errors) lúc ghi file, là None khi chưa đọc Vector lần nào
        self.rewrite_config = None  # ghi lại đúng cấu hình hiện tại, để Vector nạp lần nữa
        self._wait_until, self._rewritten = 0.0, False

    async def run_forever(self) -> None:
        async with httpx.AsyncClient(timeout=5) as client:
            while True:
                await self.poll(client)
                await asyncio.sleep(POLL_INTERVAL)

    async def poll(self, client: httpx.AsyncClient) -> None:
        try:
            health, metrics, sources = await asyncio.gather(client.get(HEALTH_URL), client.get(METRICS_URL), self._sources(client))
            self._set_healthy(health.status_code == 200)
            if metrics.status_code == 200:
                self.update(parse(metrics.text + sources))
        except (httpx.HTTPError, ValueError) as e:
            self._set_healthy(False, f" ({type(e).__name__})")

    def _set_healthy(self, healthy: bool, reason: str = "") -> None:
        if healthy and not self.healthy:
            self.healthy_since = time.time()
            log.info("Vector đang chạy")
        elif self.healthy and not healthy:
            log.warning("Vector không phản hồi%s", reason)
        self.healthy = healthy

    @staticmethod
    async def _sources(client: httpx.AsyncClient) -> str:
        """Cổng này chỉ có khi đang nhận log Firewall, nên không đọc được không có nghĩa là Vector hỏng."""
        try:
            r = await client.get(SOURCES_URL)
            return "\n" + r.text if r.status_code == 200 else ""
        except httpx.HTTPError:
            return ""

    def update(self, new: dict) -> None:
        now = time.time()
        for cid, c in new["components"].items():
            old = self.snapshot["components"].get(cid, {})
            before = old.get("discarded", 0)
            # Vector restart thì counter về 0, khi đó giá trị mới khác 0 cũng là tăng.
            if c["discarded"] > before or 0 < c["discarded"] < before:
                self.discard_alerts[REVISION_RE.sub("", cid)] = now
            # Mẫu đầu tiên sau khi app khởi động chứa cả lỗi cũ, không phải lỗi đang xảy ra.
            if self._sampled and c["errors"] > old.get("errors", 0) and SINK_RE.match(cid):
                self.error_alerts[REVISION_RE.sub("", cid)] = now
        self.discard_alerts = {k: t for k, t in self.discard_alerts.items() if now - t < ALERT_WINDOW}
        self.error_alerts = {k: t for k, t in self.error_alerts.items() if now - t < ERROR_WINDOW}
        if self._sampled and now > self._updated_at:
            self.rates = {cid: self._rate(cid, c, now - self._updated_at) for cid, c in new["components"].items()}
        before = self.counted.get("sinks", {})
        self.counted["sinks"] = sinks = self._track(new, now, before)
        self._count_drops(new, now, before, sinks)
        for cid, c in new["components"].items():
            before = self.snapshot["components"].get(cid, {}).get("sent", 0)
            # Lần đọc đầu tiên không biết log đến lúc nào, chỉ ghi khi chưa có mốc nào.
            if cid.startswith(SOURCE_PREFIX) and c["sent"] and (c["sent"] != before if self._sampled else cid[len(SOURCE_PREFIX):] not in self.last_seen):
                self.last_seen[cid[len(SOURCE_PREFIX):]] = now
        self._count_udp_drops(new["udp_dropped"], now)
        self._tally(new)
        self.snapshot = new
        self._sampled, self._updated_at = True, now
        self._check_reload(now)

    def take(self) -> tuple[dict, dict, dict]:
        """Lấy số liệu ra để ghi. Gọi từ event loop, vì các dict này đổi ở mỗi lần đọc Vector."""
        tally, self.tally = self.tally, {}
        return tally, dict(self.counted), dict(self.last_seen)

    def give_back(self, tally: dict) -> None:
        for name, row in tally.items():
            self.add(name, *row)

    def add(self, name: str, count: float, lost: float = 0, errors: float = 0) -> None:
        row = self.tally.setdefault(name, [0, 0, 0])
        for i, value in enumerate((count, lost, errors)):
            row[i] += int(value)

    def _tally(self, new: dict) -> None:
        for cid, c in new["components"].items():
            if cid.startswith(SOURCE_PREFIX):
                name, values = "src:" + cid[len(SOURCE_PREFIX):], (c["sent"], 0, 0)
            elif cid == "fw_gate.blocked":
                name, values = "blocked", (c["sent"], 0, 0)
            elif SINK_RE.match(cid):
                name, values = REVISION_RE.sub("", cid), (c["sent"], c["discarded"], c["errors"])
            else:
                continue
            _, lost, _ = self._advance(new, cid, name, values)
            if SINK_RE.match(cid):
                if lost and self.on_drop:
                    self.on_drop(name, int(lost), rejected=True, since=self.counted["sinks"][cid]["since"])
                # Sink file báo số byte trước khi nén. Dung lượng thật đo từ file.
                self._advance(new, f"bytes {cid}", f"{'json' if name.startswith('local_') else 'bytes'}:{name}", (c["bytes"], 0, 0))
                self._advance(new, f"req {cid}", f"req:{name}", (c["requests"], 0, c["failed"]))
        for source, (size, bad) in new["raw"].items():
            self._advance(new, f"raw {source}", f"raw:{source}", (size, 0, bad))

    def _advance(self, new: dict, key: str, name: str, values: tuple) -> list:
        """Cộng phần tăng thêm từ lần đọc trước vào lịch sử, và trả về phần đó. Tính cả lúc app không chạy."""
        before = self.counted.get(key)
        if before is None:
            # App chưa từng đếm số này mà Vector đã chạy lâu, như vừa nâng cấp: không biết phần cũ thuộc giờ nào.
            old = not self._sampled and (new["uptime"] or 0) > FRESH_SECS
            before = values if old else (0, 0, 0)
        # Số đếm nhỏ hơn lần trước nghĩa là Vector vừa khởi động lại từ 0.
        delta = [v - b if v >= b else v for v, b in zip(values, before)]
        self.counted[key] = values
        if any(delta):
            self.add(name, *delta)
        return delta

    def _track(self, new: dict, now: float, before: dict) -> dict:
        """Với mỗi sink: số log đã vào nhánh, vào buffer, ra khỏi buffer, và các mốc (thời điểm, số log vào buffer lúc đó).

        Buffer ra theo thứ tự vào, nên từ số log đã ra suy được log sắp ra vào buffer từ lúc nào.
        """
        out = {}
        for cid, c in new["components"].items():
            if not SINK_RE.match(cid):
                continue
            old, inputs = before.get(cid), self.flows.get(cid, [])
            came = sum(new["components"][i]["sent"] for i in inputs) if inputs and all(i in new["components"] for i in inputs) else None
            done = c["sent"] + c["discarded"]
            marks, left = (old["marks"], old["done"]) if old else ([[now, 0]], 0)
            if old and (c["buffered"] < old["stored"] or done < old["done"]):
                # Vector khởi động lại: đếm lại từ 0, bắt đầu bằng phần còn trong buffer.
                marks, left = [[marks[0][0], 0]], 0
            if now - marks[-1][0] >= MARK_SECS:
                marks = [*marks, [now, c["buffered"]]]
            since = max((at for at, stored in marks if stored <= left), default=marks[0][0])
            passed = [i for i, (_, stored) in enumerate(marks) if stored <= done]
            out[cid] = {"at": now, "came": came, "stored": c["buffered"], "done": done, "since": since, "marks": marks[passed[-1] if passed else 0:],
                        "used": c["buffer_bytes"], "got": c["buffer_received_bytes"]}
        if (new["uptime"] or 0) < FRESH_SECS:  # Vector vừa chạy lại nên có thể chưa báo hết các sink
            out |= {cid: old for cid, old in before.items() if cid not in out}
        return out

    def _count_udp_drops(self, total: float | None, now: float) -> None:
        """Kernel bỏ gói UDP trước khi tới Vector. Số đếm về 0 khi container Vector chạy lại."""
        if total is not None:
            before = self.counted.get("udp_dropped", 0)
            self.counted["udp_dropped"] = total
            if lost := int(total - before if total >= before else total):
                self.add("udp_dropped", 0, lost)
                self.udp_drops.append((now, lost))
        self.udp_drops = [d for d in self.udp_drops if now - d[0] < DROP_WINDOW]

    @property
    def udp_lost(self) -> int:
        return sum(n for _, n in self.udp_drops)

    def _count_drops(self, new: dict, now: float, before: dict, after: dict) -> None:
        """Vector 0.64 không có metric nào cho log bị bỏ vì buffer đầy, nên phải tự tính."""
        for sink in self.flows:
            c, old, row = new["components"].get(sink), before.get(sink), after.get(sink)
            if not c or not old or old["came"] is None or row["came"] is None:
                continue
            came, stored = row["came"] - old["came"], row["stored"] - old["stored"]
            if came < 0 or stored < 0 or (new["uptime"] is not None and new["uptime"] < now - old["at"]):  # Vector vừa restart
                continue
            if self._sampled:
                used = max(c["buffer_bytes"], self.snapshot["components"].get(sink, c)["buffer_bytes"])
            else:
                # Lúc app không chạy, buffer không thể chứa nhiều hơn mức lần đọc trước cộng mọi thứ vào từ đó tới nay.
                # Mức này vẫn chưa đầy thì chắc chắn không bỏ log. Bản cũ hơn v0.8.2 không lưu số byte: coi như có đầy.
                used = old["used"] + c["buffer_received_bytes"] - old["got"] if "got" in old else float("inf")
            full = used >= FULL_RATIO * usable_buffer(c["buffer_max_bytes"])
            # [số log vào trừ số log đã nằm trong buffer, buffer có đầy không, lúc đọc trước đó] của ba lần đọc gần nhất.
            # Lưu cùng số đếm, để app dừng giữa chừng không làm mất kết luận.
            history = old.get("lag", [[0, False, old["at"]]])
            row["lag"] = history = [*history, [history[-1][0] + came - stored, full, old["at"]]][-3:]
            if len(history) < 3:
                continue
            # Log đang trên đường vào buffer cũng làm lệch, nhưng lệch đó không giữ qua ba lần đọc.
            # Vector báo dung lượng buffer chậm hơn số log, nên chỉ cần một trong ba lần thấy đầy.
            settled = min(lag for lag, *_ in history)
            was_full = any(seen for _, seen, _ in history)
            since = history[0][2]
            row["lag"] = [[lag - settled, *rest] for lag, *rest in history]
            if settled > 0 and was_full:
                name = REVISION_RE.sub("", sink)
                self.drops[name] = self.drops.get(name, 0) + settled
                self.drop_alerts[name] = now
                self.add(name, 0, settled)
                if self.on_drop:
                    self.on_drop(name, int(settled), since=since)
        self.drop_alerts = {k: t for k, t in self.drop_alerts.items() if now - t < DROP_WINDOW}

    def _rate(self, cid: str, new: dict, seconds: float) -> dict:
        old = self.snapshot["components"].get(cid, {})
        rates = {}
        for key in ("received", "sent"):
            delta = new[key] - old.get(key, 0)
            rates[key] = (delta if delta >= 0 else new[key]) / seconds  # âm nghĩa là Vector vừa restart
        return rates

    def silent_since(self, source) -> float | None:
        """Lúc nhận log cuối cùng, nếu Firewall này đang im lặng quá ngưỡng. Chưa từng gửi log thì không tính."""
        last = self.last_seen.get(source.id)
        if not (self.healthy and source.enabled and source.silent_minutes and last):
            return None
        # App hoặc Vector vừa chạy lại: đợi đủ ngưỡng rồi mới kết luận.
        return last if time.time() - max(last, self.healthy_since) > source.silent_minutes * 60 else None

    def config_written(self) -> None:
        self.last_render_at = time.time()
        self.reload_failed = False
        s = self.snapshot if self._sampled else {}
        self._pending = (s.get("reloads"), s.get("reload_errors"))
        self._wait_until, self._rewritten = self.last_render_at + RELOAD_WAIT, False

    def _check_reload(self, now: float) -> None:
        if not self._pending:
            return
        s, before = self.snapshot, self.reload_failed
        # Vector khởi động lại thì số đếm về 0. Khởi động lại không chứng tỏ đã nạp file mới: Vector đọc cấu hình trước,
        # bật theo dõi file sau, nên file ghi vào giữa hai lúc đó bị bỏ lỡ. Chỉ lần nạp đếm được mới là bằng chứng.
        reloads, errors = self._pending = tuple(s[k] if v is None else min(v, s[k]) for k, v in zip(("reloads", "reload_errors"), self._pending))
        if s["reload_errors"] > errors:
            self.reload_failed = True
        elif s["reloads"] > reloads:
            self.reload_failed = False
            self._pending = None
            log.info("Vector đã nạp cấu hình mới")
        elif now > self._wait_until:
            # Vector có thể vừa chạy lại sau khi dừng lâu, nên phải ghi lại một lần rồi mới kết luận được.
            self.reload_failed = self._rewritten
            self._wait_until, self._rewritten = now + RELOAD_WAIT, True
            log.info("Vector chưa nạp cấu hình mới, ghi lại file để Vector nạp lại")
            if self.rewrite_config:
                self.rewrite_config()
        if self.reload_failed and not before:
            log.error("Vector chưa nhận cấu hình mới, vẫn chạy cấu hình cũ. Xem log của vector để biết lý do")

    def sinks(self) -> list[dict]:
        """Cộng dồn các revision của cùng một đích. Riêng buffer chỉ lấy bản mới nhất, vì Vector còn báo số cũ của sink đã gỡ."""
        merged = {}
        for cid, c in sorted(self.snapshot["components"].items(), key=lambda item: _revision(item[0])):
            if not SINK_RE.match(cid):
                continue
            row = merged.setdefault(REVISION_RE.sub("", cid), {"revisions": 0, "rate": 0, **dict.fromkeys(c, 0)})
            row["revisions"] += 1
            row["rate"] += self.rates.get(cid, {}).get("sent", 0)
            for key, value in c.items():
                row[key] = value if key.startswith("buffer_") else row[key] + value
            row["buffer_usable_bytes"] = usable_buffer(c["buffer_max_bytes"]) if c["buffer_max_bytes"] else 0
        return [
            {
                "name": name, **row,
                "dropped_by_policy": row["dropped_by_policy"] + self.drops.get(name, 0),
                "discard_alert_at": self.discard_alerts.get(name),
                "dropping": name in self.drop_alerts,
                "failing": name in self.error_alerts,
            }
            for name, row in sorted(merged.items())
        ]
