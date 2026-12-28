"""FastAPI app: Web UI, API và các background task."""
import asyncio
import hmac
import logging
import os
import shutil
import time
from collections import deque
from contextlib import asynccontextmanager, suppress
from datetime import date
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

from cryptography import x509
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from httpx import HTTPError, HTTPStatusError
from pydantic import BaseModel, TypeAdapter, ValidationError

import backup
import destinations
import logs
import report
from alerts import alerts
from auth import COOKIE, NOBODY, Limiter, Sessions, hash_password, in_hasher, verify_password
from backfill import Backfill
from central import CentralError, CentralWorker, test_credential
from errors import explain
from history import RANGES, History
from host import ContainerMonitor, HostMonitor
from metrics import SOURCE_PREFIX, VectorMonitor
from notify import Notifier
from pending import Pending
from retention import RetentionWorker
from state import (
    CENTRAL_TYPES, CENTRAL_UNKNOWN, SCHEMA_VERSION, SECRET_FIELDS, UNKNOWN, Central, CentralSettings, Cursors, Destination, Device, Firewall, FirewallSource,
    LocalStorage, Slug, State, Store, User, Webhook, make_id, mask, migrate, unmask, write_atomic,
)
from vault import load_key
from vector_config import buffer_total, ca_bundle, flows, render

logs.setup()
log = logging.getLogger("main")
http_log = logging.getLogger("http")

HERE = Path(__file__).parent
DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
CONFIG_DIR = os.environ.get("CONFIG_DIR", "/app/config")
LOG_DIR = os.environ.get("LOG_DIR", "/app/local-logs")
TLS_DIR = os.environ.get("TLS_DIR", "/app/tls")
BUFFER_DIR = os.environ.get("BUFFER_DIR", "/app/vector-data")
KEY_FILE = os.environ.get("KEY_FILE", "/app/key/runtime.dat")

CURSOR_MAX_AGE = 24 * 3600  # Sophos chỉ giữ log 24 giờ, cursor cũ hơn không dùng được nữa
RELOAD_WAIT = 5
CRASH_WINDOW = 600
CRASH_LIMIT = 3
MAX_UPLOAD = 100 * 1024**2
LIVE_SECS = 300
LIVE_LINES = 50


class App:
    """Các thành phần dùng chung, tạo một lần khi khởi động."""

    def __init__(self):
        key = load_key(KEY_FILE)
        self.store = Store(f"{DATA_DIR}/state.json", key)
        try:
            # Bản lưu trước lần Restore gần nhất. Bản cũ của app ghi file này không mã hoá, đọc lại là được mã hoá.
            Store(f"{DATA_DIR}/state-before-restore.json", key)
        except (ValueError, RuntimeError):
            log.warning("Không đọc được state-before-restore.json. Nếu file này do bản cũ tạo thì có secret chưa mã hoá")
        self.centrals: dict[str, CentralWorker] = {}
        self.tz = report.timezone(os.environ.get("REPORT_TIMEZONE") or "Asia/Ho_Chi_Minh")
        self.history = History(f"{DATA_DIR}/history.db")
        self.retention = RetentionWorker(self.store, LOG_DIR, self.history)
        self.monitor = VectorMonitor()
        self.monitor.on_drop = self._record_gap
        self.monitor.rewrite_config = self.rewrite_config
        self.monitor.last_seen = self.history.get("last_seen", {})
        self.monitor.counted = self.history.get("counted", {})
        self.retention.on_removed = lambda f: self.monitor.add(
            "purged:early" if f["reason"] == "emergency" else "purged:retention", f["size"], 0, 1)
        self.notifier = Notifier(self)
        self.pending = Pending(self.store, self.history)
        self.backfill = Backfill(self.history, LOG_DIR)
        self.backfill.on_sent = self._count_backfill
        self.buffer_dir = BUFFER_DIR
        self.store.guard = self._check_buffers
        self.sessions = Sessions(self.store, self.history, _required_env("SESSION_SECRET"))
        self.admin_token = _required_env("ADMIN_TOKEN").encode()
        self.limiter = Limiter()
        self.host = HostMonitor()
        self.containers = ContainerMonitor()
        self.debug = logs.Debug()
        self.live = None  # Firewall đang được xem log trực tiếp: {id, until, lines}. Chỉ nằm trong RAM.
        self.pending.on_live = self._live_line
        self.tasks: set[asyncio.Task] = set()
        self.crashes: dict[str, list[float]] = {}  # tiến trình nền -> các lần dừng vì lỗi trong CRASH_WINDOW
        self.down: set[str] = set()  # đang chờ chạy lại

    def _check_buffers(self, old: State, new: State) -> None:
        """Vector đang chạy chỉ bỏ qua cấu hình có buffer quá lớn, nhưng lần khởi động sau thì thoát hẳn (mã 78)."""
        need = buffer_total(new)
        try:
            size = shutil.disk_usage(self.buffer_dir).total
        except OSError:
            return  # chạy ngoài Docker
        # Chỉ chặn thay đổi làm buffer tăng: ổ bị thu nhỏ thì vẫn phải sửa được cấu hình, và cursor Central vẫn phải ghi được.
        if need > size and need > buffer_total(old):
            raise HTTPException(422, f"Các buffer cần tối đa {need / 1024**3:.1f} GB, lớn hơn ổ chứa buffer ({size / 1024**3:.1f} GB). "
                                     "Với mức này Vector không khởi động lại được. Hãy giảm buffer của đích.")

    async def apply_config(self) -> None:
        # Không có await giữa lúc đọc state và ghi file, nên luôn ghi state mới nhất.
        path = f"{CONFIG_DIR}/vector.yaml"
        state = self.store.state
        text = render(state, tls=self.has_tls, live=self.live and self.live["id"])
        ca_name, ca_text = ca_bundle(state)
        if ca_text:
            write_atomic(f"{CONFIG_DIR}/{ca_name}", ca_text)
        # App tạo thư mục trước: thư mục do Vector (root) tạo thì app không xoá được file bên trong.
        for stream, sources in (("firewall", state.firewall.sources), ("central", state.centrals)):
            kinds = [*CENTRAL_TYPES.values(), CENTRAL_UNKNOWN] if stream == "central" else [""]
            for source in [UNKNOWN, *(s.id for s in sources)]:
                for kind in kinds:
                    os.makedirs(f"{LOG_DIR}/{stream}/{source}/{kind}", exist_ok=True)
        self.monitor.flows = flows(state)
        with suppress(FileNotFoundError):
            with open(path, encoding="utf-8") as f:
                if f.read() == text:
                    self.monitor.last_render_at = time.time()
                    return
        write_atomic(path, text)
        self.monitor.config_written()
        log.info("Đã ghi cấu hình Vector: %d Firewall, %d Central, %d đích", len(state.firewall.sources), len(state.centrals), len(state.destinations))
        for old in Path(CONFIG_DIR).glob("fw-ca-*.pem"):
            if old.name != ca_name:
                old.unlink()

    def rewrite_config(self) -> None:
        path = Path(CONFIG_DIR, "vector.yaml")
        try:
            write_atomic(str(path), path.read_text(encoding="utf-8"))
        except OSError as e:
            log.error("Không ghi lại được cấu hình Vector: %s", e)

    @property
    def has_tls(self) -> bool:
        return os.path.exists(f"{TLS_DIR}/server.crt")

    @property
    def tls_expires_at(self) -> float | None:
        try:
            return x509.load_pem_x509_certificate(Path(TLS_DIR, "server.crt").read_bytes()).not_valid_after_utc.timestamp()
        except (OSError, ValueError):
            return None

    def _record_gap(self, sink: str, lost: int, rejected: bool = False, since: float | None = None) -> None:
        """Nhớ giờ mà một đích S3 bị thiếu log, để sau này đẩy bù từ Local."""
        state = self.store.state
        for dest in state.destinations:
            for stream in dest.streams:
                if dest.type == "aws_s3" and sink == f"{dest.sink_name}_{stream}" and state.local_storage.stores(stream):
                    # Lô bị từ chối chứa log đã chờ tới batch_timeout_secs, nên có thể thuộc giờ trước.
                    late = 60 + (dest.settings.batch_timeout_secs if rejected else 0) + (time.time() - since if since else 0)
                    self.history.add_gap(dest.id, stream, lost, late=late)

    def _count_backfill(self, dest_id: str, size: int, requests: int, failed: int) -> None:
        self.monitor.add(f"bytes:backfill:{dest_id}", size)
        self.monitor.add(f"req:backfill:{dest_id}", requests, 0, failed)

    def _live_line(self, row: dict) -> None:
        if self.live and row.get("live") == self.live["id"]:
            self.live["count"] += 1
            self.live["lines"].appendleft({**{k: row.get(k) for k in ("ip", "raw", "fields", "parsed", "long")}, "seq": self.live["count"], "at": time.time()})

    async def set_live(self, source_id: str | None) -> None:
        """Thêm hoặc bỏ nhánh tạm trong cấu hình Vector. Nhánh nhận log thật không đổi."""
        self.live = live = source_id and {"id": source_id, "until": time.time() + LIVE_SECS, "count": 0, "lines": deque(maxlen=LIVE_LINES)}
        await self.apply_config()

        async def expire():
            await asyncio.sleep(LIVE_SECS)
            if self.live is live:
                await self.set_live(None)
        if live:
            self.spawn(expire())

    def secrets(self) -> list[str]:
        """Chuỗi cần che trong nhật ký, dài trước để không che dở một chuỗi chứa chuỗi khác."""
        found = logs.secret_values(self.store.state.model_dump(), SECRET_FIELDS | {"password_hash"})
        found |= {self.admin_token.decode(), os.environ["SESSION_SECRET"]}
        with suppress(OSError):
            found.add(Path(CONFIG_DIR, "secrets/http_token").read_text().strip())
        return sorted(filter(None, found), key=len, reverse=True)

    def spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self._done)
        return task

    def keep(self, name: str, start) -> asyncio.Task:
        """Chạy một tiến trình nền mãi mãi: dừng vì lỗi thì chạy lại, chờ lâu dần tới 1 phút."""
        async def loop():
            try:
                while True:
                    try:
                        await start()
                    except Exception:
                        log.exception("Tiến trình nền %s dừng vì lỗi", name)
                    recent = self.recent_crashes(name) + [time.time()]
                    self.crashes[name] = recent
                    self.down.add(name)
                    await asyncio.sleep(min(60, 5 * 2 ** (len(recent) - 1)))
                    self.down.discard(name)
            finally:
                self.crashes.pop(name, None)
                self.down.discard(name)
        return self.spawn(loop())

    def recent_crashes(self, name: str) -> list[float]:
        return [t for t in self.crashes.get(name, []) if time.time() - t < CRASH_WINDOW]

    @property
    def failing_tasks(self) -> list[str]:
        return sorted(name for name in self.crashes if len(self.recent_crashes(name)) >= CRASH_LIMIT)

    def start_central(self, source_id: str, delay: float = 0) -> None:
        """delay: chờ Vector nạp cấu hình có nguồn mới, để số log của lần sync đầu được đếm đúng nguồn."""
        worker = self.centrals[source_id] = CentralWorker(self.store, source_id, f"{CONFIG_DIR}/secrets/http_token")
        worker.on_ingest = lambda size: self.monitor.add(f"raw:{source_id}", size)
        worker.task = self.keep(f"kéo log Central {source_id}", lambda: worker.run_forever(delay))

    def _done(self, task: asyncio.Task) -> None:
        self.tasks.discard(task)
        if not task.cancelled() and task.exception():
            log.error("Background task đã dừng", exc_info=task.exception())


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if len(value) < 32:
        raise RuntimeError(f"{name} phải có ít nhất 32 ký tự. Chạy setup.sh để sinh tự động.")
    return value


@asynccontextmanager
async def lifespan(app: FastAPI):
    ctx = app.state.ctx = App()
    log.info("Khởi động phiên bản %s, múi giờ báo cáo %s, certificate %s, theo dõi container %s", logs.VERSION, ctx.tz.key,
             "có" if ctx.has_tls else "chưa có", "bật" if ctx.containers.enabled else "tắt")
    await ctx.apply_config()
    for source in ctx.store.state.centrals:
        ctx.start_central(source.id)
    for name, worker in (
        ("dọn log local", ctx.retention), ("đọc số liệu Vector", ctx.monitor), ("nhận mẫu Firewall lạ", ctx.pending),
        ("gửi webhook", ctx.notifier), ("đọc số liệu máy chủ", ctx.host), ("đọc trạng thái container", ctx.containers),
    ):
        ctx.keep(name, worker.run_forever)
    ctx.keep("ghi lịch sử", lambda: ctx.history.run_forever(ctx.monitor, ctx.host))
    yield
    log.info("Đang dừng")
    ctx.debug.set(False)
    for task in list(ctx.tasks):
        task.cancel()
    await asyncio.gather(*ctx.tasks, return_exceptions=True)
    ctx.pending.save()
    ctx.history.record(*ctx.monitor.take())
    ctx.history.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


def context(request: Request) -> App:
    return request.app.state.ctx


def viewer(request: Request, ctx: App = Depends(context)) -> App:
    request.state.user = ctx.sessions.user(request)
    return ctx


def admin(request: Request, ctx: App = Depends(viewer)) -> App:
    if request.state.user.role != "admin":
        raise HTTPException(403, "Chỉ Admin làm được việc này")
    return ctx


Auth = Depends(viewer)
Admin = Depends(admin)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# (method, route) -> việc ghi vào nhật ký. Test bắt buộc mọi route ghi dữ liệu có mặt ở đây.
ACTIONS = {
    ("POST", "/api/login"): "Đăng nhập",
    ("POST", "/api/recover"): "Tạo hoặc cứu tài khoản Admin bằng ADMIN_TOKEN",
    ("POST", "/api/logout"): "Đăng xuất",
    ("POST", "/api/me/password"): "Đổi mật khẩu của mình",
    ("POST", "/api/users"): "Thêm user",
    ("PUT", "/api/users/{username}"): "Sửa user",
    ("DELETE", "/api/users/{username}"): "Xoá user",
    ("POST", "/api/centrals"): "Thêm Central",
    ("PUT", "/api/centrals/{source_id}"): "Sửa Central",
    ("DELETE", "/api/centrals/{source_id}"): "Xoá Central",
    ("POST", "/api/centrals/test"): "Test Sophos API",
    ("POST", "/api/centrals/{source_id}/sync"): "Force Sync",
    ("POST", "/api/centrals/{source_id}/reset-cursor"): "Lấy lại log cũ của Central",
    ("PUT", "/api/firewall"): "Sửa danh sách Firewall",
    ("POST", "/api/firewall/decide"): "Quyết định Firewall lạ",
    ("POST", "/api/firewall/{source_id}/live"): "Xem log trực tiếp của Firewall",
    ("DELETE", "/api/firewall/{source_id}/live"): "Dừng xem log trực tiếp",
    ("POST", "/api/logs/debug"): "Đổi mức log của app",
    ("PUT", "/api/webhook"): "Sửa webhook",
    ("POST", "/api/webhook/test"): "Test webhook",
    ("PUT", "/api/local-storage"): "Sửa Local Storage",
    ("POST", "/api/local-storage/cleanup"): "Dọn log local",
    ("POST", "/api/local-storage/test"): "Test ghi đĩa",
    ("POST", "/api/destinations"): "Thêm đích",
    ("PUT", "/api/destinations/{dest_id}"): "Sửa đích",
    ("DELETE", "/api/destinations/{dest_id}"): "Xoá đích",
    ("POST", "/api/destinations/{dest_id}/test"): "Test đích",
    ("POST", "/api/destinations/{dest_id}/backfill"): "Đẩy bù lên S3",
    ("POST", "/api/backup"): "Tải backup",
    ("POST", "/api/restore/preview"): "Xem file backup",
    ("POST", "/api/restore"): "Restore",
}


@app.middleware("http")
async def audit(request: Request, call_next):
    began = time.monotonic()
    response = await call_next(request)
    code, quiet = response.status_code, request.url.path in ("/api/logs", "/healthz") or request.url.path.startswith("/static/")
    if code >= 400 or not quiet:
        # raw_path còn dạng %0A, nên người gọi không chèn được dòng log giả. Không ghi query và body.
        http_log.log(logging.DEBUG if code < 400 else logging.WARNING, "%s %s từ %s: %d, %.0f ms", request.method,
                     request.scope.get("raw_path", b"").decode("latin-1")[:200], client_ip(request), code, 1000 * (time.monotonic() - began))
    route = request.scope.get("route")
    action = route and ACTIONS.get((request.method, route.path))
    if action and response.status_code < 400:
        user = getattr(request.state, "user", None)
        detail = getattr(request.state, "detail", "") or " ".join(request.path_params.values())
        request.app.state.ctx.history.audit(user.username if user else "", client_ip(request), action, detail)
    return response


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    # Alpine.js cần unsafe-eval để chạy biểu thức trong HTML.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(ValidationError)
@app.exception_handler(RequestValidationError)
async def invalid(_: Request, exc: ValidationError | RequestValidationError):
    return JSONResponse(explain(exc.errors()), 422)


# ---------- Session ----------

@app.get("/healthz")
async def healthz(response: Response, ctx: App = Depends(context)):
    """503 khi một tiến trình nền không chạy được. Không cần đăng nhập nên không nói rõ là phần nào."""
    if ctx.down or ctx.failing_tasks:
        response.status_code = 503
        return {"status": "degraded"}
    return {"status": "ok"}


@app.get("/")
async def index():
    return FileResponse(HERE / "static" / "index.html")


@app.get("/api/session")
async def session_info(request: Request, ctx: App = Depends(context)):
    """Không cần đăng nhập: để UI biết hiện màn hình nào."""
    try:
        user = ctx.sessions.user(request)
    except HTTPException:
        return {"user": None, "has_users": bool(ctx.store.state.users)}
    return {"user": {"username": user.username, "role": user.role}, "has_users": True}


@app.post("/api/login")
async def login(
    request: Request, response: Response, username: str = Body(max_length=64), password: str = Body(max_length=1024),
    ctx: App = Depends(context),
):
    username = username.strip().lower()
    keys = ctx.sessions.limit_keys(request, client_ip(request), username)
    ctx.limiter.attempt(*keys)
    user = ctx.sessions.find(username)
    if not await in_hasher(verify_password, password, user.password_hash if user else NOBODY):
        if user:  # không ghi tên lạ, vì có thể là mật khẩu gõ nhầm ô
            ctx.history.audit(username, client_ip(request), "Đăng nhập sai mật khẩu")
        raise HTTPException(401, "Tên đăng nhập hoặc mật khẩu không đúng")
    ctx.limiter.forgive(*keys)
    request.state.user = user
    ctx.sessions.set_cookie(request, response, user)
    return {"username": user.username, "role": user.role}


@app.post("/api/recover")
async def recover(
    request: Request, response: Response, token: str = Body(max_length=1024), username: str = Body(max_length=64),
    password: str = Body(min_length=1, max_length=1024), ctx: App = Depends(context),
):
    """Tạo Admin đầu tiên, hoặc đặt lại mật khẩu khi quên. Cần ADMIN_TOKEN trong .env trên máy chủ."""
    key = f"ip:{client_ip(request)}"
    ctx.limiter.attempt(key)
    if not hmac.compare_digest(token.strip().encode(), ctx.admin_token):
        raise HTTPException(401, "ADMIN_TOKEN không đúng")
    ctx.limiter.forgive(key)
    user = await _save_user(ctx, username.strip().lower(), "admin", password)
    request.state.user, request.state.detail = user, user.username
    ctx.sessions.set_cookie(request, response, user)
    return {"username": user.username, "role": user.role}


@app.post("/api/logout")
async def logout(request: Request, response: Response, ctx: App = Depends(context)):
    with suppress(HTTPException):
        request.state.user = ctx.sessions.user(request)
        ctx.sessions.revoke(request)
    response.delete_cookie(COOKIE)
    return {"ok": True}


# ---------- User ----------

async def _save_user(ctx: App, username: str, role: str | None = None, password: str | None = None) -> User:
    """Tạo hoặc sửa. Tăng version để mọi session cũ của user mất hiệu lực."""
    hashed = await in_hasher(hash_password, password) if password else None
    async with ctx.store.edit() as draft:
        old = next((u for u in draft.users if u.username == username), None)
        if not old and not hashed:
            raise HTTPException(422, "Cần nhập mật khẩu")
        new = User(
            username=username, role=role or (old.role if old else "viewer"),
            password_hash=hashed or old.password_hash, version=old.version + 1 if old else int(time.time()),
        )
        draft.users = [u for u in draft.users if u.username != username] + [new]
    return new


@app.post("/api/me/password")
async def change_password(
    request: Request, response: Response, old: str = Body(max_length=1024), new: str = Body(max_length=1024), ctx: App = Auth
):
    user = request.state.user
    key = f"password:{user.username}"  # khác khoá của trang đăng nhập, nơi người lạ cũng gõ sai được
    ctx.limiter.attempt(key)
    if not await in_hasher(verify_password, old, user.password_hash):
        raise HTTPException(422, "Mật khẩu hiện tại không đúng")
    ctx.limiter.forgive(key)
    if not new:
        raise HTTPException(422, "Cần nhập mật khẩu mới")
    ctx.sessions.set_cookie(request, response, await _save_user(ctx, user.username, password=new))
    return {"ok": True}


@app.get("/api/users")
async def list_users(ctx: App = Admin):
    return [{"username": u.username, "role": u.role} for u in sorted(ctx.store.state.users, key=lambda u: u.username)]


@app.post("/api/users", status_code=201)
async def add_user(
    request: Request, username: str = Body(), password: str = Body(min_length=1, max_length=1024),
    role: Literal["admin", "viewer"] = Body(), ctx: App = Admin,
):
    if ctx.sessions.find(username):
        raise HTTPException(422, "Tên đăng nhập đã có")
    request.state.detail = f"{username} ({role})"
    await _save_user(ctx, username, role, password)
    return {"ok": True}


@app.put("/api/users/{username}")
async def update_user(
    request: Request, username: str, role: Literal["admin", "viewer"] = Body(), password: str = Body("", max_length=1024),
    ctx: App = Admin,
):
    if not ctx.sessions.find(username):
        raise HTTPException(404, "Không có user này")
    request.state.detail = f"{username} ({role}{', đặt lại mật khẩu' if password else ''})"
    await _save_user(ctx, username, role, password or None)
    return {"ok": True}


@app.delete("/api/users/{username}")
async def delete_user(username: str, ctx: App = Admin):
    if not ctx.sessions.find(username):
        raise HTTPException(404, "Không có user này")
    if len(ctx.store.state.users) == 1:
        raise HTTPException(422, "Không xoá được user cuối cùng")
    async with ctx.store.edit() as draft:
        draft.users = [u for u in draft.users if u.username != username]
    return {"ok": True}


@app.get("/api/audit")
async def audit_log(ctx: App = Admin):
    return await asyncio.to_thread(ctx.history.audit_log)


# ---------- Sophos Central ----------

CENTRAL_INPUT = {"id", *CentralSettings.model_fields}


def _central_view(central: Central) -> dict:
    return mask(central.model_dump(include=CENTRAL_INPUT))


def _central_input(body: dict, old: Central | None) -> Central:
    new = Central.model_validate({k: v for k, v in unmask(body, old.model_dump() if old else {}).items() if k in CENTRAL_INPUT})
    if not (new.client_id and new.client_secret):
        raise HTTPException(422, "Cần nhập Client ID và Client Secret")
    return new


def _find_central(state, source_id: str) -> Central:
    for central in state.centrals:
        if central.id == source_id:
            return central
    raise HTTPException(404, "Không có nguồn này")


@app.get("/api/centrals")
async def list_centrals(ctx: App = Auth):
    return [_central_view(c) for c in ctx.store.state.centrals]


@app.post("/api/centrals", status_code=201)
async def add_central(request: Request, body: dict = Body(), ctx: App = Admin):
    new = _central_input(body, None)
    request.state.detail = new.id
    async with ctx.store.edit() as draft:
        draft.centrals.append(new)
    await ctx.apply_config()
    ctx.start_central(new.id, RELOAD_WAIT)
    return _central_view(new)


@app.put("/api/centrals/{source_id}")
async def update_central(source_id: str, body: dict = Body(), ctx: App = Admin):
    async with ctx.store.edit() as draft:
        old = _find_central(draft, source_id)
        new = _central_input({**body, "id": source_id}, old)
        if new.client_id != old.client_id:
            ctx.centrals[source_id].reset_cursors(old)
            old.tenant_id = old.data_region = ""
            old.last_success_at = None
        if changed := set(new.log_types) ^ set(old.log_types):
            # Bật lại thì kéo theo khoảng lùi: cursor SIEM để quá 24 giờ sẽ bị từ chối.
            ctx.centrals[source_id].generation += 1
            for kind in changed:
                setattr(old.cursors, kind, None)
        for key in CENTRAL_INPUT:
            setattr(old, key, getattr(new, key))
    ctx.centrals[source_id].wake.set()
    return _central_view(new)


@app.delete("/api/centrals/{source_id}")
async def delete_central(source_id: str, ctx: App = Admin):
    async with ctx.store.edit() as draft:
        draft.centrals.remove(_find_central(draft, source_id))
    worker = ctx.centrals.pop(source_id)
    worker.generation += 1  # lần Force Sync đang chạy không được ghi vào nguồn mới trùng tên
    worker.task.cancel()
    await ctx.apply_config()
    return {"ok": True}


@app.post("/api/centrals/test")
async def test_central(body: dict = Body(), ctx: App = Admin):
    old = next((c for c in ctx.store.state.centrals if c.id == body.get("id")), None)
    new = _central_input({**body, "id": "test"}, old)
    try:
        return {"status": "ok", **await test_credential(new.client_id, new.client_secret)}
    except CentralError as e:
        return {"status": "error", "message": str(e)}


@app.post("/api/centrals/{source_id}/sync", status_code=202)
async def sync_central(source_id: str, ctx: App = Admin):
    _find_central(ctx.store.state, source_id)
    worker = ctx.centrals[source_id]
    if worker.running:
        raise HTTPException(409, "Đang có một lần sync chạy")
    worker.running = True  # chặn lần bấm thứ hai trước khi task kịp chạy
    ctx.spawn(worker.sync())
    return {"ok": True}


@app.post("/api/centrals/{source_id}/reset-cursor")
async def reset_cursor(source_id: str, ctx: App = Admin):
    async with ctx.store.edit() as draft:
        ctx.centrals[source_id].reset_cursors(_find_central(draft, source_id))
    return {"ok": True}


# ---------- Firewall ----------

@app.get("/api/firewall")
async def get_firewall(ctx: App = Auth):
    return ctx.store.state.firewall


@app.put("/api/firewall")
async def put_firewall(request: Request, body: Firewall, ctx: App = Admin):
    request.state.detail = ", ".join(s.id for s in body.sources)
    async with ctx.store.edit() as draft:
        # UI gửi cả danh sách, nên bản cũ sẽ xoá mất Firewall mà người khác vừa thêm.
        if "version" in body.model_fields_set and body.version != draft.firewall.version:
            raise HTTPException(409, "Danh sách Firewall vừa được người khác sửa. Đã tải lại danh sách, hãy kiểm tra rồi lưu lại.")
        body.version = draft.firewall.version + 1
        open_before = {s.id for s in draft.firewall.sources if not s.ips}
        if any(not s.ips and s.id not in open_before for s in body.sources):
            raise HTTPException(422, "Cần nhập ít nhất một IP cho Firewall")
        off_before = {s.id for s in draft.firewall.sources if not s.enabled}
        body.denied = draft.firewall.denied  # chỉ đổi qua /api/firewall/decide
        draft.firewall = body
    for source in body.sources:
        if source.enabled and source.id in off_before:
            ctx.monitor.last_seen.pop(source.id, None)  # vừa bật lại, chưa phải im lặng
    await _firewall_changed(ctx)
    return body


async def _firewall_changed(ctx: App) -> None:
    ctx.pending.prune()
    await ctx.apply_config()


@app.get("/api/firewall/pending")
async def pending_devices(ctx: App = Admin):
    blocked = ctx.monitor.snapshot["blocked"]
    devices = sorted(ctx.pending.devices.values(), key=lambda d: -d["last_seen"])
    return [
        {**d, "blocked": blocked.get((d["ip"], d["device_id"])), **ctx.pending.relation(d)} for d in devices
    ]


class Decision(BaseModel):
    ip: str
    device_id: str = ""
    # allow: Firewall mới. merge: thêm IP và thiết bị vào Firewall id. replace_ip: Firewall id đổi sang IP này.
    # deny: chặn và không hỏi lại. ask_again: bỏ từ chối.
    action: Literal["allow", "merge", "replace_ip", "deny", "ask_again"]
    id: Slug | None = None


@app.post("/api/firewall/decide")
async def decide(request: Request, body: Decision, ctx: App = Admin):
    request.state.detail = " ".join(filter(None, [body.action, body.id, body.ip, body.device_id]))
    device = Device(ip=body.ip, device_id=body.device_id)
    async with ctx.store.edit() as draft:
        fw = draft.firewall
        fw.version += 1
        fw.denied = [d for d in fw.denied if d != device]
        if body.action == "deny":
            fw.denied.append(device)
        elif body.action == "allow":
            if not body.id:
                raise HTTPException(422, "Cần đặt tên cho Firewall")
            fw.sources.append(FirewallSource(id=body.id, ips=[device.ip], device_ids=[device.device_id]))
        elif body.action in ("merge", "replace_ip"):
            source = next((s for s in fw.sources if s.id == body.id), None)
            if not source:
                raise HTTPException(404, "Không có Firewall này")
            if source.ips:
                source.ips = [device.ip] if body.action == "replace_ip" else list(dict.fromkeys([*source.ips, device.ip]))
            if source.device_ids and device.device_id not in source.device_ids:
                source.device_ids.append(device.device_id)
    await _firewall_changed(ctx)
    return ctx.store.state.firewall


def _live_view(ctx: App, source_id: str) -> dict:
    live = ctx.live if ctx.live and ctx.live["id"] == source_id else None
    return {"until": live and live["until"], "count": live["count"] if live else 0, "lines": list(live["lines"]) if live else []}


@app.get("/api/firewall/{source_id}/live")
async def get_live(source_id: str, ctx: App = Admin):
    return _live_view(ctx, source_id)


@app.post("/api/firewall/{source_id}/live")
async def start_live(source_id: str, ctx: App = Admin):
    """Xem log thô và kết quả parse trong 5 phút. Mỗi lúc một Firewall, không ghi ra đĩa."""
    fw = ctx.store.state.firewall
    source = next((s for s in fw.sources if s.id == source_id), None)
    if not source:
        raise HTTPException(404, "Không có Firewall này")
    if not source.enabled:
        raise HTTPException(422, "Firewall này đang tắt. Hãy bật rồi xem lại.")
    if not (fw.udp_enabled or fw.tcp_enabled or fw.tls_enabled):
        raise HTTPException(422, "Mọi cổng nhận log đang tắt.")
    await ctx.set_live(source_id)
    return _live_view(ctx, source_id)


@app.delete("/api/firewall/{source_id}/live")
async def stop_live(source_id: str, ctx: App = Admin):
    if ctx.live and ctx.live["id"] == source_id:
        await ctx.set_live(None)
    return _live_view(ctx, source_id)


@app.get("/api/tls/ca.crt")
async def ca_certificate(ctx: App = Admin):
    """CA của collector, để import vào Firewall."""
    if not os.path.exists(f"{TLS_DIR}/ca.crt"):
        raise HTTPException(404, "Chưa có certificate. Hãy chạy lại setup.sh trên máy chủ.")
    return FileResponse(f"{TLS_DIR}/ca.crt", media_type="application/x-pem-file", filename="sophos-log-collector-ca.crt")


# ---------- Webhook ----------

def _webhook_view(ctx: App) -> dict:
    return {**mask(ctx.store.state.webhook.model_dump()), "last_error": ctx.notifier.last_error, "last_sent_at": ctx.notifier.last_sent_at}


def _webhook_input(body: dict, ctx: App) -> Webhook:
    fields = {k: v for k, v in body.items() if k in Webhook.model_fields}
    return Webhook.model_validate(unmask(fields, ctx.store.state.webhook.model_dump()))


@app.get("/api/webhook")
async def get_webhook(ctx: App = Admin):
    return _webhook_view(ctx)


@app.put("/api/webhook")
async def put_webhook(body: dict = Body(), ctx: App = Admin):
    new = _webhook_input(body, ctx)
    async with ctx.store.edit() as draft:
        draft.webhook = new
    ctx.notifier.config_changed()
    return _webhook_view(ctx)


@app.post("/api/webhook/test")
async def test_webhook(body: dict = Body(), ctx: App = Admin):
    new = _webhook_input({**body, "enabled": True}, ctx)
    error = await ctx.notifier.test(new)
    return {"status": "error" if error else "ok", "message": error}


# ---------- Local Storage ----------

@app.get("/api/local-storage")
async def get_local(ctx: App = Auth):
    return ctx.store.state.local_storage


@app.put("/api/local-storage")
async def put_local(body: LocalStorage, ctx: App = Admin):
    async with ctx.store.edit() as draft:
        for dest in draft.destinations:
            # Local có giữ stream hay không quyết định buffer S3 chặn hay bỏ log, mà đổi buffer thì cần sink mới.
            if dest.role == "primary" and any(body.stores(s) != draft.local_storage.stores(s) for s in dest.streams):
                draft.last_revision += 1
                dest.revision = draft.last_revision
        draft.local_storage = body
    await ctx.apply_config()
    return body


@app.get("/api/local-storage/stats")
async def local_stats(ctx: App = Auth):
    return await asyncio.to_thread(ctx.retention.stats)


@app.get("/api/local-storage/files")
async def local_files(day: date, ctx: App = Auth):
    return await asyncio.to_thread(ctx.retention.day_files, day)


@app.get("/api/local-storage/purge-history")
async def purge_history(ctx: App = Auth):
    return list(ctx.retention.history)


@app.post("/api/local-storage/cleanup")
async def cleanup(ctx: App = Admin):
    try:
        return {"removed": await ctx.retention.run()}
    except OSError as e:
        raise HTTPException(500, f"Dọn log local lỗi: {e}") from e


@app.post("/api/local-storage/test")
async def test_local(ctx: App = Admin):
    try:
        return {"status": "ok", **await asyncio.to_thread(ctx.retention.test_write)}
    except OSError as e:
        return {"status": "error", "message": f"Không ghi được: {e}"}


# ---------- Destinations ----------

DestinationAdapter = TypeAdapter(Destination)


def _view(dest) -> dict:
    return {**dest.model_dump(), "missing": dest.missing, "settings": mask(dest.settings.model_dump())}


def _input(body: dict, old: dict):
    settings = unmask(body.get("settings") or {}, old)
    if not body.get("enabled", True):
        settings = {k: v for k, v in settings.items() if v not in ("", None)}  # ô số để trống ở đích đang tắt: dùng mặc định
    return DestinationAdapter.validate_python({**{k: v for k, v in body.items() if k != "missing"}, "settings": settings})


def _ready(dest) -> None:
    if dest.missing:
        raise HTTPException(422, "Đích này chưa cấu hình xong. " + explain([{"type": "not_ready", "ctx": {"fields": dest.missing}}])["detail"])


def _find(ctx: App, dest_id: str):
    for dest in ctx.store.state.destinations:
        if dest.id == dest_id:
            return dest
    raise HTTPException(404, "Không có đích này")


async def _check_s3(dest, force: bool) -> None:
    """S3 trả 4xx thì Vector bỏ log, nên chỉ bật cấu hình đã test được."""
    if dest.type != "aws_s3" or not dest.enabled:
        return
    r = await destinations.test(dest)
    if r["status"] == "rejected":
        raise HTTPException(422, f"Chưa lưu vì S3 từ chối cấu hình này: {r['message']}")
    if r["status"] == "unreachable" and not force:
        raise HTTPException(409, f"Chưa kết nối được S3: {r['message']}")


@app.get("/api/destinations")
async def list_destinations(ctx: App = Auth):
    return [_view(d) for d in ctx.store.state.destinations]


@app.post("/api/destinations", status_code=201)
async def add_destination(request: Request, body: dict = Body(), force: bool = False, ctx: App = Admin):
    taken = {d.id for d in ctx.store.state.destinations}
    if not body.get("id"):
        if not str(body.get("name") or "").strip():
            raise HTTPException(422, "Tên: chưa nhập")
        body["id"] = make_id(str(body["name"]), taken)
    dest = _input(body, {})
    request.state.detail = dest.title
    if dest.id in taken:
        raise HTTPException(422, "id đích bị trùng")
    await _check_s3(dest, force)
    async with ctx.store.edit() as draft:
        draft.last_revision += 1
        dest.revision = draft.last_revision
        draft.destinations.append(dest)
    await ctx.apply_config()
    return _view(dest)


@app.put("/api/destinations/{dest_id}")
async def update_destination(request: Request, dest_id: str, body: dict = Body(), force: bool = False, ctx: App = Admin):
    old = _find(ctx, dest_id)
    if body.get("type") != old.type:
        raise HTTPException(422, "Không đổi được loại đích. Hãy tạo đích mới.")
    dest = _input({**body, "id": dest_id}, old.settings.model_dump())
    request.state.detail = dest.title

    ignore = {"enabled", "revision", "sources", "name"}
    changed = dest.model_dump(exclude=ignore) != old.model_dump(exclude=ignore)
    # ID sink mới để reload không phải chờ sink đang lỗi. Chỉ tắt đích thì không cần.
    bump = changed or (dest.enabled and not old.enabled)
    if bump:
        await _check_s3(dest, force)
    async with ctx.store.edit() as draft:
        index = next((i for i, d in enumerate(draft.destinations) if d.id == dest_id), None)
        if index is None:
            raise HTTPException(404, "Không có đích này")
        if bump:
            draft.last_revision += 1
            dest.revision = draft.last_revision
        else:
            dest.revision = draft.destinations[index].revision
        draft.destinations[index] = dest
    await ctx.apply_config()
    return _view(dest)


@app.delete("/api/destinations/{dest_id}")
async def delete_destination(request: Request, dest_id: str, ctx: App = Admin):
    request.state.detail = _find(ctx, dest_id).title
    async with ctx.store.edit() as draft:
        draft.destinations = [d for d in draft.destinations if d.id != dest_id]
    for gap in ctx.history.gaps(dest_id):
        ctx.history.clear_gap(dest_id, gap["stream"], gap["hour"], "dest_deleted")
    await ctx.apply_config()
    return {"ok": True}


@app.post("/api/destinations/{dest_id}/test")
async def test_destination(request: Request, dest_id: str, ctx: App = Admin):
    dest = _find(ctx, dest_id)
    request.state.detail = dest.title
    _ready(dest)
    result = await destinations.test(dest)
    log.info("Test đích %s: %s %s", dest_id, result["status"], result["message"])
    return result


@app.post("/api/destinations/{dest_id}/backfill", status_code=202)
async def start_backfill(request: Request, dest_id: str, ctx: App = Admin):
    dest = _find(ctx, dest_id)
    request.state.detail = dest.title
    _ready(dest)
    if ctx.backfill.status["running"]:
        raise HTTPException(409, "Đang đẩy bù, hãy đợi xong")
    if not ctx.history.gaps(dest_id):
        raise HTTPException(422, "Không có giờ nào bị thiếu")
    await _check_s3(dest, force=False)
    ctx.backfill.status["running"] = True  # chặn lần bấm thứ hai trước khi task kịp chạy
    ctx.spawn(ctx.backfill.run(dest))
    return {"ok": True}


# ---------- Dashboard ----------

@app.get("/api/status")
async def status(ctx: App = Auth):
    try:
        stats = await asyncio.to_thread(ctx.retention.stats)
        stats.pop("days")
    except OSError:
        stats = None
    state, monitor = ctx.store.state, ctx.monitor

    def source(source_id: str) -> dict:
        cid = SOURCE_PREFIX + source_id
        return {
            "id": source_id,
            "total": monitor.snapshot["components"].get(cid, {}).get("sent", 0),
            "rate": monitor.rates.get(cid, {}).get("sent", 0),
            "last_at": monitor.last_seen.get(source_id),
        }

    return {
        "vector_healthy": monitor.healthy,
        "firewalls": [{**source(s.id), "silent_since": monitor.silent_since(s)} for s in state.firewall.sources],
        "centrals": [{**ctx.centrals[c.id].status(), "total": source(c.id)["total"], "last_at": source(c.id)["last_at"]} for c in state.centrals],
        "pending": len(ctx.pending.devices),
        "sinks": monitor.sinks(),
        "host": ctx.host.current,
        "containers": ctx.containers.containers if ctx.containers.enabled else None,
        "local": stats,
        "local_enabled": state.local_storage.enabled,
        "gaps": ctx.history.gaps(),
        "backfill": ctx.backfill.status,
        "alerts": alerts(ctx, stats),
    }


@app.get("/api/history")
async def metrics_history(
    name: str = Query(pattern=r"^[a-z0-9:_*-]{1,80}$"), span: str = Query("24h"), totals: bool = False, ctx: App = Auth
):
    if span not in RANGES:
        raise HTTPException(422, "Khoảng thời gian không hợp lệ")
    out = await asyncio.to_thread(ctx.history.series, name, span)
    return {**out, "totals": await asyncio.to_thread(ctx.history.totals, span)} if totals else out


Period = Literal["day", "week", "month"]


@app.get("/api/report")
async def get_report(request: Request, period: Period = "day", at: date | None = Query(None, alias="date"), ctx: App = Auth):
    """Không có date thì lấy kỳ hiện tại."""
    return await report.build(ctx, period, at, with_changes=request.state.user.role == "admin")


@app.get("/api/report.csv")
async def get_report_csv(period: Period = "day", at: date | None = Query(None, alias="date"), ctx: App = Auth):
    name, text = await report.csv_file(ctx, period, at)
    return Response(text.encode("utf-8-sig"), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/config")
async def config(ctx: App = Admin):
    return {
        "yaml": render(ctx.store.state, redact=True, tls=ctx.has_tls),
        "last_render_at": ctx.monitor.last_render_at,
        "reload_failed": ctx.monitor.reload_failed,
    }


# ---------- Nhật ký hệ thống ----------

LogService = Literal["all", "web-collector", "vector", "docker-proxy"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]


async def _read_logs(ctx: App, service: str, level: str, minutes: int, search: str, limit: int) -> dict:
    if not ctx.containers.enabled:
        raise HTTPException(409, "Chưa bật theo dõi container")
    try:
        return await logs.read(
            ctx.containers.url, ctx.containers.project, logs.SERVICES if service == "all" else (service,),
            time.time() - minutes * 60, level, search, limit, ctx.secrets(),
        )
    except HTTPStatusError as e:
        hint = "Hãy chạy docker compose up -d để docker-proxy nhận cấu hình mới." if e.response.status_code == 403 else ""
        raise HTTPException(502, f"docker-proxy trả HTTP {e.response.status_code}. {hint}".strip()) from e
    except HTTPError as e:
        raise HTTPException(502, f"Không đọc được log qua docker-proxy ({type(e).__name__})") from e


@app.get("/api/logs")
async def get_logs(
    service: LogService = "all", level: LogLevel = "INFO", minutes: int = Query(60, ge=1, le=10080),
    search: str = Query("", max_length=200), ctx: App = Admin,
):
    base = {"version": logs.VERSION, "enabled": ctx.containers.enabled, "debug_until": ctx.debug.until, "rows": [], "truncated": False, "missing": []}
    return {**base, **await _read_logs(ctx, service, level, minutes, search, 500)} if ctx.containers.enabled else base


@app.get("/api/logs.txt")
async def download_logs(
    service: LogService = "all", level: LogLevel = "INFO", minutes: int = Query(60, ge=1, le=10080),
    search: str = Query("", max_length=200), ctx: App = Admin,
):
    r = await _read_logs(ctx, service, level, minutes, search, 20000)
    text = "".join(f"{row['at']} {row['service']} {row['level']} {row['text']}\n" for row in reversed(r["rows"]))
    name = time.strftime("sophos-log-collector-%Y%m%d-%H%M.log", time.gmtime())
    return Response(text, media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/api/logs/debug")
async def set_debug(request: Request, on: bool = Body(embed=True), ctx: App = Admin):
    request.state.detail = "DEBUG trong 1 giờ" if on else "INFO"
    ctx.debug.set(on)
    return {"debug_until": ctx.debug.until}


# ---------- Backup, Restore ----------

@app.post("/api/backup")
async def make_backup(password: str = Body(max_length=1024), metrics: bool = Body(False), ctx: App = Admin):
    content = {"state": ctx.store.state.model_dump()}
    if metrics:
        content |= await asyncio.to_thread(ctx.history.export)
    sealed = await asyncio.to_thread(backup.seal, content, password)
    name = time.strftime("sophos-log-collector-%Y%m%d-%H%M.backup", time.gmtime())
    return Response(sealed, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def _open_backup(request: Request) -> tuple[dict, State]:
    """Body là file backup, mật khẩu nằm ở header để không phải bọc file thêm lần nữa."""
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_UPLOAD:
            raise HTTPException(413, "File quá lớn")
    password = unquote(request.headers.get("X-Backup-Password", ""))
    content = await asyncio.to_thread(backup.unseal, bytes(raw), password)
    if content["state"].get("schema_version", 0) > SCHEMA_VERSION:
        raise HTTPException(422, "File này do phiên bản mới hơn tạo ra. Hãy nâng cấp trước khi Restore.")
    return content, State.model_validate(migrate(content["state"]))


def _stale(central: Central) -> bool:
    return time.time() - (central.last_success_at or 0) > CURSOR_MAX_AGE


@app.post("/api/restore/preview")
async def preview_restore(request: Request, ctx: App = Admin):
    content, new = await _open_backup(request)

    def summary(state: State) -> dict:
        return {
            "firewalls": [s.id for s in state.firewall.sources], "centrals": [c.id for c in state.centrals],
            "destinations": [d.title for d in state.destinations], "users": [u.username for u in state.users],
        }

    return {
        "created_at": content["created_at"], "new": summary(new), "current": summary(ctx.store.state),
        "metrics": "counts" in content,
        "stale_centrals": [c.id for c in new.centrals if c.cursors != Cursors() and _stale(c)],
    }


@app.post("/api/restore")
async def restore(request: Request, ctx: App = Admin):
    content, new = await _open_backup(request)
    request.state.detail = time.strftime("bản %Y-%m-%d %H:%M UTC", time.gmtime(content["created_at"]))
    async with ctx.store.edit() as draft:
        ctx.store.write(f"{DATA_DIR}/state-before-restore.json", draft)
        # Số revision chỉ tăng: sink mới không được dùng lại buffer cũ trên đĩa.
        revision = max(draft.last_revision, new.last_revision)
        for dest in new.destinations:
            revision += 1
            dest.revision = revision
        new.last_revision = revision
        new.users = new.users or draft.users
        new.firewall.version = max(new.firewall.version, draft.firewall.version) + 1
        for central in new.centrals:
            if _stale(central):
                central.cursors = Cursors()
        for worker in ctx.centrals.values():
            worker.generation += 1  # lần sync dở không được ghi cursor cũ vào cấu hình mới
        for field in State.model_fields:
            setattr(draft, field, getattr(new, field))
    for worker in ctx.centrals.values():
        worker.task.cancel()
    ctx.centrals.clear()
    await _firewall_changed(ctx)
    for central in new.centrals:
        ctx.start_central(central.id, RELOAD_WAIT)
    if "counts" in content:
        await asyncio.to_thread(ctx.history.load, content)
    ctx.notifier.config_changed()
    return {"ok": True}
