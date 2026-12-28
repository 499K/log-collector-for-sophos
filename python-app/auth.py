"""Tài khoản, mật khẩu và session. Danh sách user nằm trong state.json."""
import asyncio
import hashlib
import hmac
import logging
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import HTTPException, Request
from itsdangerous import BadSignature, TimestampSigner

from state import User

log = logging.getLogger("auth")

COOKIE = "slc_session"
DEVICE_COOKIE = "slc_device"
DEVICE_SECS = 180 * 86400
SESSION_SECS = 12 * 3600
WINDOW = 60
MAX_FAILURES = 5
MIN_PASSWORD = 10
SCRYPT = {"n": 2**15, "r": 8, "p": 1, "maxmem": 64 * 1024**2, "dklen": 32}
# Mỗi lần scrypt tốn 32 MB RAM: chạy nhiều lần cùng lúc sẽ vượt giới hạn RAM của container.
HASHERS = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scrypt")


def in_hasher(function, *args) -> asyncio.Future:
    return asyncio.get_running_loop().run_in_executor(HASHERS, function, *args)


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD:
        raise HTTPException(422, f"Mật khẩu cần ít nhất {MIN_PASSWORD} ký tự")
    salt = os.urandom(16)
    return f"{salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, **SCRYPT).hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, _, digest = stored.partition("$")
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex(), digest)


# Tên đăng nhập không tồn tại cũng tốn đúng thời gian như thật, để không dò được tên.
NOBODY = "00" * 16 + "$" + "00" * 32


class Limiter:
    """Khoá 1 phút sau 5 lần sai, tính riêng theo IP và theo tài khoản."""

    def __init__(self):
        self.failures: dict[str, list[float]] = {}

    def attempt(self, *keys: str) -> None:
        """Tính là một lần sai ngay từ đầu, để nhiều lần thử cùng lúc không lọt qua. Đúng thì gọi forgive."""
        now = time.time()
        self.failures = {k: kept for k, times in self.failures.items() if (kept := [t for t in times if now - t < WINDOW])}
        if any(len(self.failures.get(k, [])) >= MAX_FAILURES for k in keys):
            raise HTTPException(429, "Sai quá nhiều lần. Thử lại sau 1 phút.")
        for key in keys:
            self.failures.setdefault(key, []).append(now)

    def forgive(self, *keys: str) -> None:
        for key in keys:
            if self.failures.get(key):
                self.failures[key].pop()


class Sessions:
    def __init__(self, store, history, secret: str):
        self.store = store
        self.history = history
        self.revoked = history.get("revoked", {})  # session đã đăng xuất -> lúc cookie tự hết hạn
        self.signer = TimestampSigner(secret)
        self.devices = TimestampSigner(secret, salt="slc-device")  # salt riêng: cookie thiết bị không dùng thay session được

    def find(self, username: str) -> User | None:
        return next((u for u in self.store.state.users if u.username == username), None)

    def set_cookie(self, request: Request, response, user: User) -> None:
        response.set_cookie(
            COOKIE, self.signer.sign(f"{user.username}:{user.version}").decode(), max_age=SESSION_SECS,
            httponly=True, samesite="strict", secure=request.url.scheme == "https",
        )
        response.set_cookie(
            DEVICE_COOKIE, self.devices.sign(f"{user.username}:{self._device(request, user.username) or os.urandom(8).hex()}").decode(),
            max_age=DEVICE_SECS, httponly=True, samesite="strict", secure=request.url.scheme == "https",
        )

    def limit_keys(self, request: Request, ip: str, username: str) -> tuple[str, ...]:
        """Trình duyệt đã từng đăng nhập tài khoản này được đếm riêng, để người lạ cố tình gõ sai không khoá được chủ tài khoản."""
        device = self._device(request, username)
        return (f"device:{username}:{device}",) if device else (f"ip:{ip}", f"user:{username}")

    def _device(self, request: Request, username: str) -> str:
        try:
            name, _, device = self.devices.unsign(request.cookies.get(DEVICE_COOKIE, ""), max_age=DEVICE_SECS).decode().rpartition(":")
        except BadSignature:
            return ""
        return device if name == username else ""

    def user(self, request: Request) -> User:
        """version đổi khi đổi mật khẩu hoặc quyền, nên cookie cũ mất hiệu lực ngay."""
        session = self._session(request)
        name, _, version = session.rpartition("@")[0].rpartition(":")
        user = self.find(name)
        if not user or str(user.version) != version or session in self.revoked:
            raise HTTPException(401, "Chưa đăng nhập")
        return user

    def _session(self, request: Request) -> str:
        """"tên:version@lúc đăng nhập". Rỗng khi cookie sai hoặc hết hạn."""
        try:
            value, at = self.signer.unsign(request.cookies.get(COOKIE, ""), max_age=SESSION_SECS, return_timestamp=True)
        except BadSignature:
            return ""
        return f"{value.decode()}@{int(at.timestamp())}"

    def revoke(self, request: Request) -> None:
        now = time.time()
        self.revoked = {k: until for k, until in self.revoked.items() if until > now} | {self._session(request): now + SESSION_SECS}
        try:
            self.history.set("revoked", self.revoked)
        except sqlite3.Error:  # đĩa đầy: vẫn có hiệu lực tới khi app khởi động lại
            log.warning("Chưa lưu được phiên đã đăng xuất")
