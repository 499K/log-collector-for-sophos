"""File backup mã hoá bằng mật khẩu: scrypt sinh khoá, AES-256-GCM vừa mã hoá vừa phát hiện file bị sửa."""
import base64
import hashlib
import json
import os
import time
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

FORMAT = "sophos-log-collector-backup"
VERSION = 1
MAX_PLAIN = 200 * 1024**2
MIN_PASSWORD = 10


def _key(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024**2, dklen=32)


def seal(content: dict, password: str) -> bytes:
    if len(password) < MIN_PASSWORD:
        raise HTTPException(422, f"Mật khẩu backup cần ít nhất {MIN_PASSWORD} ký tự")
    salt, nonce = os.urandom(16), os.urandom(12)
    data = zlib.compress(json.dumps({**content, "created_at": time.time()}, ensure_ascii=False).encode())
    sealed = AESGCM(_key(password, salt)).encrypt(nonce, data, FORMAT.encode())
    return json.dumps({
        "format": FORMAT, "version": VERSION, "salt": salt.hex(), "nonce": nonce.hex(),
        "data": base64.b64encode(sealed).decode(),
    }).encode()


def unseal(raw: bytes, password: str) -> dict:
    try:
        box = json.loads(raw)
        if box["format"] != FORMAT or box["version"] != VERSION:
            raise ValueError
        salt, nonce, sealed = bytes.fromhex(box["salt"]), bytes.fromhex(box["nonce"]), base64.b64decode(box["data"])
        if len(nonce) != 12:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, "Đây không phải file backup của ứng dụng này") from None
    try:
        data = AESGCM(_key(password, salt)).decrypt(nonce, sealed, FORMAT.encode())
    except InvalidTag:
        raise HTTPException(422, "Sai mật khẩu, hoặc file đã bị sửa") from None
    unpacked = zlib.decompressobj()
    plain = unpacked.decompress(data, MAX_PLAIN)
    if unpacked.unconsumed_tail:
        raise HTTPException(422, "File backup quá lớn")
    return json.loads(plain)
