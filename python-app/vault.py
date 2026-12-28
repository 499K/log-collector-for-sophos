"""Mã hoá các secret trong state.json bằng AES-256-GCM. Khoá nằm ở file riêng, ngoài thư mục dữ liệu."""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "enc:v1:"


def load_key(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            key = f.read()
    except OSError as e:
        raise RuntimeError(f"Không đọc được file khoá {path} ({e.strerror}). state.json được giữ nguyên. Khôi phục file khoá, hoặc xem README mục Khoá mã hoá") from None
    if len(key) != 32:
        raise RuntimeError(f"File khoá {path} phải dài đúng 32 byte, file này dài {len(key)} byte. state.json được giữ nguyên")
    return key


def _walk(node, fields: set, change, path: str = ""):
    """Bản sao của node, trong đó mọi secret khác rỗng được thay bằng change(giá trị, đường dẫn)."""
    if isinstance(node, list):
        return [_walk(v, fields, change, f"{path}/{i}") for i, v in enumerate(node)]
    if not isinstance(node, dict):
        return node
    return {
        k: change(v, f"{path}/{k}") if v and isinstance(v, str) and (k in fields or path.endswith("/headers"))
        else _walk(v, fields, change, f"{path}/{k}")
        for k, v in node.items()
    }


def seal(data: dict, fields: set, key: bytes) -> dict:
    box = AESGCM(key)

    def encrypt(value: str, path: str) -> str:
        nonce = os.urandom(12)
        # Đường dẫn là dữ liệu kèm theo: chép giá trị đã mã hoá sang trường khác thì không giải mã được.
        return PREFIX + base64.b64encode(nonce + box.encrypt(nonce, value.encode(), path.encode())).decode()
    return _walk(data, fields, encrypt)


def unseal(data: dict, fields: set, key: bytes) -> dict:
    box = AESGCM(key)

    def decrypt(value: str, path: str) -> str:
        try:
            if not value.startswith(PREFIX):
                raise ValueError
            raw = base64.b64decode(value[len(PREFIX):], validate=True)
            return box.decrypt(raw[:12], raw[12:], path.encode()).decode()
        except (InvalidTag, ValueError):
            raise RuntimeError(f"Không giải mã được {path} trong state.json: sai file khoá, hoặc file đã bị sửa. state.json được giữ nguyên") from None
    return _walk(data, fields, decrypt)
