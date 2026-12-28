import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ["ADMIN_TOKEN"] = "a" * 64
os.environ["SESSION_SECRET"] = "s" * 64
KEY = b"k" * 32


@pytest.fixture
def client(tmp_path, monkeypatch):
    """App thật, không có Vector: chỉ thay thư mục."""
    from fastapi.testclient import TestClient

    import main
    import pending

    for name in ("DATA_DIR", "CONFIG_DIR", "LOG_DIR", "TLS_DIR"):
        (tmp_path / name).mkdir()
        monkeypatch.setattr(main, name, str(tmp_path / name))
    monkeypatch.setattr(main, "KEY_FILE", str(tmp_path / "runtime.dat"))
    (tmp_path / "runtime.dat").write_bytes(KEY)
    monkeypatch.setattr(pending, "PORT", 0)
    for stream in ("firewall", "central"):
        (tmp_path / "LOG_DIR" / stream).mkdir()
    (tmp_path / "CONFIG_DIR" / "secrets").mkdir()
    (tmp_path / "CONFIG_DIR" / "secrets" / "http_token").write_text("ingest-token")
    with TestClient(main.app) as c:
        c.root = tmp_path
        c.ctx = main.app.state.ctx
        yield c


@pytest.fixture
def admin(client):
    r = client.post("/api/recover", json={"token": "a" * 64, "username": "root", "password": "root-password"})
    assert r.status_code == 200
    return client
