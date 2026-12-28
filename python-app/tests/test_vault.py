import json

import pytest
from conftest import KEY
from fastapi.testclient import TestClient
from test_api import CENTRAL, HTTP, s3_result  # noqa: F401

import main
import vault
from state import SECRET_FIELDS, Store

ODD = "a'b\"c: #$HOME\\n{}mật"
OLD = {
    "schema_version": 3, "centrals": [{"id": "hq", "client_id": "c", "client_secret": ODD}],
    "destinations": [{"id": "siem", "type": "http", "settings": {"uri": "https://x/", "headers": {"X-Key": "HEADERSECRET", "X-Url": "h2"}}}],
    "webhook": {"url": "https://hook.example/TOKEN", "header_name": "X-A", "header_value": "HOOKSECRET"},
}
SECRETS = ("HEADERSECRET", "HOOKSECRET", "hook.example", "$HOME")


def test_old_plain_file_is_encrypted_once(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(OLD))
    state = Store(str(path), KEY).state
    text = path.read_text()
    assert state.centrals[0].client_secret == ODD and not any(s in text for s in SECRETS)
    assert json.loads(text)["schema_version"] == 5 and text.count('"enc:v1:') == 5
    assert Store(str(path), KEY).state == state and path.read_text() == text, "đọc lại thì không ghi"


def test_each_write_uses_a_new_nonce():
    data = {"token": "x", "other": "x", "empty": {"token": ""}}
    a, b = (vault.seal(data, SECRET_FIELDS, KEY) for _ in range(2))
    assert a["token"] != b["token"] and a["other"] == "x" and a["empty"] == {"token": ""}
    assert vault.unseal(a, SECRET_FIELDS, KEY) == data


def test_value_that_looks_encrypted_survives():
    data = {"token": "enc:v1:abc"}
    assert vault.unseal(vault.seal(data, SECRET_FIELDS, KEY), SECRET_FIELDS, KEY) == data


@pytest.mark.parametrize("damage", ["key", "moved", "plain", "cut"])
def test_damaged_file_stops_and_is_kept(tmp_path, damage):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(OLD))
    Store(str(path), KEY)
    data = json.loads(path.read_text())
    hook = data["webhook"]
    if damage == "moved":
        hook["url"], hook["header_value"] = hook["header_value"], hook["url"]
    elif damage == "plain":
        hook["header_value"] = "HOOKSECRET"
    elif damage == "cut":
        hook["header_value"] = "enc:v1:AAAA"
    path.write_text(text := json.dumps(data))
    with pytest.raises(RuntimeError, match="giữ nguyên") as e:
        Store(str(path), b"x" * 32 if damage == "key" else KEY)
    assert path.read_text() == text and "HOOKSECRET" not in str(e.value)


def test_missing_or_short_key_stops_the_app(client):
    state = (client.root / "DATA_DIR" / "state.json")
    state.write_text("{}")
    key = client.root / "runtime.dat"
    key.write_bytes(b"short")
    with pytest.raises(RuntimeError, match="32 byte"), TestClient(main.app):
        pass
    key.unlink()
    with pytest.raises(RuntimeError, match="file khoá"), TestClient(main.app):
        pass
    assert state.read_text() == "{}"


def test_restore_copy_and_backup_hold_no_plain_secret_or_key(admin, s3_result):  # noqa: F811
    admin.post("/api/destinations", json=HTTP)
    admin.post("/api/centrals", json={**CENTRAL, "client_secret": "CENTRALSECRET"})
    raw = admin.post("/api/backup", json={"password": "backup-password"}).content
    import backup
    content = json.dumps(backup.unseal(raw, "backup-password"))
    assert "HEADERSECRET" in content and "enc:v1:" not in content and KEY.decode() not in content
    assert admin.post("/api/restore", content=raw, headers={"X-Backup-Password": "backup-password"}).status_code == 200
    for name in ("state.json", "state-before-restore.json"):
        text = (admin.root / "DATA_DIR" / name).read_text()
        assert "HEADERSECRET" not in text and "CENTRALSECRET" not in text and "enc:v1:" in text


def test_copy_left_by_an_old_restore_is_encrypted_at_start(tmp_path, monkeypatch):
    (tmp_path / "runtime.dat").write_bytes(KEY)
    monkeypatch.setattr(main, "KEY_FILE", str(tmp_path / "runtime.dat"))
    monkeypatch.setattr(main, "DATA_DIR", str(tmp_path))
    copy = tmp_path / "state-before-restore.json"
    copy.write_text(json.dumps(OLD))
    main.App()
    assert not any(s in copy.read_text() for s in SECRETS) and Store(str(copy), KEY).state.centrals[0].client_secret == ODD


def test_restores_a_backup_of_the_old_version(admin):
    import backup
    raw = backup.seal({"state": OLD}, "backup-password")
    assert admin.post("/api/restore", content=raw, headers={"X-Backup-Password": "backup-password"}).status_code == 200
    assert admin.ctx.store.state.centrals[0].client_secret == ODD
