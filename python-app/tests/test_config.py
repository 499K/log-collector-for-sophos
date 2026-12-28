from pathlib import Path

import pytest
from pydantic import ValidationError

from state import State
from vector_config import build, render


def dest(**kw):
    return {"id": "a", "type": "http", "settings": {"uri": "https://x/"}, **kw}


def test_setup_sh_writes_the_same_initial_config():
    script = (Path(__file__).parents[2] / "setup.sh").read_text()
    assert script.split("<<'YAML'\n")[1].split("YAML\n")[0] == render(State())


def test_no_firewall_source_drops_the_whole_branch():
    cfg = build(State.model_validate({
        "firewall": {"udp_enabled": False, "tcp_enabled": False, "tls_enabled": False}, "local_storage": {"enabled": True},
        "destinations": [dest(streams=["firewall"])],
    }))
    assert "fw_parse" not in cfg["transforms"]
    assert set(cfg["sinks"]) == {"metrics_out", "local_central"}


def test_every_event_path_has_a_source_folder():
    cfg = build(State.model_validate({
        "local_storage": {"enabled": True},
        "destinations": [{"id": "s", "type": "aws_s3", "settings": {"bucket": "abc", "auth_mode": "iam_role"}}],
    }))
    paths = [s.get("path") or s["key_prefix"] for s in cfg["sinks"].values() if s["type"] in ("file", "aws_s3")]
    assert len(paths) == 4 and all("{{ collector_source }}" in p for p in paths)
    assert [p for p in paths if "{{ sophos_source }}" in p] == [
        "/var/lib/sophos-logs/central/{{ collector_source }}/{{ sophos_source }}/central-%Y-%m-%d-%H.json.gz",
        "central-logs/source={{ collector_source }}/type={{ sophos_source }}/year=%Y/month=%m/day=%d/"]


def test_secondary_never_blocks():
    cfg = build(State.model_validate({"destinations": [dest(revision=4)]}))
    assert cfg["sinks"]["dest_a_r4"]["buffer"]["when_full"] == "drop_newest"


def test_buffer_minimum():
    with pytest.raises(ValidationError):
        State.model_validate({"destinations": [dest(buffer={"max_size_bytes": {"firewall": 268435456}})]})


def test_yaml_has_no_aliases():
    assert "&id" not in render(State.model_validate({"local_storage": {"enabled": True}}))


def test_tls_source():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone

    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fw")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

    def state(**kw):
        return State.model_validate({"firewall": {
            "sources": [{"id": "a", "ips": ["10.0.0.1"], "tls_only": True, "ca_cert": private + pem}], **kw}})

    s = state(tls_verify=True)
    assert s.firewall.sources[0].ca_cert == pem, "private key dán nhầm không được lưu"
    cfg = build(s)
    assert cfg["sources"]["fw_syslog_tls"]["tls"]["verify_certificate"] is True
    assert "if %slc.tls != true { abort }" in cfg["transforms"]["fw_id"]["source"]
    assert "fw_syslog_tls" not in build(s, tls=False)["sources"], "chưa có certificate thì không khai báo"
    assert "verify_certificate" not in build(state())["sources"]["fw_syslog_tls"]["tls"]
    for bad in ({"tls_verify": True}, {"sources": [{"id": "a", "ca_cert": "xyz"}]}):
        with pytest.raises(ValidationError):
            State.model_validate({"firewall": bad})
