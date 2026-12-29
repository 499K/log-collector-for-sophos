"""Chạy đoạn VRL thật trên Vector đã ghim. Bỏ qua nếu máy không có Docker."""
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from state import State
from vector_config import build

# Mẫu log đã thay IP và username bằng giá trị ví dụ.
SAMPLES = [
    'device="SFW" date=2026-12-25 time=05:00:00 log_type="Firewall" log_subtype="Allowed" status="Allow" '
    'src_ip=192.0.2.25 dst_ip=198.51.100.1 dst_port=443 protocol="TCP"',
    'device="SFW" date=2026-12-25 time=05:01:00 log_type="Event" log_subtype="Authentication" '
    'priority=Information user_name="user1" src_ip=192.0.2.5',
    'device="SFW" date=2026-12-25 time=05:02:00 log_type="Anti-Virus" log_component="HTTPS" log_subtype="Virus" '
    'priority=Critical virus="EICAR-Test" src_ip=192.0.2.25',
]
FRAMES = ["%s", "<30>%s", "<30>Dec 25 05:00:00 fw1 %s", "<30>1 2026-12-25T05:00:00Z fw1 - - - - %s", "<30>%s\r"]

pytestmark = pytest.mark.skipif(not shutil.which("docker"), reason="cần Docker để chạy Vector")


def vector_image():
    compose = (Path(__file__).parents[2] / "docker-compose.yml").read_text()
    return re.search(r"timberio/vector:\S+", compose)[0].replace("${BASE_OS:-alpine}", os.environ.get("BASE_OS", "alpine"))


def run_vector(tmp_path, state, lines):
    """Chạy các transform thật của Firewall. Mỗi dòng vào là "<IP>~<log>"; trả về (log được nhận, mẫu bị chặn)."""
    real = build(state)["transforms"]
    transforms = {n: real[n] for n in ("fw_id", "fw_gate", "fw_parse", "fw_sample")}
    transforms["fw_id"] = {**transforms["fw_id"], "inputs": ["ip"]}
    transforms["ip"] = {"type": "remap", "inputs": ["in"], "source": (
        'parts = split(string!(.message), "~", limit: 2)\n.host = parts[0]\n.message = parts[1]\n')}
    (tmp_path / "vector.yaml").write_text(yaml.safe_dump({
        "data_dir": "/tmp",
        "sources": {"in": {"type": "stdin", "decoding": {"codec": "bytes"}}},
        "transforms": transforms,
        "sinks": {"out": {"type": "console", "inputs": ["fw_parse", "fw_sample"], "encoding": {"codec": "json"}}},
    }))
    run = subprocess.run(
        ["docker", "run", "--rm", "-i", "-v", f"{tmp_path}:/c:ro", vector_image(), "-q", "-c", "/c/vector.yaml"],
        input=("\n".join(lines) + "\n").encode(), capture_output=True, timeout=120, check=True,
    )
    events = [json.loads(line) for line in run.stdout.splitlines()]
    return [e for e in events if "sophos_source" in e], [e for e in events if "sophos_source" not in e]


def firewalls(*sources):
    return State.model_validate({"firewall": {"sources": list(sources)}})


def test_firewall_samples(tmp_path):
    lines = [f"10.0.0.1~{frame % sample}" for frame in FRAMES for sample in SAMPLES]
    state = firewalls({"id": "hn", "ips": ["10.0.0.1"]})
    (*events, garbage), blocked = run_vector(tmp_path, state, [*lines, "10.0.0.1~garbage no kv here"])
    expected = [dict(pair.split("=", 1) for pair in shlex.split(sample)) for sample in SAMPLES] * len(FRAMES)
    assert [e.get("sophos") for e in events] == expected
    assert {e["collector_source"] for e in events} == {"hn"} and not blocked
    assert garbage["parse_error"] and garbage["message"] == "garbage no kv here"


def test_only_allowed_devices_pass(tmp_path):
    state = firewalls(
        {"id": "any-device", "ips": ["10.0.0.2", "10.0.0.1"]},
        {"id": "a", "ips": ["10.0.0.1"], "device_ids": ["SER-A", "SER-A2"]},
        {"id": "b", "ips": ["10.0.0.1"], "device_ids": ["SER-B"]},
        {"id": "off", "ips": ["10.0.0.3"], "device_ids": ["SER-OFF"], "enabled": False},
        {"id": "no-id", "ips": ["10.0.0.4"], "device_ids": [""]},
    )
    cases = [
        ("10.0.0.1", 'n=1 device_id=SER-A', "a"),
        ("10.0.0.1", '<30>Dec 25 05:00:00 fw n=2 device_serial_id="SER-A2"', "a"),
        ("10.0.0.1", 'n=3 device_id="SER-B"', "b"),
        ("10.0.0.1", 'n=4 device_id=OTHER', "any-device"),
        ("10.0.0.4", 'n=5 log_type=Event', "no-id"),
        ("10.0.0.3", 'n=6 device_id=SER-OFF', None),
        ("10.0.0.3", 'n=7 device_name="Chi nhánh HCM" device_id=SER-X', ""),
        ("10.0.0.4", 'n=8 user_name="x device_id=SER-A" device_id=SER-A', ""),
        ("10.0.0.4", 'n=9 user_name="x device_id=SER-A"', "no-id"),
        ("10.9.9.9", 'n=10 device_id=SER-A', ""),
    ]
    passed, blocked = run_vector(tmp_path, state, [f"{ip}~{text}" for ip, text, _ in cases])
    assert {e["sophos"]["n"]: e["collector_source"] for e in passed} == {
        text.split("n=")[1].split()[0]: want for _, text, want in cases if want}
    assert {re.search(r"n=(\d+)", e["message"])[1] for e in blocked} == {"7", "8", "10"}
    sample = next(e for e in blocked if "n=7" in e["message"])
    assert (sample["ip"], sample["device_id"], sample["device_name"]) == ("10.0.0.3", "SER-X", "Chi nhánh HCM")


def test_central_types_are_checked_before_they_reach_a_path(tmp_path):
    (tmp_path / "vector.yaml").write_text(yaml.safe_dump({
        "data_dir": "/tmp",
        "sources": {"in": {"type": "stdin", "decoding": {"codec": "json"}}},
        "transforms": {"tag": {**build(State())["transforms"]["central_tag"], "inputs": ["in"]}},
        "sinks": {"out": {"type": "console", "inputs": ["tag"], "encoding": {"codec": "json"}}},
    }))
    lines = [{"sophos_source": "central_case", "collector_source": "hq"}, {"sophos_source": "../x", "collector_source": "../y"}, {"id": 1}]
    run = subprocess.run(
        ["docker", "run", "--rm", "-i", "-v", f"{tmp_path}:/c:ro", vector_image(), "-q", "-c", "/c/vector.yaml"],
        input="".join(json.dumps(line) + "\n" for line in lines).encode(), capture_output=True, timeout=120, check=True,
    )
    out = [json.loads(line) for line in run.stdout.splitlines()]
    assert [(e["sophos_source"], e["collector_source"], e.get("parse_error")) for e in out] == [
        ("central_case", "hq", None), ("central_unknown", "unknown", True), ("central_unknown", "unknown", True)]
