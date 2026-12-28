"""Render vector.yaml từ state."""
import hashlib
import json

import yaml

from state import CENTRAL_TYPES, CENTRAL_UNKNOWN, MASK, UNKNOWN, State

UDP_BUFFER = 4194304  # kernel chỉ cho tới net.core.rmem_max, setup.sh nâng mức này
LOCAL_BUFFER = {"firewall": 1073741824, "central": 268435488}

# Đọc device_id từ log gốc, bỏ qua phần trong ngoặc kép vì người ngoài nhập được vào đó.
# %slc là metadata, không đi vào log gửi tới đích.
FW_ID = r'''.sophos_source = "firewall"
raw = to_string(.message) ?? ""
m, err = parse_regex(raw, r'^(?:[^"]|"[^"]*")*?(?:^|[\s>])(?:device_serial_id|device_id)="?(?P<id>[A-Za-z0-9._-]{1,64})')
device = if err == null { to_string(m.id) } else { "" }
%slc.device = device
%slc.size = length(raw)
%slc.blocked = false
@MATCH@
'''

FW_PARSE = r'''raw = strip_whitespace(to_string(.message) ?? "")
body = replace(raw, r'^(?:<\d{1,3}>)?.*?(?P<k>[A-Za-z_][A-Za-z0-9_]*=)', "$k", count: 1)
kv, err = parse_key_value(body, accept_standalone_key: false)
if err == null {
  .sophos = kv%s
} else {
  .parse_error = true
}
'''

# Mẫu của Firewall lạ gửi về app. Tên thiết bị chỉ để hiển thị.
FW_SAMPLE = r'''raw = to_string(.message) ?? ""
m, err = parse_regex(raw, r'(?:^|[\s>])device_name=(?:"(?P<quoted>[^"]{1,64})"|(?P<bare>[^"\s]{1,64}))')
name = if err == null { to_string(m.quoted) + to_string(m.bare) } else { "" }
. = { "ip": .host, "device_id": %slc.device, "device_name": name, "message": truncate(raw, 2048) }
'''

# Số đo để báo cáo dung lượng log gốc của từng Firewall.
FW_SIZE = '''bad = if .parse_error == true { 1 } else { 0 }
. = { "source": .collector_source, "bytes": %slc.size, "bad": bad }
'''

# Nhánh tạm khi Admin xem log trực tiếp: log thô đặt cạnh kết quả parse. Dòng quá dài thì chỉ gửi phần đầu, không kèm kết quả.
FW_LIVE = '''text = to_string(.message) ?? ""
long = length(text) > 8192
fields = if long { null } else { .sophos }
. = { "live": .collector_source, "ip": .host, "raw": truncate(text, 8192), "fields": fields, "parsed": .parse_error != true, "long": long }
'''

# sophos_source và collector_source nằm trong đường dẫn lưu, nên giá trị lạ phải được thay.
CENTRAL_TAG = f'''if !includes({json.dumps(list(CENTRAL_TYPES.values()))}, .sophos_source) {{
  .parse_error = true
  .sophos_source = "{CENTRAL_UNKNOWN}"
}}
if !match(to_string(.collector_source) ?? "", r'^[a-z0-9][a-z0-9-]{{0,31}}$') {{ .collector_source = "unknown" }}
.ingested_at = now()
'''

# Đích syslog chỉ gửi .message: log Central không có trường này nên gửi cả event dạng JSON.
# Bỏ xuống dòng để một event không thành nhiều dòng syslog.
SYSLOG_SHAPE = '''text = strip_whitespace(to_string(.message) ?? "")
if .sophos_source != "firewall" || text == "" { text = encode_json(.) }
.message = replace(text, r'[\\r\\n]+', " ")
'''

# Event parse lỗi chỉ còn .message là dữ liệu dùng được, nên giữ lại.
DROP_MESSAGE = 'if .sophos_source == "firewall" && .parse_error != true { del(.message) }\n'

# Mỗi loại log Central có thư mục riêng, trong cùng một sink và một buffer.
LOCAL_FOLDER = {"firewall": "", "central": "{{ sophos_source }}/"}
S3_FOLDER = {"firewall": "", "central": "type={{ sophos_source }}/"}

JSON_LINES = {"encoding": {"codec": "json"}, "framing": {"method": "newline_delimited"}}


def _buffer(size: int, when_full: str) -> dict:
    return {"type": "disk", "max_size": size, "when_full": when_full}


def _s3(settings, stream: str, secret) -> dict:
    prefix = f"{settings.key_prefix}/" if settings.key_prefix else ""
    sink = {
        "type": "aws_s3",
        "bucket": settings.bucket,
        "region": settings.region,
        "key_prefix": f"{prefix}{stream}-logs/source={{{{ collector_source }}}}/{S3_FOLDER[stream]}year=%Y/month=%m/day=%d/",
        "filename_extension": "json.gz",
        "compression": "gzip",
        "batch": {"max_bytes": settings.batch_max_bytes, "timeout_secs": settings.batch_timeout_secs},
        "healthcheck": {"enabled": False},
        **JSON_LINES,
    }
    if settings.auth_mode == "static":
        sink["auth"] = {
            "access_key_id": secret(settings.access_key_id),
            "secret_access_key": secret(settings.secret_access_key),
        }
    return sink


def _tls(verify: bool) -> dict:
    return {"verify_certificate": verify, "verify_hostname": verify}


def _single(dest, secret) -> dict:
    s = dest.settings
    if dest.type == "splunk_hec":
        sink = {
            "type": "splunk_hec_logs",
            "endpoint": s.endpoint,
            "default_token": secret(s.token),
            "compression": "gzip",
            "encoding": {"codec": "json"},
        }
        if s.index:
            sink["index"] = s.index
        if s.sourcetype:
            sink["sourcetype"] = s.sourcetype
    elif dest.type == "elasticsearch":
        sink = {
            "type": "elasticsearch",
            "endpoints": s.endpoints,
            "mode": "bulk",
            "bulk": {"index": s.index},
            "compression": "gzip",
        }
        if s.auth_mode == "basic":
            sink["auth"] = {"strategy": "basic", "user": s.username, "password": secret(s.password)}
        elif s.auth_mode == "api_key":
            sink["request"] = {"headers": {"Authorization": secret(f"ApiKey {s.api_key}")}}
    elif dest.type == "syslog":
        sink = {
            "type": "socket",
            "mode": s.mode,
            "address": f"{s.host}:{s.port}",
            "encoding": {"codec": "text"},
        }
        if s.mode == "tcp":
            sink["framing"] = {"method": "newline_delimited"}
        if s.tls:
            sink["tls"] = {"enabled": True, **_tls(s.tls_verify)}
        return sink
    else:
        sink = {"type": "http", "uri": s.uri, "method": s.method, "compression": "gzip", **JSON_LINES}
        if s.headers:
            sink["request"] = {"headers": {k: secret(v) for k, v in s.headers.items()}}
    sink["tls"] = _tls(s.tls_verify)
    return sink


def _match(firewalls) -> str:
    """VRL gắn collector_source, hoặc đánh dấu blocked. id, IP và device_id đã được validate nên ghép chuỗi an toàn.

    Firewall khai báo device_id được xét trước Firewall nhận mọi thiết bị, sau cùng là Firewall nhận mọi IP.
    """
    lines = []
    for fw in sorted(firewalls, key=lambda s: (not s.device_ids, not s.ips)):
        test = " && ".join(
            f"includes({json.dumps(values)}, {name})"
            for name, values in ((".host", fw.ips), ("device", fw.device_ids)) if values
        ) or "true"
        action = f'.collector_source = "{fw.id}"' if fw.enabled else "abort"
        if fw.enabled and fw.tls_only:
            action = f"if %slc.tls != true {{ abort }}; {action}"
        lines.append(f"if {test} {{ {action} }} else ")
    return "".join(lines) + ("{ %slc.blocked = true }" if lines else "%slc.blocked = true")


def _to_app(source: str) -> dict:
    """Gửi mẫu log về app. App chậm hay dừng thì bỏ mẫu, không chặn log thật."""
    return {
        "type": "socket",
        "mode": "tcp",
        "address": "web-collector:9100",
        "inputs": [source],
        "encoding": {"codec": "json"},
        "framing": {"method": "newline_delimited"},
        "buffer": {"type": "memory", "max_events": 100, "when_full": "drop_newest"},
        "healthcheck": {"enabled": False},
    }


def ca_bundle(state: State) -> tuple[str, str]:
    """(tên file, nội dung) CA của các Firewall. Tên đổi theo nội dung, để Vector nạp lại khi CA đổi."""
    text = "".join(s.ca_cert for s in state.firewall.sources)
    return f"fw-ca-{hashlib.sha256(text.encode()).hexdigest()[:12]}.pem", text


def _firewall(state: State, sources: dict, transforms: dict, sinks: dict, tls: bool, live: str | None) -> str | None:
    """Nguồn syslog, bước cho phép theo IP + device_id, và nhánh thiết bị lạ. Trả về transform cuối."""
    inputs = []
    for mode in ("udp", "tcp"):
        if getattr(state.firewall, f"{mode}_enabled"):
            inputs.append(f"fw_syslog_{mode}")
            sources[f"fw_syslog_{mode}"] = {
                "type": "socket",
                "mode": mode,
                "address": "0.0.0.0:514",
                "decoding": {"codec": "bytes"},
                **({"receive_buffer_bytes": UDP_BUFFER} if mode == "udp" else {}),
            }
    if state.firewall.udp_enabled:
        # Gói mà kernel bỏ vì bộ đệm đầy: Vector không biết, chỉ đọc được từ /proc trong network namespace của nó.
        sources["udp_stats"] = {
            "type": "exec", "mode": "scheduled", "scheduled": {"exec_interval_secs": 10},
            "command": ["awk", "/^Udp: [0-9]/ {print $6}", "/proc/net/snmp"], "decoding": {"codec": "bytes"},
        }
        transforms["udp_dropped"] = {
            "type": "log_to_metric", "inputs": ["udp_stats"],
            "metrics": [{"type": "gauge", "field": "message", "namespace": "slc", "name": "udp_dropped"}],
        }
        sinks["metrics_out"]["inputs"].append("udp_dropped")
    if state.firewall.tls_enabled and tls:
        options = {"enabled": True, "crt_file": "/etc/vector-tls/server.crt", "key_file": "/etc/vector-tls/server.key"}
        if state.firewall.tls_verify:
            options |= {"verify_certificate": True, "ca_file": f"/etc/vector/{ca_bundle(state)[0]}"}
        sources["fw_syslog_tls"] = {
            "type": "socket",
            "mode": "tcp",
            "address": "0.0.0.0:6514",
            "decoding": {"codec": "bytes"},
            "tls": options,
        }
        transforms["fw_tls"] = {"type": "remap", "inputs": ["fw_syslog_tls"], "source": "%slc.tls = true"}
        inputs.append("fw_tls")
    if not inputs:
        return None
    transforms["fw_id"] = {"type": "remap", "inputs": inputs, "source": FW_ID.replace("@MATCH@", _match(state.firewall.sources))}
    transforms["fw_gate"] = {
        "type": "route",
        "inputs": ["fw_id"],
        "route": {"allowed": "%slc.blocked == false", "blocked": "%slc.blocked == true"},
    }
    cleanup = "" if state.firewall.keep_raw_message else "\n  del(.message)"
    transforms["fw_parse"] = {"type": "remap", "inputs": ["fw_gate.allowed"], "source": FW_PARSE % cleanup}

    transforms["fw_size"] = {"type": "remap", "inputs": ["fw_parse"], "source": FW_SIZE}
    counter = {"type": "counter", "namespace": "slc", "increment_by_value": True, "tags": {"source": "{{ source }}"}}
    transforms["fw_size_count"] = {
        "type": "log_to_metric", "inputs": ["fw_size"],
        "metrics": [{**counter, "field": "bytes", "name": "raw_bytes_total"}, {**counter, "field": "bad", "name": "parse_errors_total"}],
    }
    # Cổng riêng, chu kỳ dài: ở mức mặc định 60 giây, nguồn im lặng lâu hơn thế bị đếm lại từ 0 khi có log mới.
    sinks["source_metrics"] = {
        "type": "prometheus_exporter", "inputs": ["fw_size_count"], "address": "0.0.0.0:9599", "flush_period_secs": 31536000,
    }

    if live:
        transforms["fw_live_pick"] = {"type": "filter", "inputs": ["fw_gate.allowed"], "condition": f'.collector_source == "{live}"'}
        transforms["fw_live_limit"] = {"type": "throttle", "inputs": ["fw_live_pick"], "threshold": 5, "window_secs": 1}
        transforms["fw_live"] = {"type": "remap", "inputs": ["fw_live_limit"], "source": FW_PARSE % "" + FW_LIVE}
        sinks["fw_live_out"] = _to_app("fw_live")

    # Ba lớp giới hạn để Firewall lạ, hoặc device_id giả, không làm ngập app.
    transforms["fw_sample"] = {"type": "remap", "inputs": ["fw_gate.blocked"], "source": FW_SAMPLE}
    previous = "fw_sample"
    for name, key, threshold in (
        ("device", "{{ ip }}|{{ device_id }}", 3), ("ip", "{{ ip }}", 15), ("total", None, 60),
    ):
        transforms[f"fw_limit_{name}"] = {
            "type": "throttle", "inputs": [previous], "threshold": threshold, "window_secs": 60,
            **({"key_field": key} if key else {}),
        }
        previous = f"fw_limit_{name}"
    sinks["fw_pending"] = _to_app(previous)
    transforms["fw_blocked_count"] = {
        "type": "log_to_metric",
        "inputs": ["fw_sample"],
        "metrics": [{
            "type": "counter", "field": "message", "namespace": "slc", "name": "blocked_total",
            "tags": {"ip": "{{ ip }}", "device": "{{ device_id }}"},
        }],
    }
    transforms["fw_blocked_cap"] = {
        "type": "tag_cardinality_limit", "inputs": ["fw_blocked_count"], "mode": "exact",
        "value_limit": 50, "limit_exceeded_action": "drop_event",
    }
    sinks["metrics_out"]["inputs"].append("fw_blocked_cap")
    return "fw_parse"


def build(state: State, redact: bool = False, tls: bool = True, live: str | None = None) -> dict:
    """tls: đã có certificate của máy chủ. Thiếu file mà vẫn khai báo thì Vector không khởi động được.
    live: id của Firewall đang được xem log trực tiếp."""
    def secret(value: str) -> str:
        return MASK if redact else value

    sources = {
        "central_http": {
            "type": "http_server",
            "address": "0.0.0.0:8080",
            "path": "/ingest",
            "decoding": {"codec": "json"},
            "framing": {"method": "newline_delimited"},
            "auth": {"strategy": "bearer", "token": "SECRET[files.http_token]"},
        },
        "internal_metrics": {"type": "internal_metrics"},
    }
    transforms = {
        "central_tag": {"type": "remap", "inputs": ["central_http"], "source": CENTRAL_TAG},
    }
    sinks = {
        "metrics_out": {
            "type": "prometheus_exporter",
            "inputs": ["internal_metrics"],
            "address": "0.0.0.0:9598",
        },
    }
    inputs = {"central": "central_tag"}

    if firewall := _firewall(state, sources, transforms, sinks, tls, live):
        inputs["firewall"] = firewall
    # Chỉ để đếm log theo từng nguồn: metric của route có nhãn output.
    names = [s.id for s in [*state.firewall.sources, *state.centrals]] + [UNKNOWN]
    transforms["source_count"] = {
        "type": "route",
        "inputs": list(inputs.values()),
        "route": {name: f'.collector_source == "{name}"' for name in names},
    }

    local = state.local_storage
    if local.enabled:
        for stream in local.streams:
            if stream in inputs:
                sinks[f"local_{stream}"] = {
                    "type": "file",
                    "inputs": [inputs[stream]],
                    "path": f"/var/lib/sophos-logs/{stream}/{{{{ collector_source }}}}/{LOCAL_FOLDER[stream]}{stream}-%Y-%m-%d-%H.json.gz",
                    "compression": "gzip",
                    "idle_timeout_secs": 300,
                    "timezone": "UTC",
                    "buffer": _buffer(LOCAL_BUFFER[stream], "block"),
                    **JSON_LINES,
                }

    for dest in state.destinations:
        streams = [s for s in dest.streams if s in inputs]
        if not dest.enabled or not streams:
            continue
        primary = dest.role == "primary"
        name = dest.sink_name
        sizes = dest.buffer.max_size_bytes
        dest_inputs = {}
        for stream in streams:
            # id cố định: đổi lựa chọn nguồn không phải dựng lại sink. Luôn có để đếm log đi vào buffer.
            dest_inputs[stream] = f"pick_{dest.id}_{stream}"
            transforms[dest_inputs[stream]] = {
                "type": "filter",
                "inputs": [inputs[stream]],
                "condition": f"includes({json.dumps(dest.sources)}, .collector_source)" if dest.sources else "true",
            }

        shape = SYSLOG_SHAPE if dest.type == "syslog" else DROP_MESSAGE if dest.drop_message else None
        if shape:
            for stream in streams:
                shape_id = f"dest_{dest.id}_{stream}_shape_r{dest.revision}"
                transforms[shape_id] = {"type": "remap", "inputs": [dest_inputs[stream]], "source": shape}
                dest_inputs[stream] = shape_id

        if dest.type == "aws_s3":
            for stream in streams:
                sinks[f"{name}_{stream}_r{dest.revision}"] = {
                    **_s3(dest.settings, stream, secret),
                    "inputs": [dest_inputs[stream]],
                    # Local đã giữ stream này thì S3 đầy chỉ làm thiếu trên S3, không chặn cả pipeline.
                    "buffer": _buffer(getattr(sizes, stream), "block" if primary and not local.stores(stream) else "drop_newest"),
                }
        else:
            sinks[f"{name}_r{dest.revision}"] = {
                **_single(dest, secret),
                "inputs": list(dest_inputs.values()),
                "buffer": _buffer(max(getattr(sizes, s) for s in streams), "drop_newest"),
            }

    used = {i for sink in [*sinks.values(), *(t for n, t in transforms.items() if n != "source_count")] for i in sink["inputs"]}
    unrouted = [i for i in inputs.values() if i not in used]
    if unrouted:
        sinks["unrouted"] = {"type": "blackhole", "inputs": unrouted}

    return {
        "data_dir": "/var/lib/vector",
        "api": {"enabled": True, "address": "0.0.0.0:8686"},
        "secret": {"files": {"type": "directory", "path": "/etc/vector/secrets"}},
        "sources": sources,
        "transforms": transforms,
        "sinks": sinks,
    }


def buffer_total(state: State) -> int:
    """Tổng max_size của các disk buffer. Lớn hơn dung lượng ổ thì Vector 0.64 từ chối cấu hình."""
    buffers = [sink.get("buffer", {}) for sink in build(state)["sinks"].values()]
    return sum(b["max_size"] for b in buffers if b.get("type") == "disk")


def flows(state: State) -> dict[str, list[str]]:
    """Sink bỏ log khi buffer đầy -> các transform pick_ đưa log vào sink đó."""
    config = build(state)
    transforms = config["transforms"]
    return {
        name: [i if i.startswith("pick_") else transforms[i]["inputs"][0] for i in sink["inputs"]]
        for name, sink in config["sinks"].items()
        if sink.get("buffer", {}).get("type") == "disk" and sink["buffer"]["when_full"] == "drop_newest"
    }


class _Dumper(yaml.SafeDumper):
    pass


_Dumper.ignore_aliases = lambda *_: True
_Dumper.add_representer(
    str,
    lambda d, v: d.represent_scalar("tag:yaml.org,2002:str", v, style="|" if "\n" in v else None),
)


def render(state: State, redact: bool = False, tls: bool = True, live: str | None = None) -> str:
    return yaml.dump(build(state, redact, tls, live), Dumper=_Dumper, sort_keys=False, allow_unicode=True)
