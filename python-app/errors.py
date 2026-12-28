"""Đổi lỗi validation của pydantic thành câu tiếng Việt nêu tên ô trên giao diện."""

MIB, GIB = 1024**2, 1024**3
LABELS = {
    "id": "Tên", "name": "Tên hiển thị", "enabled": "Bật", "role": "Role", "streams": "Loại log", "sources": "Nguồn log",
    "bucket": "Bucket", "region": "Region", "key_prefix": "Prefix", "auth_mode": "Xác thực", "access_key_id": "Access key ID",
    "secret_access_key": "Secret access key", "batch_max_bytes": "Gom tối đa (MB)", "batch_timeout_secs": "Gửi chậm nhất sau (giây)",
    "endpoint": "Endpoint", "endpoints": "Endpoint", "token": "HEC token", "index": "Index", "sourcetype": "Sourcetype",
    "username": "Tên đăng nhập", "password": "Mật khẩu", "api_key": "API key", "host": "Host", "port": "Port", "mode": "Giao thức",
    "uri": "URI", "method": "Method", "headers": "Header", "tls_verify": "Kiểm tra TLS certificate", "buffer": "Buffer",
    "ips": "IP", "ip": "IP", "device_ids": "Device ID", "device_id": "Device ID", "silent_minutes": "Báo khi không có log trong (phút)", "ca_cert": "CA",
    "client_id": "Client ID", "client_secret": "Client Secret", "poll_interval_sec": "Lấy log mới mỗi (giây)",
    "from_date_offset_minutes": "Lần đầu kết nối, lấy lại log cũ trong (phút)", "log_types": "Loại log cần lấy", "detection_min_severity": "Mức Detection thấp nhất",
    "retention_days": "Số ngày lưu", "source_retention": "Số ngày riêng", "warn_percent": "Cảnh báo khi đĩa dùng (%)",
    "emergency_purge_percent": "Xoá khẩn cấp từ (%)", "purge_hour_utc": "Giờ dọn (UTC)",
    "url": "URL", "header_name": "Tên header", "header_value": "Giá trị header", "report": "Gửi tóm tắt báo cáo",
}
# Khoá bên trong hai trường này do người dùng đặt, không phải tên ô.
FREE_KEYS = ("headers", "source_retention")
# UI hiện các ô này theo MB và GB.
UNITS = {"batch_max_bytes": MIB, "buffer": GIB}
SHAPES = {
    "id": "chỉ gồm chữ thường, số và dấu gạch ngang, tối đa 32 ký tự", "headers": "tên header có ký tự không hợp lệ",
    "header_name": "có ký tự không hợp lệ", "device_ids": "chỉ gồm chữ, số và các dấu . _ -", "device_id": "chỉ gồm chữ, số và các dấu . _ -",
    "username": "2 đến 32 ký tự, chỉ gồm chữ thường, số và các dấu . _ -, bắt đầu bằng chữ hoặc số",
}


def _field(loc: tuple) -> str:
    found = ""
    for part in loc:
        if part in LABELS:
            found = part
        if part in FREE_KEYS:
            break
    return found


def _message(e: dict, field: str) -> str:
    kind, ctx = e["type"], e.get("ctx", {})

    def bound(key: str) -> str:
        return f"{ctx[key] / UNITS.get(field, 1):.4g}" if field in UNITS else str(ctx[key])

    if kind == "missing" or (e.get("input") in ("", None) and kind != "value_error"):
        return "chưa nhập"
    if kind == "value_error":
        return e["msg"].removeprefix("Value error, ")
    if kind == "string_pattern_mismatch":
        return SHAPES.get(field, "không đúng dạng")
    if kind in ("greater_than_equal", "less_than_equal"):
        return f"phải từ {bound('ge')} trở lên" if "ge" in ctx else f"tối đa {bound('le')}"
    if kind == "string_too_short":
        return f"cần ít nhất {ctx['min_length']} ký tự"
    if kind == "string_too_long":
        return f"tối đa {ctx['max_length']} ký tự"
    if kind == "too_short":
        return f"chọn ít nhất {ctx['min_length']} mục"
    if kind.startswith(("int_", "float_")):
        return "phải là số nguyên" if kind.startswith("int_") else "phải là số"
    return "giá trị không hợp lệ"


def explain(errors: list[dict]) -> dict:
    """{detail, fields}: câu cho người dùng, và tên trường để UI đưa con trỏ tới. Không kèm giá trị đã nhập vì có thể là secret."""
    lines, fields, intro = [], [], ""
    for e in errors:
        if e["type"] == "not_ready":
            intro, missing = "Chưa đủ thông tin để bật. ", e["ctx"]["fields"]
            fields += missing
            lines += [f"{LABELS[key]}: chưa nhập" for key in missing]
            continue
        field = _field(e["loc"])
        fields += [field] * bool(field)
        lines.append(f"{LABELS[field]}: {_message(e, field)}" if field else _message(e, field))
    return {"detail": intro + "; ".join(dict.fromkeys(lines)), "fields": list(dict.fromkeys(fields))}
