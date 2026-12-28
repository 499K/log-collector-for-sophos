"""Danh sách cảnh báo tính từ trạng thái hiện tại, dùng chung cho UI và webhook."""
import shutil
import time

from vector_config import buffer_total

CENTRAL_STALE_SECS = 20 * 3600
WARN_PERCENT = 80
FULL_PERCENT = 95
HOST_MEMORY_PERCENT = 90
HOST_CPU_PERCENT = 90
BOOT_SECS = 1800
CONTAINER_MEMORY_PERCENT = 85
CONTAINER_RESTARTS = 3
CERT_WARN_SECS = 30 * 86400
CERT_CRITICAL_SECS = 7 * 86400
SILENT = "firewall_silent"
WEBHOOK_FAILED = "webhook_failed"  # không gửi cảnh báo này qua chính webhook đang hỏng


def _sink_label(state, name: str) -> tuple[str, str]:
    """Tên sink -> (tên dễ đọc, node trên sơ đồ để mở)."""
    kind, _, rest = name.partition("_")
    if kind == "dest":
        dest_id, _, stream = rest.partition("_")
        title = next((d.title for d in state.destinations if d.id == dest_id), dest_id)
        return f"Đích {title}" + (f" (log {stream})" if stream else ""), f"dest:{dest_id}"
    if kind == "s3":
        title = next((f" {d.title}" for d in state.destinations if d.role == "primary"), "")
        return f"Đích S3{title} (log {rest})", "s3"
    return f"Local Storage (log {rest})", "local"


def alerts(ctx, stats: dict | None) -> list[dict]:
    """code cùng target nhận ra một cảnh báo qua các lần đọc, vì text có số liệu thay đổi."""
    state, monitor = ctx.store.state, ctx.monitor
    local, now = state.local_storage, time.time()
    out = []

    def add(level: str, code: str, text: str, target: str, **extra) -> None:
        out.append({"level": level, "code": code, "text": text, "target": target, **extra})

    primary = [d for d in state.destinations if d.role == "primary" and d.enabled]
    if not primary and not local.enabled:
        add("critical", "no_storage", "Chưa có đích lưu trữ. Hãy bật Local Storage hoặc thêm đích S3 primary.", "local")
    else:
        for stream in ("firewall", "central"):
            if not local.stores(stream) and not any(stream in d.streams for d in primary):
                add("critical", f"not_stored_{stream}", f"Log {stream} chưa được lưu ở Local Storage hay S3 primary.", "local")

    if not monitor.healthy:
        add("critical", "vector_down", "Không đọc được trạng thái Vector. Kiểm tra bằng: docker compose logs vector", "vector")
    if monitor.reload_failed:
        text = "Vector chưa nhận cấu hình mới và vẫn chạy cấu hình cũ. Kiểm tra bằng: docker compose logs vector"
        add("critical", "reload_failed", text, "vector")

    for name in ctx.failing_tasks:
        text = f"Phần {name} của app liên tục dừng vì lỗi và đang được chạy lại. Kiểm tra bằng: docker compose logs web-collector"
        add("critical", f"task_{name}", text, "vector")
    if ctx.history.write_error:
        text = f"App không ghi được dữ liệu vào app-data ({ctx.history.write_error}). Kiểm tra dung lượng đĩa của máy chủ."
        add("critical", "data_unwritable", text, "vector")
    if (expires := ctx.tls_expires_at) and expires - now < CERT_WARN_SECS:
        days, level = int((expires - now) // 86400), "critical" if expires - now < CERT_CRITICAL_SECS else "warning"
        when = "đã hết hạn" if expires < now else f"còn {days} ngày là hết hạn"
        add(level, "certificate", f"Certificate của collector {when}. Hết hạn thì Firewall có thể ngừng gửi log qua TLS. Cách thay ở README.", "vector")
    if monitor.udp_lost:
        text = (
            f"Mất {monitor.udp_lost} log UDP trong 10 phút qua vì log đến dồn dập hơn mức máy chủ đệm được. "
            "Hãy chạy lại setup.sh, hoặc cho Firewall gửi qua TLS."
        )
        add("critical", "udp_dropped", text, "vector")
    _host(add, ctx.host)
    _containers(add, ctx.containers)

    waiting = sorted(ctx.pending.devices.values(), key=lambda d: d["last_seen"])
    if len(waiting) == 1:
        d = waiting[0]
        name = f"{d['name'] or 'không rõ tên'}, IP {d['ip']}, Device ID {d['device_id'] or 'không có'}"
        add("warning", "firewall_blocked", f"Đang chặn log từ một Firewall chưa được phép: {name}.", "pending")
    elif waiting:
        add("warning", "firewall_blocked", f"Đang chặn log từ {len(waiting)} Firewall chưa được phép.", "pending")
    for fw in state.firewall.sources:
        if fw.enabled and not fw.ips:
            add("warning", "firewall_open", f"Firewall {fw.name or fw.id} đang nhận log từ mọi IP. Hãy nhập IP của nó.", f"firewall:{fw.id}")
        elif since := monitor.silent_since(fw):
            minutes = int((now - since) // 60)
            text = f"Firewall {fw.name or fw.id} im lặng: {minutes} phút chưa có log nào. Kiểm tra Firewall, đường mạng và cấu hình syslog."
            add("critical", SILENT, text, f"firewall:{fw.id}", since=since)

    _sinks(add, ctx, now)
    if ctx.notifier.last_error:
        add("warning", WEBHOOK_FAILED, f"Không gửi được cảnh báo qua webhook: {ctx.notifier.last_error}", "webhook")

    for source in state.centrals:
        if not source.enabled:
            continue
        name, target, error = f"Central {source.name or source.id}", f"central:{source.id}", ctx.centrals[source.id].last_error
        if source.last_success_at and now - source.last_success_at > CENTRAL_STALE_SECS:
            add("critical", "central_stale", f"{name} sắp mất dữ liệu: hơn 20 giờ chưa sync thành công, API chỉ giữ 24 giờ.", target)
        elif error:
            add("warning", "central_error", f"{name}: {error}", target)

    if ctx.retention.last_error:
        add("critical", "local_cleanup", ctx.retention.last_error, "local")
    if stats is None:
        add("critical", "local_unreadable", "Không đọc được thư mục log local.", "local")
    elif local.enabled:
        if ctx.retention.disk_full:
            add("critical", "local_full", "Local disk đầy. Cần mở rộng dung lượng hoặc tắt Local Storage.", "local")
        elif stats["percent"] >= local.warn_percent:
            add("warning", "local_disk", f"Đĩa log local đã dùng {stats['percent']}%.", "local")
        purged = [h for h in ctx.retention.history if h["reason"] == "emergency" and now - h["at"] < 86400]
        if purged:
            text = f"Đĩa vượt ngưỡng, đã xoá khẩn cấp {len(purged)} file log cũ trong 24 giờ qua."
            add("critical", "local_purged", text, "local")
    return out


def _host(add, host) -> None:
    if not host.current:
        return
    memory, cpu, up = host.average(2, 60), host.average(1, 600), host.current["uptime"]
    if memory is not None and memory > HOST_MEMORY_PERCENT:
        add("critical", "host_memory", f"Máy chủ sắp hết RAM: đã dùng {memory:.0f}%.", "vector")
    if cpu is not None and cpu > HOST_CPU_PERCENT:
        add("warning", "host_cpu", f"CPU của máy chủ bận trung bình {cpu:.0f}% trong 10 phút qua.", "vector")
    if up < BOOT_SECS:
        add("warning", "host_boot", f"Máy chủ vừa khởi động lại {int(up // 60)} phút trước. Log UDP gửi tới trong lúc đó bị mất.", "vector")


def _containers(add, monitor) -> None:
    if monitor.error:
        add("warning", "containers_unreadable", "Không đọc được trạng thái container. Kiểm tra bằng: docker compose logs docker-proxy", "vector")
    for c in monitor.containers:
        name = c["service"]
        killed = " Mã 137 thường là do thiếu RAM." if c["killed"] else ""
        if c["restarts"] >= CONTAINER_RESTARTS:
            add("critical", f"container_restarts_{name}", f"Container {name} chạy lại {c['restarts']} lần trong 10 phút.{killed}", "vector")
        elif c["state"] != "running":
            add("critical", f"container_down_{name}", f"Container {name} không chạy ({c['status']}).{killed}", "vector")
        if c["health"] == "unhealthy":
            add("critical", f"container_unhealthy_{name}", f"Container {name} đang chạy nhưng báo lỗi (unhealthy). Kiểm tra bằng: docker compose logs {name}", "vector")
        percent = 100 * c.get("memory_used", 0) / (c.get("memory_limit") or 1)
        if percent > CONTAINER_MEMORY_PERCENT:
            add("warning", f"container_memory_{name}", f"Container {name} dùng {percent:.0f}% RAM được cấp. Vượt mức này nó bị dừng rồi chạy lại.", "vector")


def _sinks(add, ctx, now: float) -> None:
    state, monitor = ctx.store.state, ctx.monitor
    for name in sorted(monitor.discard_alerts):
        label, target = _sink_label(state, name)
        hint = " Sửa lỗi xong, hãy bấm Đẩy bù nếu Local có lưu log đó." if name.startswith("s3_") else ""
        add("critical", f"rejected_{name}", f"{label} đã bỏ log, log đó không được gửi lại.{hint}", target)
    for name in sorted(monitor.error_alerts):
        label, target = _sink_label(state, name)
        add("warning", f"failing_{name}", f"{label} đang gửi lỗi. Vector vẫn thử lại nếu lỗi là mất kết nối, HTTP 5xx hoặc 429.", target)

    room = 0
    for sink in monitor.sinks():
        room += max(0, sink["buffer_max_bytes"] - sink["buffer_bytes"])
        if not sink["buffer_usable_bytes"]:
            continue
        name, percent = sink["name"], 100 * sink["buffer_bytes"] / sink["buffer_usable_bytes"]
        label, target = _sink_label(state, name)
        stream = name.removeprefix("s3_")
        if name.startswith("s3_") and percent >= WARN_PERCENT:
            kept = state.local_storage.stores(stream)
            if percent >= FULL_PERCENT:
                text = (
                    f"Buffer của {label} đã đầy. S3 đang thiếu log, Local vẫn lưu đủ." if kept
                    else f"Buffer của {label} đã đầy. Vector ngừng nhận log mới, log UDP lúc này bị mất."
                )
                add("critical", f"buffer_full_{name}", text, target)
            else:
                after = "S3 sẽ thiếu log, Local vẫn lưu đủ" if kept else "toàn bộ pipeline sẽ bị chặn"
                add("warning", f"buffer_{name}", f"Buffer của {label} đã đầy {percent:.0f}%. Khi đầy, {after}.", target)
        elif sink["dropping"]:
            add("warning", f"dropping_{name}", f"Buffer của {label} bị đầy trong 10 phút qua, một phần log không tới được đích này.", target)

    for dest in state.destinations:
        gaps = ctx.history.gaps(dest.id)
        if gaps:
            hours = len({g["hour"] for g in gaps})
            left = max(0, int((gaps[0]["hour"] + state.local_storage.retention_days * 86400 - now) // 86400))
            text = f"Đích S3 {dest.title} thiếu log trong {hours} giờ. Khi S3 chạy lại, hãy bấm Đẩy bù. File Local còn giữ khoảng {left} ngày."
            add("warning", "s3_gaps", text, "s3" if dest.role == "primary" else f"dest:{dest.id}")

    try:
        disk = shutil.disk_usage(ctx.buffer_dir)
    except OSError:
        return  # chạy ngoài Docker, hoặc docker-compose.yml cũ chưa mount thư mục này
    if (need := buffer_total(state)) > disk.total:
        text = f"Các buffer cần tối đa {need / 1024**3:.1f} GB, lớn hơn ổ chứa buffer ({disk.total / 1024**3:.1f} GB). Vector không khởi động lại được với cấu hình này, hãy giảm buffer của đích."
        add("critical", "buffer_over_disk", text, "vector")
    elif disk.free < room:
        text = f"Ổ chứa buffer của Vector còn {disk.free / 1024**3:.1f} GB, ít hơn {room / 1024**3:.1f} GB mà các buffer có thể cần."
        add("warning", "buffer_disk", text, "vector")
