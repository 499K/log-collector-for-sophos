#!/usr/bin/env bash
# Chuẩn bị .env, certificate, thư mục, token nội bộ và vector.yaml khởi tạo. Chạy lại không ghi đè gì.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ $EUID -ne 0 ]]; then
  echo "Cần quyền root: sudo ./setup.sh" >&2
  exit 1
fi

APP_ID=65532

if [[ ! -f .env ]]; then
  (umask 077 && sed \
    -e "s/^ADMIN_TOKEN=.*/ADMIN_TOKEN=$(openssl rand -hex 32)/" \
    -e "s/^SESSION_SECRET=.*/SESSION_SECRET=$(openssl rand -hex 32)/" \
    .env.example > .env)
  # docker compose đọc .env bằng user gọi sudo, không phải root.
  chown "${SUDO_UID:-0}:${SUDO_GID:-0}" .env
fi
chmod 600 .env

# .env của phiên bản cũ chưa có biến này.
if ! grep -q '^COLLECTOR_FQDN=.' .env; then
  fqdn="$(hostname -f 2>/dev/null || hostname)"
  if [[ -t 0 ]]; then
    read -rp "Tên DNS của máy chủ này [$fqdn]: " answer
    fqdn="${answer:-$fqdn}"
  fi
  if [[ ! "$fqdn" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?$ ]]; then
    echo "Tên DNS không hợp lệ: $fqdn" >&2
    exit 1
  fi
  if grep -q '^COLLECTOR_FQDN=' .env; then
    sed -i "s/^COLLECTOR_FQDN=.*/COLLECTOR_FQDN=$fqdn/" .env
  else
    printf '\nCOLLECTOR_FQDN=%s\n' "$fqdn" >> .env
  fi
fi

base_os="$(sed -n 's/^BASE_OS=//p' .env | tail -n 1)"
if [[ -z "$base_os" ]]; then
  base_os=alpine
  if [[ -t 0 ]]; then
    read -rp "Hệ điều hành trong container, alpine hoặc debian [alpine]: " answer
    base_os="${answer:-alpine}"
  fi
fi
if [[ ! "$base_os" =~ ^(alpine|debian)$ ]]; then
  echo "BASE_OS chỉ nhận alpine hoặc debian, không phải: $base_os" >&2
  exit 1
fi
if ! grep -q '^BASE_OS=.' .env; then
  sed -i '/^BASE_OS=/d' .env
  printf '\nBASE_OS=%s\n' "$base_os" >> .env
fi

# Trong LXC, app cần thêm vài mount mới đọc được CPU, RAM của máy chủ này thay vì của máy vật lý.
if ! grep -q '^COMPOSE_FILE=' .env && [[ -f /sys/fs/cgroup/cpu.stat ]] && grep -q '^lxcfs /proc/meminfo ' /proc/mounts; then
  printf 'COMPOSE_FILE=docker-compose.yml:docker-compose.lxc.yml\n' >> .env
fi

docker_socket=/var/run/docker.sock
if ! grep -q '^COMPOSE_PROFILES=' .env; then
  profile=""
  if [[ -t 0 && -S $docker_socket ]]; then
    read -rp "Theo dõi container và xem nhật ký trên UI? Cần thêm một container được đọc Docker socket [y/N]: " answer
    [[ "$answer" =~ ^[Yy]$ ]] && profile=containers
  fi
  printf '\nCOMPOSE_PROFILES=%s\n' "$profile" >> .env
fi
if grep -q '^COMPOSE_PROFILES=.*containers' .env && [[ -S $docker_socket ]]; then
  sed -i '/^DOCKER_GID=/d' .env
  printf 'DOCKER_GID=%s\n' "$(stat -c %g $docker_socket)" >> .env
fi

set -a
# shellcheck disable=SC1091
. ./.env
set +a
LOCAL_LOG_DIR="${LOCAL_LOG_DIR:-/srv/sophos-logs}"

if [[ "$LOCAL_LOG_DIR" != /* ]]; then
  echo "LOCAL_LOG_DIR phải là đường dẫn tuyệt đối: $LOCAL_LOG_DIR" >&2
  exit 1
fi
# Script đổi owner của thư mục này, nên không nhận thư mục hệ thống.
case "$(realpath -m "$LOCAL_LOG_DIR")" in
  / | /bin | /boot | /dev | /etc | /home | /lib | /lib64 | /media | /mnt | /opt | /proc | /root | /run | /sbin | /srv | /sys | /tmp | /usr | /var | /var/lib | /var/log)
    echo "LOCAL_LOG_DIR không được là thư mục hệ thống: $LOCAL_LOG_DIR" >&2
    exit 1
    ;;
esac

# Mặc định của Linux chỉ đệm được khoảng 100 log UDP, log đến dồn dập sẽ mất. Vector xin 4 MB.
sysctl_file=/etc/sysctl.d/90-sophos-log-collector.conf
if [[ "$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)" -lt 4194304 ]]; then
  # sysctl vẫn trả mã 0 khi kernel từ chối, nên phải đọc lại giá trị.
  { echo "net.core.rmem_max = 4194304" > "$sysctl_file" && sysctl -q -p "$sysctl_file"; } || true
  if [[ "$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)" -lt 4194304 ]]; then
    echo "CẢNH BÁO: không nâng được net.core.rmem_max, log UDP đến dồn dập có thể mất. Nếu máy chủ là LXC container thì đặt trên máy vật lý: sysctl -w net.core.rmem_max=4194304"
  fi
fi

mkdir -p shared-config/secrets app-data "$LOCAL_LOG_DIR"/{firewall,central}

token_file=shared-config/secrets/http_token
if [[ ! -s $token_file ]]; then
  (umask 077 && printf '%s' "$(openssl rand -hex 32)" > "$token_file")
fi

# Khoá mã hoá secret trong state.json. Có state.json đã mã hoá mà mất khoá thì không tạo khoá mới: khoá mới không mở được file đó.
SECRET_KEY_DIR="${SECRET_KEY_DIR:-/etc/sophos-log-collector}"
if [[ "$SECRET_KEY_DIR" != /*/* ]]; then
  echo "SECRET_KEY_DIR phải là đường dẫn tuyệt đối, như /etc/sophos-log-collector" >&2
  exit 1
fi
if [[ ! -e "$SECRET_KEY_DIR/runtime.dat" ]]; then
  if grep -q '"enc:v1:' app-data/state.json 2>/dev/null; then
    echo "Thiếu file khoá $SECRET_KEY_DIR/runtime.dat nhưng app-data/state.json đã mã hoá. Hãy khôi phục file khoá, hoặc xem README mục Khoá mã hoá." >&2
    exit 1
  fi
  mkdir -p "$SECRET_KEY_DIR"
  (umask 077 && openssl rand -out "$SECRET_KEY_DIR/runtime.dat.tmp" 32 && mv "$SECRET_KEY_DIR/runtime.dat.tmp" "$SECRET_KEY_DIR/runtime.dat")
fi
chown "$APP_ID:$APP_ID" "$SECRET_KEY_DIR" "$SECRET_KEY_DIR/runtime.dat"
chmod 700 "$SECRET_KEY_DIR"
chmod 400 "$SECRET_KEY_DIR/runtime.dat"

# Một CA riêng ký certificate cho cổng 443 và 6514: Firewall chỉ cần import CA này.
# Khoá của CA ở lại máy chủ, không đưa vào container.
mkdir -p tls/server
if [[ ! -s tls/server/server.crt || ! -s tls/server/server.key ]]; then
  (
    umask 077
    if [[ ! -s tls/ca.key || ! -s tls/server/ca.crt ]]; then
      openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 -subj "/CN=Sophos Log Collector CA ($(hostname))" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout tls/ca.key -out tls/server/ca.crt
    fi
    san="DNS:$COLLECTOR_FQDN,DNS:localhost,IP:127.0.0.1"
    for ip in $(hostname -I 2>/dev/null); do san+=",IP:$ip"; done
    openssl req -newkey rsa:3072 -sha256 -nodes -subj "/CN=$COLLECTOR_FQDN" \
      -keyout tls/server/server.key -out tls/server.csr
    # iPhone và Mac từ chối certificate máy chủ dài hơn 825 ngày, kể cả khi đã cài CA.
    openssl x509 -req -in tls/server.csr -CA tls/server/ca.crt -CAkey tls/ca.key -sha256 -days 820 \
      -set_serial "0x$(openssl rand -hex 16)" -out tls/server/server.crt \
      -extfile <(printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$san")
    rm -f tls/server.csr
  )
fi

if [[ ! -f shared-config/vector.yaml ]]; then
  # Giống hệt kết quả render của app khi chưa cấu hình gì (có test so sánh).
  (umask 077 && cat > shared-config/vector.yaml <<'YAML'
data_dir: /var/lib/vector
api:
  enabled: true
  address: 0.0.0.0:8686
secret:
  files:
    type: directory
    path: /etc/vector/secrets
sources:
  central_http:
    type: http_server
    address: 0.0.0.0:8080
    path: /ingest
    decoding:
      codec: json
    framing:
      method: newline_delimited
    auth:
      strategy: bearer
      token: SECRET[files.http_token]
  internal_metrics:
    type: internal_metrics
  fw_syslog_udp:
    type: socket
    mode: udp
    address: 0.0.0.0:514
    decoding:
      codec: bytes
    receive_buffer_bytes: 4194304
  fw_syslog_tcp:
    type: socket
    mode: tcp
    address: 0.0.0.0:514
    decoding:
      codec: bytes
  udp_stats:
    type: exec
    mode: scheduled
    scheduled:
      exec_interval_secs: 10
    command:
    - awk
    - '/^Udp: [0-9]/ {print $6}'
    - /proc/net/snmp
    decoding:
      codec: bytes
  fw_syslog_tls:
    type: socket
    mode: tcp
    address: 0.0.0.0:6514
    decoding:
      codec: bytes
    tls:
      enabled: true
      crt_file: /etc/vector-tls/server.crt
      key_file: /etc/vector-tls/server.key
transforms:
  central_tag:
    type: remap
    inputs:
    - central_http
    source: |
      if !includes(["central_event", "central_alert", "central_detection", "central_audit", "central_case"], .sophos_source) {
        .parse_error = true
        .sophos_source = "central_unknown"
      }
      if !match(to_string(.collector_source) ?? "", r'^[a-z0-9][a-z0-9-]{0,31}$') { .collector_source = "unknown" }
      .ingested_at = now()
  udp_dropped:
    type: log_to_metric
    inputs:
    - udp_stats
    metrics:
    - type: gauge
      field: message
      namespace: slc
      name: udp_dropped
  fw_tls:
    type: remap
    inputs:
    - fw_syslog_tls
    source: '%slc.tls = true'
  fw_id:
    type: remap
    inputs:
    - fw_syslog_udp
    - fw_syslog_tcp
    - fw_tls
    source: |
      .sophos_source = "firewall"
      raw = to_string(.message) ?? ""
      m, err = parse_regex(raw, r'^(?:[^"]|"[^"]*")*?(?:^|[\s>])(?:device_serial_id|device_id)="?(?P<id>[A-Za-z0-9._-]{1,64})')
      device = if err == null { to_string(m.id) } else { "" }
      %slc.device = device
      %slc.size = length(raw)
      %slc.blocked = false
      %slc.blocked = true
  fw_gate:
    type: route
    inputs:
    - fw_id
    route:
      allowed: '%slc.blocked == false'
      blocked: '%slc.blocked == true'
  fw_parse:
    type: remap
    inputs:
    - fw_gate.allowed
    source: |
      raw = strip_whitespace(to_string(.message) ?? "")
      body = replace(raw, r'^(?:<\d{1,3}>)?.*?(?P<k>[A-Za-z_][A-Za-z0-9_]*=)', "$k", count: 1)
      kv, err = parse_key_value(body, accept_standalone_key: false)
      if err == null {
        .sophos = kv
      } else {
        .parse_error = true
      }
  fw_size:
    type: remap
    inputs:
    - fw_parse
    source: |
      bad = if .parse_error == true { 1 } else { 0 }
      . = { "source": .collector_source, "bytes": %slc.size, "bad": bad }
  fw_size_count:
    type: log_to_metric
    inputs:
    - fw_size
    metrics:
    - type: counter
      namespace: slc
      increment_by_value: true
      tags:
        source: '{{ source }}'
      field: bytes
      name: raw_bytes_total
    - type: counter
      namespace: slc
      increment_by_value: true
      tags:
        source: '{{ source }}'
      field: bad
      name: parse_errors_total
  fw_sample:
    type: remap
    inputs:
    - fw_gate.blocked
    source: |
      raw = to_string(.message) ?? ""
      m, err = parse_regex(raw, r'(?:^|[\s>])device_name=(?:"(?P<quoted>[^"]{1,64})"|(?P<bare>[^"\s]{1,64}))')
      name = if err == null { to_string(m.quoted) + to_string(m.bare) } else { "" }
      . = { "ip": .host, "device_id": %slc.device, "device_name": name, "message": truncate(raw, 2048) }
  fw_limit_device:
    type: throttle
    inputs:
    - fw_sample
    threshold: 3
    window_secs: 60
    key_field: '{{ ip }}|{{ device_id }}'
  fw_limit_ip:
    type: throttle
    inputs:
    - fw_limit_device
    threshold: 15
    window_secs: 60
    key_field: '{{ ip }}'
  fw_limit_total:
    type: throttle
    inputs:
    - fw_limit_ip
    threshold: 60
    window_secs: 60
  fw_blocked_count:
    type: log_to_metric
    inputs:
    - fw_sample
    metrics:
    - type: counter
      field: message
      namespace: slc
      name: blocked_total
      tags:
        ip: '{{ ip }}'
        device: '{{ device_id }}'
  fw_blocked_cap:
    type: tag_cardinality_limit
    inputs:
    - fw_blocked_count
    mode: exact
    value_limit: 50
    limit_exceeded_action: drop_event
  source_count:
    type: route
    inputs:
    - central_tag
    - fw_parse
    route:
      unknown: .collector_source == "unknown"
sinks:
  metrics_out:
    type: prometheus_exporter
    inputs:
    - internal_metrics
    - udp_dropped
    - fw_blocked_cap
    address: 0.0.0.0:9598
  source_metrics:
    type: prometheus_exporter
    inputs:
    - fw_size_count
    address: 0.0.0.0:9599
    flush_period_secs: 31536000
  fw_pending:
    type: socket
    mode: tcp
    address: web-collector:9100
    inputs:
    - fw_limit_total
    encoding:
      codec: json
    framing:
      method: newline_delimited
    buffer:
      type: memory
      max_events: 100
      when_full: drop_newest
    healthcheck:
      enabled: false
  unrouted:
    type: blackhole
    inputs:
    - central_tag
YAML
  )
fi

chown -R "$APP_ID:$APP_ID" shared-config app-data tls/server "$LOCAL_LOG_DIR"/{firewall,central}
chown "$APP_ID:$APP_ID" "$LOCAL_LOG_DIR"
chmod 700 app-data shared-config/secrets tls tls/server
chmod 644 tls/server/*.crt
chmod 600 tls/server/server.key
chmod 600 "$token_file" shared-config/vector.yaml
chmod 750 "$LOCAL_LOG_DIR"

if [[ "$(df -P "$LOCAL_LOG_DIR" | awk 'NR==2 {print $6}')" == "/" ]]; then
  echo "CẢNH BÁO: $LOCAL_LOG_DIR nằm chung phân vùng với /. Nên dùng ổ hoặc phân vùng riêng."
fi
docker_root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
free_kb="$(df -Pk "${docker_root:-/var/lib}" 2>/dev/null | awk 'NR==2 {print $4}')"
if [[ -n "$free_kb" && "$free_kb" -lt $((15 * 1024 * 1024)) ]]; then
  echo "CẢNH BÁO: phân vùng chứa ${docker_root:-/var/lib} còn dưới 15 GB. Disk buffer của Vector cần chỗ này."
fi

cat <<MSG

Xong. Bước tiếp theo:
  docker compose up -d --build
  Mở https://$COLLECTOR_FQDN rồi tạo tài khoản Admin bằng ADMIN_TOKEN trong file .env.
  Trình duyệt sẽ cảnh báo certificate, vì CA này chỉ do máy chủ tự tạo.
MSG
