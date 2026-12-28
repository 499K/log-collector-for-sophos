#!/usr/bin/env bash
# Kiểm tra collector và gom log vận hành vào một file đã che secret. Chỉ đọc, không sửa gì.
# Dùng được cả khi UI không lên. Kết thúc với mã 1 nếu có mục LỖI.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

if [[ $EUID -ne 0 ]]; then
  echo "Cần quyền root: sudo ./diagnose.sh" >&2
  exit 1
fi

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
name="diagnose-$(date -u +%Y%m%d-%H%M%S)"
out="$work/$name"
mkdir "$out"
report="$out/ket-qua.txt"
failed=0

say() { printf '%s\n' "$*" | tee -a "$report"; }
ok() { say "ĐẠT   $1"; }
warn() { say "CHÚ Ý $1"; }
bad() { failed=1; say "LỖI   $1"; [[ -z "${2:-}" ]] || say "      Cách xử lý: $2"; }
# Đọc một biến trong .env mà không chạy nội dung của file.
env_value() { sed -n "s/^$1=//p" .env 2>/dev/null | tail -n 1 | tr -d "\"'\r"; }
compose() { timeout 60 docker compose "$@"; }
running() { [[ -n "$(compose ps -q --status running "$1" 2>/dev/null)" ]]; }

say "Kiểm tra lúc $(date -u +%Y-%m-%dT%H:%M:%SZ), phiên bản $(sed -n 's/^VERSION = "\(.*\)"/\1/p' python-app/logs.py)"

say ""
say "== Cài đặt"
if [[ -f .env ]]; then
  ok "Có file .env"
  for key in ADMIN_TOKEN SESSION_SECRET; do
    value="$(env_value "$key")"
    [[ ${#value} -ge 32 ]] || bad "$key trong .env trống hoặc ngắn hơn 32 ký tự" "điền chuỗi ngẫu nhiên: openssl rand -hex 32"
  done
else
  bad "Chưa có file .env" "sudo ./setup.sh"
fi
logs_dir="$(env_value LOCAL_LOG_DIR)"
logs_dir="${logs_dir:-/srv/sophos-logs}"
for path in app-data shared-config shared-config/secrets/http_token shared-config/vector.yaml tls/server/server.key "$logs_dir"; do
  if [[ ! -e "$path" ]]; then
    bad "Thiếu $path" "sudo ./setup.sh"
  elif [[ "$(stat -c %u "$path")" != 65532 ]]; then
    bad "$path thuộc user $(stat -c %u "$path"), cần là 65532" "sudo ./setup.sh"
  fi
done
cert=tls/server/server.crt
if [[ -f $cert ]]; then
  if openssl x509 -in $cert -noout -checkend 2592000 >/dev/null; then
    ok "Certificate còn hạn tới $(openssl x509 -in $cert -noout -enddate | cut -d= -f2)"
  else
    bad "Certificate hết hạn hoặc còn dưới 30 ngày" "xoá tls/server/server.crt rồi chạy sudo ./setup.sh và docker compose restart"
  fi
else
  bad "Chưa có certificate" "sudo ./setup.sh"
fi

say ""
say "== Máy chủ"
check_disk() {
  local used
  used="$(df -P "$2" 2>/dev/null | awk 'NR==2 {sub("%", "", $5); print $5}')"
  if [[ -z "$used" ]]; then return
  elif ((used >= 90)); then bad "$1 đã dùng $used%" "dọn đĩa hoặc tăng dung lượng"
  else ok "$1 đã dùng $used%"; fi
}
check_disk "Đĩa của thư mục này" .
check_disk "Đĩa lưu log $logs_dir" "$logs_dir"
check_disk "Đĩa của Docker" "$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib)"
rmem="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
rmem_fix="sudo ./setup.sh"
[[ "$(systemd-detect-virt -c 2>/dev/null)" == lxc ]] && rmem_fix="đặt net.core.rmem_max=4194304 trên máy vật lý, LXC container không tự đổi được"
if ((rmem >= 4194304)); then ok "Bộ đệm UDP tối đa $rmem byte"; else bad "net.core.rmem_max là $rmem, log UDP đến dồn dập sẽ mất" "$rmem_fix"; fi
if command -v timedatectl >/dev/null; then
  # Lệch giờ quá 15 phút thì S3 từ chối mọi request.
  if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]]; then ok "Đồng hồ đã đồng bộ"; else warn "Đồng hồ chưa đồng bộ NTP. S3 từ chối request khi lệch quá 15 phút."; fi
fi

say ""
say "== Container"
docker_ok=0
if ! docker info >/dev/null 2>&1; then
  bad "Docker không chạy" "sudo systemctl start docker"
elif ! compose config -q 2>"$work/compose.err"; then
  bad "docker compose không đọc được cấu hình: $(tail -n 1 "$work/compose.err")" "kiểm tra .env, và Docker Compose từ 2.24.4"
else
  docker_ok=1
fi
if ((docker_ok)); then
  for service in $(compose config --services | sort); do
    id="$(compose ps -aq "$service" | head -n 1)"
    if [[ -z "$id" ]]; then
      bad "$service chưa được tạo" "docker compose up -d --build"
      continue
    fi
    read -r state code restarts oom < <(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}} {{.State.OOMKilled}}' "$id")
    if [[ "$state" != running ]]; then
      bad "$service đang ở trạng thái $state, mã thoát $code" "xem log-$service.txt trong file kết quả"
    elif [[ "$oom" == true ]]; then
      bad "$service từng bị dừng vì thiếu RAM" "tăng VECTOR_MEM_LIMIT trong .env nếu là vector, rồi docker compose up -d"
    elif ((restarts > 0)); then
      warn "$service đang chạy, nhưng đã tự khởi động lại $restarts lần"
    else
      ok "$service đang chạy"
    fi
  done

  for port in 514/udp 514/tcp 6514/tcp 443/tcp; do
    number="${port%/*}" proto="${port#*/}" service=vector inside="${port%/*}"
    [[ $number != 443 ]] || service=web-collector inside=8443
    running "$service" || {
      holder="$(ss -H -ln"${proto:0:1}"p "sport = :$number" 2>/dev/null | grep -o 'users:.*' | head -n 1)"
      [[ -z "$holder" ]] || bad "Cổng $port đang bị chương trình khác chiếm: $holder" "tắt chương trình đó, thường là rsyslog"
      continue
    }
    if [[ -n "$(compose port --protocol "$proto" "$service" "$inside" 2>/dev/null)" ]]; then ok "Cổng $port đang mở"; else bad "Cổng $port chưa mở ra ngoài" "docker compose up -d"; fi
  done

  # Dùng container riêng, nên kiểm tra được cả khi Vector không khởi động nổi.
  if timeout 60 docker run --rm --network none -v "$PWD/shared-config:/etc/vector:ro" -v "$PWD/tls/server:/etc/vector-tls:ro" \
    "$(compose config --images vector 2>/dev/null | grep vector | head -n 1)" validate --no-environment /etc/vector/vector.yaml >"$out/vector-validate.txt" 2>&1; then
    ok "Cấu hình Vector hợp lệ"
  else
    bad "Cấu hình Vector không hợp lệ" "xem vector-validate.txt trong file kết quả"
  fi

  if running web-collector; then
    in_app() { compose exec -T web-collector python - 2>/dev/null; }
    if in_app <<'PY'
import ssl, urllib.request as u
u.urlopen("https://localhost:8443/healthz", context=ssl._create_unverified_context(), timeout=10)
PY
    then ok "UI trả lời"; else bad "UI không trả lời hoặc báo có phần không chạy được" "xem log-web-collector.txt trong file kết quả"; fi
    if in_app <<'PY'
import urllib.request as u
u.urlopen("http://vector:8686/health", timeout=10)
PY
    then ok "App gọi được Vector"; else bad "App không gọi được Vector" "xem log-vector.txt trong file kết quả"; fi
    if in_app <<'PY'
import httpx
httpx.get("https://id.sophos.com/", timeout=10)
PY
    then ok "Ra được Internet tới id.sophos.com"; else warn "Không kết nối được id.sophos.com. Cần cho Sophos Central, không cần cho Firewall."; fi
  fi
  if running vector; then
    # Đếm ở kernel, nên thấy được cả log mà Vector chưa cho phép.
    # shellcheck disable=SC2016
    read -r received dropped < <(compose exec -T vector awk '/^Udp: [0-9]/ {print $2, $6}' /proc/net/snmp 2>/dev/null)
    if ((${received:-0} > 0)); then ok "Vector đã nhận $received gói UDP từ lúc khởi động"; else warn "Chưa có gói UDP nào tới Vector. Kiểm tra syslog server trên Firewall, đường mạng và tường lửa ở giữa."; fi
    ((${dropped:-0} == 0)) || bad "Kernel đã bỏ $dropped gói UDP vì đến dồn dập" "sudo ./setup.sh rồi docker compose restart vector, hoặc cho Firewall gửi qua TLS"
  fi

  compose ps -a >"$out/container.txt" 2>&1
  for service in $(compose config --services); do
    compose logs --no-color --no-log-prefix --timestamps --tail 5000 "$service" >"$out/log-$service.txt" 2>&1
  done
fi

{
  uname -a
  cat /etc/os-release
  docker version --format 'Docker {{.Server.Version}}'
  docker compose version
  uptime
  free -m
  df -hP
  ss -lntup
  ls -lan app-data shared-config shared-config/secrets tls/server "$logs_dir"
} >"$out/may-chu.txt" 2>&1
cp shared-config/vector.yaml "$out/" 2>/dev/null

# Che mọi secret đang dùng, ở mọi file. Danh sách lấy từ state.json, .env và token nội bộ.
{
  for key in ADMIN_TOKEN SESSION_SECRET; do env_value "$key"; done
  cat shared-config/secrets/http_token 2>/dev/null
  echo
  # Secret trong state.json đã mã hoá, nên nhờ một container tạm từ image của app giải mã.
  if [[ -f app-data/state.json ]]; then
    compose run --rm --no-deps -T web-collector python - 2>/dev/null <<'PY' || : >"$work/locked"
import json, logs, vault
from main import DATA_DIR, KEY_FILE
from state import SECRET_FIELDS
data = json.load(open(f"{DATA_DIR}/state.json"))
if data.get("schema_version", 0) >= 4:
    data = vault.unseal(data, SECRET_FIELDS, vault.load_key(KEY_FILE))
print(*logs.secret_values(data, SECRET_FIELDS | {"password_hash"}), sep="\n")
PY
  fi
  if [[ -f app-data/state.json ]]; then
    # state.json của bản cũ chưa mã hoá.
    grep -oE '"(secret_access_key|access_key_id|token|password|password_hash|api_key|client_secret|url|header_value)": *"([^"\\]|\\.)*"' app-data/state.json | sed -E 's/^"[a-z_]+": *"//; s/"$//'
    sed -n '/"headers": *{/,/}/p' app-data/state.json | grep -oE ': *"([^"\\]|\\.)*"' | sed -E 's/^: *"//; s/"$//'
  fi
} >"$work/raw"
# Secret có ký tự đặc biệt nằm trong state.json ở dạng JSON, còn trong log là dạng gốc, trong YAML thì dấu nháy đơn viết hai lần.
sed -E 's/\\(["\\/])/\1/g' "$work/raw" >"$work/plain"
sed "s/'/''/g" "$work/plain" >"$work/yaml"
# Che chuỗi dài trước, để không che dở một chuỗi chứa chuỗi khác.
cat "$work/raw" "$work/plain" "$work/yaml" | awk 'length($0) >= 6 {print length($0) "\t" $0}' | sort -rn | uniq | cut -f2- >"$work/secrets"
while IFS= read -r value; do
  [[ -n "$value" ]] || continue
  printf 's/%s/********/g\n' "$(printf '%s' "$value" | sed -e 's/[]\/$*.^[]/\\&/g')"
done <"$work/secrets" >"$work/mask.sed"
if [[ -e "$work/locked" ]]; then
  # vector.yaml có secret của các đích. Không giải mã được state.json thì không biết phải che gì.
  rm -f "$out/vector.yaml"
  echo "CẢNH BÁO: không giải mã được state.json (mất khoá, hoặc chưa có image của app), nên file kết quả không có vector.yaml" >&2
fi
sed -i -f "$work/mask.sed" "$out"/* || { echo "Không che được secret nên không tạo file." >&2; exit 1; }

tar -czf "$name.tar.gz" -C "$work" "$name"
chown "${SUDO_UID:-0}:${SUDO_GID:-0}" "$name.tar.gz"
echo
echo "Đã gom kết quả và log vào $PWD/$name.tar.gz"
echo "Secret đã được che. File vẫn có thể chứa IP, username và nội dung log Sophos: hãy xem lại trước khi gửi cho người khác."
exit $failed
