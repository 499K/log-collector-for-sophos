#!/usr/bin/env bash
# Vá bảo mật cho container web-collector: gói Alpine hoặc Debian, Python và thư viện. Không đụng tới Vector, nên log Firewall không bị gián đoạn.
#   sudo ./security_patch.sh                  menu
#   sudo ./security_patch.sh --patch          quét, build, test, thay app, theo dõi, quét lại. Lỗi thì tự quay về bản cũ
#   sudo ./security_patch.sh --scan           chỉ quét
#   sudo ./security_patch.sh --rollback [bản] [--with-snapshot]
set -uo pipefail
cd "$(dirname "$(realpath "${BASH_SOURCE[0]}")")" || exit 1

TRIVY=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
NUCLEI=projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
MIN_AGE_DAYS=7 # thư viện mới phát hành chưa đủ số ngày này thì chưa dùng, trừ khi nó vá CVE HIGH hoặc CRITICAL
WATCH_SECS=120
KEEP=3
LIMIT=(--cpus 1 --memory 1g --security-opt no-new-privileges)

say() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { say "LỖI: $*"; reason="$*"; exit 1; }
version_of() { sed -n 's/^VERSION = "\(.*\)"/\1/p' "$@"; }

[[ $EUID -eq 0 ]] || { echo "Cần quyền root: sudo ./security_patch.sh" >&2; exit 1; }
mode="${1:-}"
if [[ -z "$mode" && -t 0 ]]; then
  printf '1) Vá bảo mật\n2) Chỉ quét\n3) Quay về bản cũ\n'
  read -rp "Chọn: " answer
  case "$answer" in 1) mode=--patch ;; 2) mode=--scan ;; 3) mode=--rollback ;; esac
fi
[[ "$mode" =~ ^--(patch|scan|rollback)$ ]] || { sed -n '3,6s/^# *//p' "$0"; exit 2; }

# Chỉ dùng cấu hình của thư mục này: biến còn sót trong shell có thể trỏ sang bản cài khác trên cùng máy.
while IFS= read -r name; do unset "$name"; done < <(compgen -e | grep '^COMPOSE_')
unset BASE_OS
base_os="$(sed -n 's/^BASE_OS=//p' .env 2>/dev/null | tail -n 1)"
case "${base_os:-alpine}" in
  alpine) python_image=python:3.14-alpine3.25 ;;
  debian) python_image=python:3.14-slim-trixie ;;
  *) echo "BASE_OS trong .env chỉ nhận alpine hoặc debian, không phải: $base_os" >&2; exit 1 ;;
esac
umask 077
mkdir -p security-reports security-snapshots
exec 9>security-reports/.lock
flock -n 9 || { echo "Một lần chạy khác chưa xong" >&2; exit 1; }

project="$(docker compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)"
app="$(docker compose ps -aq web-collector 2>/dev/null | head -n 1)"
[[ -n "$project" && -n "$app" ]] || { echo "Chưa có container web-collector ở $PWD. Chạy docker compose up -d --build trước" >&2; exit 1; }
owner="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$app")"
[[ "$owner" == "$PWD" ]] || { echo "Container của project $project thuộc $owner, không phải $PWD. Dừng để không đụng tới bản cài khác" >&2; exit 1; }
repo="$project-web-collector"
app="$project-web-collector-1"

id="$(date -u +%Y%m%d-%H%M%S)"
out="$PWD/security-reports/$id"
tmp="$(mktemp -d "$PWD/security-reports/.tmp-XXXXXX")"
mkdir "$out"
# Mất SSH thì terminal biến mất: tee vẫn phải ghi run.log, và script không được chết vì không in ra được.
trap '' PIPE
exec > >(trap '' HUP INT TERM; exec tee -p -a "$out/run.log") 2>&1
exec 8>&1
child="" switched="" data_changed="" result="lỗi, app cũ vẫn chạy" reason="" new_tools=()
for image in "$TRIVY" "$NUCLEI"; do docker image inspect "$image" >/dev/null 2>&1 || new_tools+=("$image"); done

# Chạy nền rồi wait, để tín hiệu dừng có tác dụng ngay thay vì đợi lệnh dài chạy xong.
run() {
  "$@" 9>&- &
  child=$!
  local code=0
  wait "$child" || code=$?
  child=""
  return $code
}
trap 'reason="bị dừng giữa chừng"; [[ -z "$child" ]] || kill "$child" 2>/dev/null; exit 130' HUP INT TERM

python_in() { docker run --rm -i --network none --user 0 --cap-drop ALL "${LIMIT[@]}" -v "$out:/out" "$@" python -I -; }

finish() {
  local code=$?
  trap '' HUP INT TERM
  trap - EXIT
  exec >&8 2>&1 # bị ngắt giữa một lệnh có >/dev/null thì phần dưới vẫn phải in ra được
  if [[ -n "$switched" ]]; then
    say "Quay về app cũ"
    if [[ -n "$data_changed" ]]; then
      docker compose stop web-collector
      find app-data -mindepth 1 -delete
      cp -a "security-snapshots/$id/app-data/." app-data/
    fi
    if swap "$repo:before-$id" && healthy_within 60; then result="lỗi, đã tự quay về app cũ"; else result="LỖI, và app cũ cũng không chạy. Xem docker compose logs web-collector"; fi
    [[ $code -ne 0 ]] || code=1
  fi
  say "Kết quả: $result${reason:+ ($reason)}"
  write_report || say "Không viết được báo cáo tóm tắt, xem các file trong $out"
  printf '| %s | %s | %s |\n' "$id" "${mode#--}" "$result${reason:+: $reason}. $(cat "$tmp/line" 2>/dev/null)" >>security-reports/history.md
  docker rmi "$repo:candidate-$id" "$repo:test-$id" "$repo:tools-$id" >/dev/null 2>&1
  # Chỉ xoá công cụ mà lần chạy này tải về.
  docker rmi "${new_tools[@]}" >/dev/null 2>&1
  rm -rf "${tmp:?}"
  say "Báo cáo: $out/summary.md"
  exit $code
}

# ---------- App ----------

healthy() {
  timeout 15 docker exec "$app" python -c "import ssl,urllib.request as u;u.urlopen('https://localhost:8443/healthz',timeout=5,context=ssl._create_unverified_context())" >/dev/null 2>&1
}

# App vừa thay phải chạy một mạch, không tự khởi động lại lần nào.
steady() { [[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$app" 2>/dev/null)" == "true 0" ]] && healthy; }

healthy_within() {
  local end=$((SECONDS + $1))
  while ((SECONDS < end)); do steady && return 0; sleep 3; done
  return 1
}

# Đổi image của riêng web-collector. --no-deps để Compose không đụng tới Vector.
swap() {
  docker tag "$1" "$repo:latest" && docker compose up -d --no-deps --no-build --force-recreate web-collector
}

watch_app() {
  healthy_within 60 || return 1
  local end=$((SECONDS + WATCH_SECS)) failed=0
  while ((SECONDS < end)); do
    if steady; then failed=0; else failed=$((failed + 1)); fi
    ((failed < 3)) || return 1
    sleep 5
  done
}

schema_of() { docker run --rm --network none "$1" python -c "import state; print(state.SCHEMA_VERSION)"; }
prune_old() {
  docker images --format '{{.Tag}}' "$repo" | grep '^before-' | sort -r | tail -n +$((KEEP + 1)) | while IFS= read -r tag; do
    docker rmi "$repo:$tag" >/dev/null
    rm -rf "security-snapshots/${tag#before-}"
  done
}

# ---------- Quét ----------

get_tools() {
  say "Tải Trivy, Nuclei và dữ liệu mới"
  mkdir -p "$tmp/trivy" "$tmp/nuclei"
  run docker pull -q "$TRIVY" && run docker pull -q "$NUCLEI" || return 1
  run docker run --rm "${LIMIT[@]}" -v "$tmp/trivy:/cache" "$TRIVY" --cache-dir /cache image --download-db-only --no-progress || return 1
  run docker run --rm "${LIMIT[@]}" -v "$tmp/nuclei:/root" "$NUCLEI" -update-templates -silent -no-color
  [[ -d "$tmp/nuclei/nuclei-templates" ]]
}

trivy() { run docker run --rm --network none "${LIMIT[@]}" -v "$tmp/trivy:/cache" -v "$tmp:/work" "$TRIVY" --cache-dir /cache --quiet "$@"; }

# Quét image qua file, nên không phải đưa Docker socket cho Trivy.
scan_image() {
  mkdir -p "$out/$2"
  run docker save "$1" -o "$tmp/image.tar" &&
    trivy image --input /work/image.tar --skip-db-update --offline-scan --scanners vuln --list-all-pkgs --format json --output /work/trivy.json &&
    trivy convert --format cyclonedx --output /work/sbom.json /work/trivy.json &&
    mv "$tmp/trivy.json" "$out/$2/trivy.json" && mv "$tmp/sbom.json" "$out/$2/sbom.cdx.json"
  local code=$?
  rm -f "$tmp/image.tar"
  return $code
}

nuclei() {
  local stage="$1"
  shift
  run timeout 600 docker run --rm --network "${project}_default" "${LIMIT[@]}" -v "$tmp/nuclei:/root" -v "$out/$stage:/out" "$NUCLEI" "$@" \
    -exclude-tags dos,fuzz,fuzzing,brute-force,bruteforce,default-login,intrusive,oast -no-interactsh -disable-update-check \
    -rate-limit 60 -concurrency 10 -timeout 5 -retries 0 -omit-raw -jsonl -silent -no-color >/dev/null
}

# Chỉ quét cổng 8443 và 6514 của bản cài này, từ trong mạng của nó. Không dùng template gây tải, dò mật khẩu hay thay đổi dữ liệu.
# Vector chỉ nhận log, không trả lời gì, nên cổng 6514 chỉ thử template TLS: template khác phải chờ hết giờ ở từng request.
# Không quét 514: cổng này không có TLS, mỗi mẩu bắt tay thành một dòng log và UI báo nhầm có Firewall chưa được phép.
scan_ports() {
  nuclei "$1" -target https://web-collector:8443 -type http,ssl -tags ssl,tls,misconfig,exposure,tech -output /out/nuclei-ui.jsonl
  local code=$?
  nuclei "$1" -target vector:6514 -type ssl -output /out/nuclei-syslog.jsonl || code=$?
  cat "$out/$1"/nuclei-*.jsonl >"$out/$1/nuclei.jsonl" 2>/dev/null
  rm -f "$out/$1"/nuclei-*.jsonl
  return $code
}

write_report() {
  # Không có gì chạy từ dữ liệu quét: chỉ đọc JSON rồi viết Markdown.
  python_in -e RESULT="$result${reason:+ ($reason)}" -e ID="$id" -e MODE="${mode#--}" "$repo:latest" <<'PY' >"$tmp/line"
import json, os
from pathlib import Path

def load(stage):
    root, cves, packages, findings = Path("/out", stage), {}, {}, []
    if not (root / "trivy.json").exists():
        return None
    for result in json.loads((root / "trivy.json").read_text()).get("Results") or []:
        packages |= {p["Name"]: p["Version"] for p in result.get("Packages") or [] if p.get("Version")}
        for v in result.get("Vulnerabilities") or []:
            cves[v["VulnerabilityID"], v["PkgName"]] = (v["Severity"], v["InstalledVersion"], v.get("FixedVersion", ""))
    if (root / "nuclei.jsonl").exists():
        findings = [json.loads(line) for line in (root / "nuclei.jsonl").read_text().splitlines() if line.strip()]
    return cves, packages, findings

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
cell = lambda text: str(text).replace("|", "/").replace("\n", " ")

def table(cves):
    rows = sorted(cves.items(), key=lambda x: (ORDER.index(x[1][0]), x[0]))
    return ["| CVE | Mức | Gói | Đang có | Bản vá |", "|---|---|---|---|---|"] + [
        f"| {cell(k[0])} | {s} | {cell(k[1])} | {cell(have)} | {cell(fix) or 'chưa có'} |" for k, (s, have, fix) in rows] if rows else ["Không có."]

def count(cves):
    return ", ".join(f"{sum(v[0] == s for v in cves.values())} {s}" for s in ORDER[:4]) + f", trong đó {sum(bool(v[2]) for v in cves.values())} đã có bản vá"

before, after = load("before"), load("after")
lines = [f"# Báo cáo {os.environ['ID']}", "", f"- Việc: {os.environ['MODE']}", f"- Kết quả: {os.environ['RESULT']}"]
short = ""
if before:
    lines.append(f"- CVE trước: {count(before[0])}")
    short = f"CVE: {count(before[0])}"
if after:
    lines.append(f"- CVE sau: {count(after[0])}")
    short += f" → {count(after[0])}"
    old, new = before[0], after[0]
    changed = sorted(n for n in before[1].keys() | after[1].keys() if before[1].get(n) != after[1].get(n))
    for title, rows in (("Đã vá", {k: v for k, v in old.items() if k not in new}), ("Còn lại", {k: v for k, v in new.items() if k in old}), ("Mới xuất hiện", {k: v for k, v in new.items() if k not in old})):
        lines += ["", f"## {title}: {len(rows)}", "", *table(rows)]
    lines += ["", f"## Thành phần thay đổi: {len(changed)}", "", "| Gói | Trước | Sau |", "|---|---|---|"]
    lines += [f"| {cell(n)} | {before[1].get(n, 'không có')} | {after[1].get(n, 'đã bỏ')} |" for n in changed]
elif before:
    lines += ["", f"## CVE: {len(before[0])}", "", *table(before[0])]
for name, data in (("trước", before), ("sau", after)):
    if data:
        lines += ["", f"## Nuclei {name}: {len(data[2])} mục", ""]
        lines += sorted({f"- {f['info'].get('severity', '')}: {cell(f['info'].get('name', ''))} ({cell(f.get('template-id', ''))}, {cell(f.get('matched-at', ''))})" for f in data[2]})
Path("/out/summary.md").write_text("\n".join(lines) + "\n")
print(short)
PY
}

# ---------- Ba việc ----------

# Viết requirements.in với khoảng phiên bản an toàn: giữ số đầu, hoặc hai số đầu khi thư viện còn ở 0.x. In ra tuỳ chọn thêm cho uv.
# Bản đang ghim mà chưa đủ MIN_AGE_DAYS thì giữ nguyên bản đó. Các tên truyền vào là gói cần bản vá gấp.
version_ranges() {
  docker run --rm -i "${LIMIT[@]}" -v "$PWD/python-app:/src:ro" -v "$tmp/context:/work" "$repo:tools-$id" python -I - "$since" "$@" <<'PY'
import datetime, json, re, sys, urllib.request
since, urgent = datetime.datetime.fromisoformat(sys.argv[1]), {n.lower() for n in sys.argv[2:]}
now, free = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), set(urgent)
for name in ("requirements.in", "requirements-dev.in"):
    lines = []
    for line in open(f"/src/{name}").read().splitlines():
        if m := re.fullmatch(r"([A-Za-z0-9_.-]+)==((\d+)\.(\d+)[0-9.]*)", line):
            package, version, major, minor = m.groups()
            with urllib.request.urlopen(f"https://pypi.org/pypi/{package}/{version}/json", timeout=30) as r:
                uploaded = datetime.datetime.fromisoformat(json.load(r)["urls"][0]["upload_time_iso_8601"])
            if uploaded > since and package.lower() not in urgent:
                free.add(package.lower())
            elif name == "requirements.in":
                line = f"{package}>={version},<" + (f"0.{int(minor) + 1}" if major == "0" else str(int(major) + 1))
        lines.append(line)
    open(f"/work/{name}", "w").write("\n".join(lines) + "\n")
for package in sorted(free):
    print(f"--exclude-newer-package\n{package}={now}")
PY
}

lock_libraries() {
  local options
  options="$(version_ranges "$@")" || return 1
  mapfile -t options <<<"$options"
  [[ -n "${options[0]}" ]] || options=()
  run docker run --rm "${LIMIT[@]}" -v "$tmp/context:/work" -w /work "$repo:tools-$id" sh -c '
    rm -f requirements.txt requirements-dev.txt
    uv pip compile -q --no-cache --universal --python-version 3.14 --generate-hashes "$@" requirements.in -o requirements.txt &&
    uv pip compile -q --no-cache --universal --python-version 3.14 --generate-hashes "$@" -c requirements.txt requirements-dev.in -o requirements-dev.txt' \
    sh --exclude-newer "$since" "${options[@]}"
}

newer_libraries() {
  local names
  since="$(date -u -d "-$MIN_AGE_DAYS days" +%Y-%m-%dT%H:%M:%SZ)"
  run docker build -q --cgroup-parent "$slice" --target tools --build-arg "PYTHON_IMAGE=$1" -t "$repo:tools-$id" "$tmp/context" || return 1
  lock_libraries || return 1
  # CVE nặng đã có bản vá nhưng bản đó chưa đủ ngày: cho riêng gói đó dùng bản mới nhất.
  mkdir "$tmp/lock" && cp "$tmp/context/requirements.txt" "$tmp/lock/"
  trivy fs --skip-db-update --offline-scan --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format json --output /work/lock.json /work/lock || return 1
  names="$(grep -oE '"PkgName": *"[A-Za-z0-9_.-]+"' "$tmp/lock.json" | sed -E 's/.*"([^"]+)"$/\1/' | sort -u)"
  [[ -n "$names" ]] || return 0
  say "Dùng bản mới hơn $MIN_AGE_DAYS ngày để vá CVE nặng: $(tr '\n' ' ' <<<"$names")"
  # shellcheck disable=SC2086
  lock_libraries $names
}

patch() {
  local running source base
  running="$(docker exec "$app" cat /app/logs.py 2>/dev/null | version_of)"
  source="$(version_of python-app/logs.py)"
  [[ "$running" == "$source" ]] || die "app đang chạy bản ${running:-không rõ}, mã nguồn ở đây là $source. Nâng cấp bằng docker compose up -d --build trước, rồi mới vá"
  healthy || die "app đang chạy không khoẻ, nên không vá"
  for dir in "$PWD" "$(docker info -f '{{.DockerRootDir}}')"; do
    (($(df -Pk "$dir" | awk 'NR==2 {print $4}') > 4 * 1024 * 1024)) || die "$dir còn dưới 4 GB trống"
  done
  slice="slcpatch.slice"
  systemctl set-property --runtime "$slice" CPUQuota=100% 2>/dev/null

  get_tools || die "không tải được công cụ hoặc dữ liệu quét"
  say "Quét app đang chạy"
  scan_image "$(docker inspect -f '{{.Image}}' "$app")" before || die "Trivy không quét được"
  scan_ports before || say "CẢNH BÁO: Nuclei không quét xong"

  say "Chọn Python và thư viện mới"
  run docker pull -q "$python_image" || die "không tải được image Python"
  base="$(docker inspect -f '{{index .RepoDigests 0}}' "$python_image")"
  mkdir "$tmp/context" && cp -a python-app/. "$tmp/context/"
  newer_libraries "$base" || die "không chọn được bộ thư viện mới"
  cp "$tmp/context/requirements.txt" "$out/requirements.txt"

  say "Build app mới, app cũ vẫn chạy"
  for target in runtime:candidate test:test; do
    run docker build -q --cgroup-parent "$slice" --target "${target%:*}" --build-arg "PYTHON_IMAGE=$base" --build-arg "PATCH_DATE=$id" \
      -t "$repo:${target#*:}-$id" "$tmp/context" || die "build lỗi"
  done
  say "Chạy unit test trong image mới"
  # Không có mạng thì Alpine vẫn đợi DNS hết giờ, 10 giây mỗi tên, nên rút ngắn.
  run docker run --rm --network none --dns-opt timeout:1 --dns-opt attempts:1 "${LIMIT[@]}" --tmpfs /tmp -v "$PWD/python-app:/src/python-app:ro" -v "$PWD/setup.sh:/src/setup.sh:ro" "$repo:test-$id" || die "unit test không đạt"

  say "Thay app. UI dừng vài giây, Vector vẫn nhận log"
  docker tag "$(docker inspect -f '{{.Image}}' "$app")" "$repo:before-$id" || die "không giữ được image cũ"
  switched=1
  run docker compose stop web-collector || die "không dừng được app cũ"
  mkdir "security-snapshots/$id" && cp -a app-data "security-snapshots/$id/" || die "không lưu được app-data"
  swap "$repo:candidate-$id" || die "không khởi động được app mới"
  say "Theo dõi app mới trong $WATCH_SECS giây"
  watch_app || { docker logs --tail 40 "$app" 2>&1 | grep -v '^INFO: '; die "app mới không khoẻ"; }
  switched=""
  result="đã vá"

  say "Quét app mới bằng cùng dữ liệu"
  scan_image "$(docker inspect -f '{{.Image}}' "$app")" after || say "CẢNH BÁO: Trivy không quét được app mới"
  scan_ports after || say "CẢNH BÁO: Nuclei không quét xong"
  prune_old
}

scan() {
  get_tools || die "không tải được công cụ hoặc dữ liệu quét"
  scan_image "$(docker inspect -f '{{.Image}}' "$app")" before || die "Trivy không quét được"
  scan_ports before || say "CẢNH BÁO: Nuclei không quét xong"
  result="đã quét"
}

rollback() {
  local tags tag="${1:-}" snapshot="" old now
  [[ "$tag" != --with-snapshot ]] || { tag="" snapshot=1; }
  [[ "${2:-}" != --with-snapshot ]] || snapshot=1
  tags="$(docker images --format '{{.Tag}}' "$repo" | grep '^before-' | sort -r)"
  [[ -n "$tags" ]] || die "chưa có bản cũ nào"
  say "Các bản cũ, mới nhất ở trên:"
  sed 's/^before-/  /' <<<"$tags"
  [[ -n "$tag" || ! -t 0 ]] || read -rp "Quay về bản nào [$(head -n 1 <<<"$tags" | sed 's/^before-//')]: " tag
  tag="before-${tag:-$(head -n 1 <<<"$tags" | sed 's/^before-//')}"
  grep -qxF "$tag" <<<"$tags" || die "không có bản ${tag#before-}"

  old="$(schema_of "$repo:$tag")" || die "không đọc được bản cũ"
  now="$(sed -n 's/^  "schema_version": \([0-9]*\),*$/\1/p' app-data/state.json 2>/dev/null)"
  if ((${now:-0} > old)) && [[ -z "$snapshot" ]]; then
    say "Bản cũ không đọc được dữ liệu hiện tại. Phải dùng bản lưu app-data lúc vá: mất mọi thay đổi cấu hình, tài khoản và số liệu từ lúc đó."
    say "Central kéo lại từ vị trí cũ nên có thể trùng log. Bản lưu có từ trước khi có mã hoá thì chứa secret dạng đọc được."
    [[ ! -t 0 ]] || { read -rp "Dùng bản lưu? [y/N]: " answer; [[ "$answer" != [Yy] ]] || snapshot=1; }
    [[ -n "$snapshot" ]] || die "cần thêm --with-snapshot"
  fi
  [[ -z "$snapshot" || -d "security-snapshots/${tag#before-}/app-data" ]] || die "không còn bản lưu app-data của bản này"

  docker tag "$(docker inspect -f '{{.Image}}' "$app")" "$repo:before-$id" || die "không giữ được image hiện tại"
  switched=1
  run docker compose stop web-collector || die "không dừng được app"
  mkdir "security-snapshots/$id" && cp -a app-data "security-snapshots/$id/" || die "không lưu được app-data"
  if [[ -n "$snapshot" ]]; then
    # Giữ nguyên thư mục app-data vì container đang mount nó.
    data_changed=1
    find app-data -mindepth 1 -delete && cp -a "security-snapshots/${tag#before-}/app-data/." app-data/ || die "không trả lại được app-data"
  fi
  swap "$repo:$tag" && healthy_within 60 || die "bản cũ không chạy được"
  switched=""
  result="đã quay về ${tag#before-}"
  prune_old
}

trap finish EXIT
[[ -s security-reports/history.md ]] || printf '| Lần chạy (UTC) | Việc | Kết quả |\n|---|---|---|\n' >security-reports/history.md
"${mode#--}" "${@:2}"
