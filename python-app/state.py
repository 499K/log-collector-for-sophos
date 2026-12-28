"""state.json: schema, validation và ghi atomic. Mọi lần sửa đi qua Store.edit()."""
import asyncio
import ipaddress
import json
import os
import re
import unicodedata
from contextlib import asynccontextmanager
from typing import Annotated, Literal, Union
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator
from pydantic_core import PydanticCustomError

import vault

SCHEMA_VERSION = 5
MASK = "********"
MIN_DISK_BUFFER = 268435488  # Vector từ chối disk buffer nhỏ hơn giá trị này

Stream = Literal["firewall", "central"]


def _safe(value: str) -> str:
    """Chặn chuỗi mà Vector sẽ diễn giải: secret backend và ký tự điều khiển."""
    if "SECRET[" in value:
        raise ValueError("không được chứa SECRET[")
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise ValueError("không được chứa ký tự điều khiển")
    return value


def _literal(value: str) -> str:
    """Trường mà Vector coi là template. Vector 0.64 không có cách escape '%' dùng được."""
    if "%" in value or "{{" in value:
        raise ValueError("không được chứa % hoặc {{")
    return _safe(value)


def _url(value: str) -> str:
    if not _safe(value):
        return value
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("phải là URL http:// hoặc https://")
    if "@" in parts.netloc:
        raise ValueError("không đặt user:password trong URL")
    return value.rstrip("/")


def _shape(pattern: str, message: str) -> AfterValidator:
    """Kiểm tra dạng, cho phép để trống. Đích đang bật mà thiếu ô bắt buộc thì _Destination từ chối."""
    def check(value: str) -> str:
        if value and not re.fullmatch(pattern, value):
            raise ValueError(message)
        return value
    return AfterValidator(check)


def _ip(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        raise ValueError("phải là địa chỉ IPv4") from None


Safe = Annotated[str, AfterValidator(_safe)]
Literal_ = Annotated[str, AfterValidator(_literal)]
Url = Annotated[str, AfterValidator(_url)]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")]
RetentionKey = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,31}(/central_[a-z]+)?$")]
HeaderName = Annotated[str, Field(pattern=r"^[A-Za-z0-9!#$&'*+.^_`|~-]+$")]
UNKNOWN = "unknown"  # collector_source của log không rõ nguồn, và là thư mục của log đó
Ip = Annotated[str, AfterValidator(_ip)]
# "" là log không có device_id. Bảng chữ cái này cho phép ghép thẳng vào VRL.
DeviceId = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{0,64}$")]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


CentralType = Literal["events", "alerts", "detections", "audit", "cases"]
# Loại log Central -> sophos_source, cũng là tên thư mục Local và giá trị type= trên S3.
CENTRAL_TYPES = {
    "events": "central_event", "alerts": "central_alert", "detections": "central_detection",
    "audit": "central_audit", "cases": "central_case",
}
CENTRAL_UNKNOWN = "central_unknown"


class Window(Model):
    """Vị trí của API lọc theo thời gian: đã lấy tới đâu, và id đã lấy quanh mốc đó kèm thời điểm của nó."""
    since: int
    seen: dict[str, int] = {}


class Cursors(Model):
    events: str | None = None
    alerts: str | None = None
    detections: Window | None = None
    audit: Window | None = None
    cases: Window | None = None


class CentralSettings(Model):
    name: Safe = Field("", max_length=64)
    enabled: bool = True
    client_id: str = ""
    client_secret: str = ""
    poll_interval_sec: int = Field(60, ge=30, le=86400)
    from_date_offset_minutes: int = Field(720, ge=0, le=1430)
    log_types: list[CentralType] = Field(list(CENTRAL_TYPES), min_length=1)
    # Thang điểm của Sophos: 0.2 Low, 0.4 Medium, 0.6 High, 0.8 Critical. 0 là lấy hết.
    detection_min_severity: float = Field(0, ge=0, le=1)


class Central(CentralSettings):
    id: Slug
    tenant_id: str = ""
    data_region: str = ""
    cursors: Cursors = Cursors()
    last_success_at: float | None = None


def _pem(value: str) -> str:
    """Chỉ giữ lại certificate, để không vô tình lưu private key dán nhầm."""
    if not value.strip():
        return ""
    try:
        certs = x509.load_pem_x509_certificates(value.encode())
    except ValueError:
        raise ValueError("không phải certificate dạng PEM") from None
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


class FirewallSource(Model):
    id: Slug
    name: Safe = Field("", max_length=64)
    enabled: bool = True
    # Rỗng: nhận mọi IP. Chỉ còn từ cấu hình cũ, API không cho tạo mới.
    ips: list[Ip] = []
    # Rỗng: nhận mọi thiết bị từ các IP trên.
    device_ids: list[DeviceId] = []
    # Không có log lâu hơn số phút này thì cảnh báo. 0 là tắt.
    silent_minutes: int = Field(15, ge=0, le=10080)
    tls_only: bool = False
    # CA đã ký certificate của Firewall này, dùng khi tls_verify bật.
    ca_cert: Annotated[str, AfterValidator(_pem)] = ""


class Device(Model):
    ip: Ip
    device_id: DeviceId = ""


class Firewall(Model):
    sources: list[FirewallSource] = []
    denied: list[Device] = Field([], max_length=500)
    # Tăng mỗi lần sửa, để nhận ra người dùng đang lưu đè lên bản mới hơn.
    version: int = 0
    udp_enabled: bool = True
    tcp_enabled: bool = True
    tls_enabled: bool = True
    tls_verify: bool = False
    keep_raw_message: bool = True

    @model_validator(mode="after")
    def _sources(self):
        if self.tls_verify and not any(s.ca_cert for s in self.sources):
            raise ValueError("cần ít nhất một CA của Firewall trước khi bật kiểm tra certificate")
        owners = {}
        for s in self.sources:
            # device_id chỉ thuộc một Firewall. "" và danh sách rỗng chỉ được trùng khi khác IP.
            keys = [d for d in s.device_ids if d]
            if "" in s.device_ids:
                keys += [("không có Device ID", ip) for ip in s.ips or ["mọi IP"]]
            if not s.device_ids:
                keys += [("mọi thiết bị", ip) for ip in s.ips or ["mọi IP"]]
            for key in dict.fromkeys(keys):
                if owners.setdefault(key, s.id) != s.id:
                    what = f"Device ID {key}" if isinstance(key, str) else f"IP {key[1]} ({key[0]})"
                    raise ValueError(f"{what} đã thuộc Firewall {owners[key]}")
        return self


class Webhook(Model):
    enabled: bool = False
    url: Url = ""
    header_name: HeaderName | Literal[""] = ""
    header_value: Safe = ""
    tls_verify: bool = True
    heartbeat: bool = False
    report: Literal["off", "day", "week", "month"] = "off"

    @model_validator(mode="after")
    def _complete(self):
        if self.enabled and not self.url:
            raise ValueError("cần nhập URL trước khi bật webhook")
        return self


class LocalStorage(Model):
    enabled: bool = False
    retention_days: int = Field(14, ge=1, le=365)
    # Số ngày riêng, thay cho retention_days. Khoá là "<nguồn>" hoặc "<nguồn>/<loại log Central>".
    source_retention: dict[RetentionKey, Annotated[int, Field(ge=1, le=365)]] = {}
    streams: list[Stream] = Field(["firewall", "central"], min_length=1)
    warn_percent: int = Field(80, ge=1, le=99)
    emergency_purge_percent: int = Field(90, ge=2, le=99)
    purge_hour_utc: int = Field(1, ge=0, le=23)
    write_manifest: bool = False

    @model_validator(mode="after")
    def _thresholds(self):
        if self.warn_percent >= self.emergency_purge_percent:
            raise ValueError("warn_percent phải nhỏ hơn emergency_purge_percent")
        return self

    def days(self, source: str, kind: str = "") -> int:
        own = self.source_retention
        return own.get(f"{source}/{kind}") or own.get(source) or self.retention_days

    def stores(self, stream: str) -> bool:
        return self.enabled and stream in self.streams


class S3Settings(Model):
    bucket: Annotated[str, _shape(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", "chỉ gồm chữ thường, số, dấu chấm và gạch ngang, 3 đến 63 ký tự")] = ""
    region: Annotated[str, _shape(r"[a-z0-9-]+", "chỉ gồm chữ thường, số và gạch ngang")] = "ap-southeast-1"
    key_prefix: Annotated[Literal_, AfterValidator(lambda v: v.strip("/"))] = ""
    auth_mode: Literal["static", "iam_role"] = "static"
    access_key_id: Safe = ""
    secret_access_key: Safe = ""
    batch_max_bytes: int = Field(52428800, ge=1048576, le=104857600)
    batch_timeout_secs: int = Field(900, ge=1, le=3600)

    def required(self) -> list[str]:
        return ["bucket", "region", *(["access_key_id", "secret_access_key"] if self.auth_mode == "static" else [])]


class SplunkSettings(Model):
    endpoint: Url = ""
    token: Safe = ""
    index: Literal_ = ""
    sourcetype: Literal_ = ""
    tls_verify: bool = True

    def required(self) -> list[str]:
        return ["endpoint", "token"]


class ElasticSettings(Model):
    endpoints: Annotated[list[Url], AfterValidator(lambda urls: [u for u in urls if u])] = []
    auth_mode: Literal["none", "basic", "api_key"] = "none"
    username: Safe = ""
    password: Safe = ""
    api_key: Literal_ = ""
    index: Annotated[str, _shape(r"[a-z0-9]([a-z0-9._-]|%[Ymd])*", "chỉ gồm chữ thường, số, các dấu . _ - và %Y, %m, %d")] = "sophos-%Y.%m.%d"
    tls_verify: bool = True

    def required(self) -> list[str]:
        return ["endpoints", "index", *{"none": [], "basic": ["username", "password"], "api_key": ["api_key"]}[self.auth_mode]]


class SyslogSettings(Model):
    host: Annotated[str, _shape(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", "phải là tên máy hoặc địa chỉ IP, không kèm cổng")] = ""
    port: int = Field(514, ge=1, le=65535)
    mode: Literal["tcp", "udp"] = "tcp"
    tls: bool = False
    tls_verify: bool = True

    @model_validator(mode="after")
    def _tls(self):
        if self.tls and self.mode == "udp":
            raise ValueError("TLS chỉ dùng được với TCP")
        return self

    def required(self) -> list[str]:
        return ["host"]


class HttpSettings(Model):
    uri: Annotated[Url, AfterValidator(_literal)] = ""
    method: Literal["post", "put"] = "post"
    headers: dict[HeaderName, Literal_] = {}
    tls_verify: bool = True

    def required(self) -> list[str]:
        return ["uri"]


class BufferSize(Model):
    firewall: int = Field(MIN_DISK_BUFFER, ge=MIN_DISK_BUFFER)
    central: int = Field(MIN_DISK_BUFFER, ge=MIN_DISK_BUFFER)


class Buffer(Model):
    max_size_bytes: BufferSize = BufferSize()


class _Destination(Model):
    id: Slug
    name: Safe = Field("", max_length=64)
    enabled: bool = True
    role: Literal["primary", "secondary"] = "secondary"
    revision: int = 0
    streams: list[Stream] = Field(["firewall", "central"], min_length=1)
    # Rỗng: mọi nguồn thuộc các stream trên. Nguồn đã xoá vẫn được giữ, để danh sách không thành rỗng.
    sources: list[Slug] = []
    drop_message: bool = False
    buffer: Buffer = Buffer()

    @property
    def title(self) -> str:
        return self.name or self.id

    @property
    def missing(self) -> list[str]:
        """Các ô bắt buộc còn trống. Khác rỗng thì đích là bản nháp: lưu được khi tắt, không bật được."""
        return [key for key in self.settings.required() if not getattr(self.settings, key)]

    @model_validator(mode="after")
    def _draft(self):
        if self.missing:
            if self.enabled:
                raise PydanticCustomError("not_ready", "chưa đủ thông tin để bật", {"fields": self.missing})
            self.role = "secondary"  # bản nháp không được giữ chỗ của đích S3 chính
        return self

    @model_validator(mode="after")
    def _role(self):
        if self.role == "primary" and self.type != "aws_s3":
            raise ValueError("role primary chỉ dành cho aws_s3")
        return self

    @property
    def sink_name(self) -> str:
        """Tên sink khi chưa kèm stream và revision."""
        return "s3" if self.role == "primary" else f"dest_{self.id}"


class S3Destination(_Destination):
    type: Literal["aws_s3"]
    settings: S3Settings


class SplunkDestination(_Destination):
    type: Literal["splunk_hec"]
    settings: SplunkSettings


class ElasticDestination(_Destination):
    type: Literal["elasticsearch"]
    settings: ElasticSettings


class SyslogDestination(_Destination):
    type: Literal["syslog"]
    settings: SyslogSettings


class HttpDestination(_Destination):
    type: Literal["http"]
    settings: HttpSettings


Destination = Annotated[
    Union[S3Destination, SplunkDestination, ElasticDestination, SyslogDestination, HttpDestination],
    Field(discriminator="type"),
]


class User(Model):
    username: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,31}$")
    role: Literal["admin", "viewer"] = "viewer"
    password_hash: str = Field(pattern=r"^[0-9a-f]{32}\$[0-9a-f]{64}$")
    version: int = 0


class State(Model):
    schema_version: Literal[5] = SCHEMA_VERSION
    # Bộ đếm chung: xoá rồi tạo lại đích cũng không trùng ID sink với buffer cũ.
    last_revision: int = 0
    centrals: list[Central] = []
    firewall: Firewall = Firewall()
    local_storage: LocalStorage = LocalStorage()
    destinations: list[Destination] = []
    webhook: Webhook = Webhook()
    users: list[User] = []

    @model_validator(mode="after")
    def _unique(self):
        sources = [s.id for s in [*self.firewall.sources, *self.centrals]]
        if len(sources) != len(set(sources)):
            raise ValueError("tên nguồn bị trùng")
        if UNKNOWN in sources:
            raise ValueError(f"không đặt tên nguồn là {UNKNOWN}")
        names = [u.username for u in self.users]
        if len(names) != len(set(names)):
            raise ValueError("tên đăng nhập bị trùng")
        if self.users and not any(u.role == "admin" for u in self.users):
            raise ValueError("cần giữ lại ít nhất một Admin")
        clients = [c.client_id for c in self.centrals]
        if len(clients) != len(set(clients)):
            raise ValueError("Client ID này đã có ở một nguồn Central khác, thêm nữa sẽ trùng log")
        ids = [d.id for d in self.destinations]
        if len(ids) != len(set(ids)):
            raise ValueError("id đích bị trùng")
        if sum(d.role == "primary" for d in self.destinations) > 1:
            raise ValueError("chỉ được có 1 đích S3 role primary")
        return self


SECRET_FIELDS = {"secret_access_key", "access_key_id", "token", "password", "api_key", "client_secret", "url", "header_value"}


def mask(fields: dict) -> dict:
    """Bản sao để trả về UI: che secret và kèm cờ is_set."""
    out, is_set = dict(fields), {}
    for key in SECRET_FIELDS & out.keys():
        is_set[key] = bool(out[key])
        out[key] = MASK if out[key] else ""
    if "headers" in out:
        out["headers"] = {name: MASK for name in out["headers"]}
    return {**out, "is_set": is_set}


def unmask(new: dict, old: dict) -> dict:
    """UI gửi lại ******** nghĩa là giữ giá trị cũ."""
    out = {k: v for k, v in new.items() if k != "is_set"}
    for key in SECRET_FIELDS & out.keys():
        if out[key] == MASK:
            out[key] = old.get(key, "")
    if isinstance(out.get("headers"), dict):
        previous = old.get("headers", {})
        out["headers"] = {
            name: previous.get(name, "") if value == MASK else value
            for name, value in out["headers"].items()
        }
    return out


def make_id(name: str, taken: set[str]) -> str:
    """ID cố định sinh từ tên đầu tiên, vì ID nằm trong tên sink và buffer của Vector."""
    plain = unicodedata.normalize("NFD", name.lower().replace("đ", "d"))
    base = re.sub(r"[^a-z0-9]+", "-", "".join(c for c in plain if not unicodedata.combining(c))).strip("-")[:32].strip("-") or "dich"
    found, n = base, 2
    while found in taken:
        found, n = f"{base[:28]}-{n}", n + 1
    return found


def write_atomic(path: str, text: str) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def migrate(data: dict) -> dict:
    """v1 chỉ có một khối central. v2 nhận diện Firewall chỉ bằng một IP."""
    if data.get("schema_version") == 1:
        central = data.pop("central", {})
        data["centrals"] = [{"id": "central", **central}] if central.get("client_id") else []
        data["schema_version"] = 2
    if data.get("schema_version") == 2:
        for s in data.get("firewall", {}).get("sources", []):
            ip = s.pop("ip", "")
            s["ips"] = [ip] if ip else []
        for d in data.get("destinations", []):
            s = d["settings"]
            if d["type"] == "aws_s3" and (s.get("batch_max_bytes"), s.get("batch_timeout_secs")) == (10485760, 300):
                s.update(batch_max_bytes=52428800, batch_timeout_secs=900)
        data["schema_version"] = 3
    if data.get("schema_version") == 3:
        data["schema_version"] = 4  # nội dung không đổi, chỉ khác là file trên đĩa có secret đã mã hoá
    if data.get("schema_version") == 4:
        data["schema_version"] = 5  # chỉ thêm name của đích và cho phép đích nháp, nên không phải đổi dữ liệu cũ
    return data


class Store:
    def __init__(self, path: str, key: bytes):
        self.path = path
        self.key = key
        self.lock = asyncio.Lock()
        self.guard = lambda old, new: None  # ném lỗi để từ chối thay đổi trước khi ghi đĩa
        self.state = State()
        if os.path.exists(path):
            # File hỏng, khác schema hoặc sai khoá: dừng app, không ghi đè cấu hình của người dùng.
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            plain = data.get("schema_version", 0) < 4
            self.state = State.model_validate(migrate(data if plain else vault.unseal(data, SECRET_FIELDS, key)))
            if plain:
                self.write(path, self.state)

    def write(self, path: str, state: State) -> None:
        write_atomic(path, json.dumps(vault.seal(state.model_dump(), SECRET_FIELDS, self.key), indent=2, ensure_ascii=False))

    @asynccontextmanager
    async def edit(self):
        """Giữ lock, sửa trên bản sao, validate, ghi đĩa rồi mới thay state trong RAM."""
        async with self.lock:
            draft = self.state.model_copy(deep=True)
            yield draft
            checked = State.model_validate(draft.model_dump())
            self.guard(self.state, checked)
            self.write(self.path, checked)
            self.state = checked
