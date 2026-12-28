"""Test kết nối từng loại đích. Tổng thời gian tối đa 5 giây."""
import asyncio
import ssl
import time

import boto3
import httpx
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

TIMEOUT = 5
TEST_EVENT = {"message": "sophos-log-collector connection test", "sophos_source": "test"}


def result(status: str, message: str) -> dict:
    """status: ok | rejected (cấu hình sai) | unreachable (mất mạng, timeout, 5xx)."""
    return {"status": status, "message": message}


async def test(dest) -> dict:
    try:
        return await asyncio.wait_for(TESTS[dest.type](dest.settings), TIMEOUT)
    except TimeoutError:
        return result("unreachable", f"Không phản hồi trong {TIMEOUT} giây")
    except (httpx.TransportError, OSError) as e:
        return result("unreachable", f"Không kết nối được: {e or type(e).__name__}")


def _http_result(r: httpx.Response) -> dict:
    if r.is_success:
        return result("ok", f"HTTP {r.status_code}")
    return result("unreachable" if r.status_code >= 500 else "rejected", f"HTTP {r.status_code}")


def s3_client(s, **config):
    auth = {}
    if s.auth_mode == "static":
        auth = {"aws_access_key_id": s.access_key_id, "aws_secret_access_key": s.secret_access_key}
    # Session riêng: client mặc định của boto3 không an toàn khi dùng từ nhiều thread.
    return boto3.session.Session().client("s3", region_name=s.region, **auth, config=Config(**config))


def _put_probe(s) -> dict:
    client = s3_client(s, connect_timeout=4, read_timeout=4, retries={"total_max_attempts": 1})
    key = "/".join(filter(None, [s.key_prefix, "_healthcheck/probe.txt"]))
    try:
        client.put_object(Bucket=s.bucket, Key=key, Body=b"ok")
    except ClientError as e:
        code = e.response["ResponseMetadata"].get("HTTPStatusCode", 0)
        return result(
            "unreachable" if code >= 500 or code == 429 else "rejected",
            f"S3 trả HTTP {code} ({e.response['Error'].get('Code')})",
        )
    except BotoCoreError as e:
        # Không có credential là lỗi cấu hình, còn lại là lỗi mạng.
        missing = type(e).__name__ in ("NoCredentialsError", "PartialCredentialsError")
        return result("rejected" if missing else "unreachable", str(e))
    return result("ok", f"Đã ghi s3://{s.bucket}/{key}")


async def _s3(s) -> dict:
    return await asyncio.to_thread(_put_probe, s)


async def _splunk(s) -> dict:
    event = {"event": TEST_EVENT, "time": time.time()}
    event |= {k: v for k, v in (("index", s.index), ("sourcetype", s.sourcetype)) if v}
    async with httpx.AsyncClient(verify=s.tls_verify, timeout=TIMEOUT) as client:
        return _http_result(await client.post(
            f"{s.endpoint}/services/collector/event", json=event, headers={"Authorization": f"Splunk {s.token}"}
        ))


async def _elastic(s) -> dict:
    headers = {"Authorization": f"ApiKey {s.api_key}"} if s.auth_mode == "api_key" else {}
    auth = (s.username, s.password) if s.auth_mode == "basic" else None
    async with httpx.AsyncClient(verify=s.tls_verify, timeout=TIMEOUT, auth=auth, headers=headers) as client:
        for endpoint in s.endpoints:
            r = _http_result(await client.get(f"{endpoint}/"))
            if r["status"] != "ok":
                return {**r, "message": f"{endpoint}: {r['message']}"}
    return r


async def _syslog(s) -> dict:
    loop = asyncio.get_running_loop()
    if s.mode == "udp":
        transport, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, remote_addr=(s.host, s.port)
        )
        transport.sendto(TEST_EVENT["message"].encode())
        transport.close()
        return result("ok", "Đã gửi. UDP không cho biết bên kia đã nhận hay chưa.")
    context = None
    if s.tls:
        context = ssl.create_default_context()
        if not s.tls_verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
    _, writer = await asyncio.open_connection(s.host, s.port, ssl=context)
    writer.close()
    return result("ok", "Kết nối TLS thành công" if s.tls else "Kết nối TCP thành công")


async def _http(s) -> dict:
    async with httpx.AsyncClient(verify=s.tls_verify, timeout=TIMEOUT, headers=s.headers) as client:
        return _http_result(await client.request(s.method, s.uri, json=TEST_EVENT))


TESTS = {"aws_s3": _s3, "splunk_hec": _splunk, "elasticsearch": _elastic, "syslog": _syslog, "http": _http}
