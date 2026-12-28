"""Đẩy bù lên S3 những giờ bị thiếu, lấy từ file Local đã đóng."""
import asyncio
import logging
import time
from datetime import datetime, timezone

from boto3.exceptions import Boto3Error
from botocore.exceptions import BotoCoreError, ClientError

import destinations
import retention

log = logging.getLogger("backfill")


class Backfill:
    """Mỗi lần chỉ một đích. key của object cố định theo file, nên đẩy lại thì ghi đè chứ không thêm bản nữa."""

    def __init__(self, history, root: str):
        self.history = history
        self.root = root
        self.on_sent = lambda dest_id, size, requests, failed: None
        self._sent = None
        self.status = {"dest": None, "running": False, "files": 0, "total": 0, "message": "", "ok": True}

    def plan(self, dest) -> tuple[list[tuple[dict, list[dict]]], int]:
        """(giờ thiếu, các file của giờ đó), và số giờ chưa đóng file."""
        now, files, ready, waiting = time.time(), retention.list_files(self.root), [], 0
        for gap in self.history.gaps(dest.id):
            at = datetime.fromtimestamp(gap["hour"], timezone.utc)
            found = [
                f for f in files
                if (f["stream"], f["day"], f["hour"]) == (gap["stream"], at.date(), f"{at.hour:02}")
                and (not dest.sources or f["source"] in dest.sources)
            ]
            open_ = now < gap["hour"] + 3600 or any(now - f["mtime"] < retention.ACTIVE_SECS for f in found)
            if open_:
                waiting += 1
            else:
                ready.append((gap, found))
        return ready, waiting

    async def run(self, dest) -> None:
        self.status = {"dest": dest.id, "running": True, "files": 0, "total": 0, "message": "", "ok": True}
        self._sent = {"bytes": [], "requests": [], "failed": []}  # boto3 gọi từ nhiều thread, append thì an toàn
        try:
            await asyncio.to_thread(self._run, dest)
        except (Boto3Error, BotoCoreError, ClientError, OSError) as e:
            self.status |= {"ok": False, "message": f"Đẩy bù dừng ở file {self.status['files'] + 1}: {e}"}
            log.warning("Đẩy bù %s lỗi: %s", dest.id, e)
        finally:
            self.on_sent(dest.id, *(sum(self._sent[k]) for k in ("bytes", "requests", "failed")))
            self.status["running"] = False

    def _run(self, dest) -> None:
        ready, waiting = self.plan(dest)
        self.status["total"] = sum(len(files) for _, files in ready)
        s, missing = dest.settings, 0
        client = destinations.s3_client(s, connect_timeout=10, read_timeout=60, retries={"total_max_attempts": 3})
        sent = self._sent
        client.meta.events.register("before-send.s3", lambda **_: sent["requests"].append(1))
        client.meta.events.register("response-received.s3", lambda response_dict=None, **_: sent["failed"].append(
            not response_dict or response_dict["status_code"] >= 300))
        for gap, files in ready:
            missing += not files
            for f in files:
                folder = f"{gap['stream']}-logs/source={f['source']}/" if f["source"] else f"{gap['stream']}-logs/"
                folder += f"type={f['type']}/" if f["type"] else ""
                key = f"{folder}year={f['day']:%Y}/month={f['day']:%m}/day={f['day']:%d}/backfill-{f['name']}"
                client.upload_file(f["path"], s.bucket, "/".join(filter(None, [s.key_prefix, key])))
                self.status["files"] += 1
                sent["bytes"].append(f["size"])
            self.history.clear_gap(dest.id, gap["stream"], gap["hour"], "backfilled" if files else "no_file")
        parts = [f"Đã đẩy {self.status['files']} file lên S3."]
        if missing:
            parts.append(f"{missing} giờ không còn file Local nào để đẩy.")
        if waiting:
            parts.append(f"{waiting} giờ chưa đóng file, hãy đẩy lại sau ít nhất 1 giờ.")
        self.status |= {"ok": not missing, "message": " ".join(parts)}
        log.info("Đẩy bù %s: %s", dest.id, self.status["message"])
