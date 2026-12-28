import asyncio
import os
import random
import time
from collections import namedtuple
from datetime import timedelta

import pytest

import retention
from retention import RetentionWorker, utcnow
from state import Store

Usage = namedtuple("Usage", "total used free")


@pytest.fixture
def worker(tmp_path):
    for s in ("firewall", "central"):
        (tmp_path / s).mkdir()
    store = Store(str(tmp_path / "state.json"), b"k" * 32)
    store.state.local_storage.enabled = True
    return RetentionWorker(store, str(tmp_path))


def add(worker, stream, days_ago, hour="00", age=7200, size=10):
    day = (utcnow() - timedelta(days=days_ago)).date()
    path = os.path.join(worker.root, stream, f"{stream.split('/')[0]}-{day}-{hour}.json.gz")
    with open(path, "wb") as f:
        f.write(b"x" * size)
    os.utime(path, (time.time() - age,) * 2)
    return os.path.basename(path)


def names(worker):
    return {f["name"] for f in retention.list_files(worker.root)}


def test_expired_only(worker):
    old = add(worker, "firewall", 15)
    kept = {add(worker, "firewall", 14), add(worker, "central", 0)}
    extra = os.path.join(worker.root, "firewall", "notes-2020-01-01-00.json.gz")
    open(extra, "w").close()
    link = os.path.join(worker.root, "firewall", "firewall-2020-01-01-00.json.gz")
    os.symlink(extra, link)
    removed = asyncio.run(worker.run())
    assert [r["name"] for r in removed] == [old]
    assert names(worker) == kept
    assert os.path.exists(extra) and os.path.islink(link)
    assert worker.history[0]["reason"] == "retention"


def test_each_source_has_its_own_folder_and_days(worker):
    os.makedirs(os.path.join(worker.root, "firewall", "hn"))
    worker.store.state.local_storage.source_retention = {"hn": 30}
    legacy = add(worker, "firewall", 20)
    kept = add(worker, "firewall/hn", 20)
    add(worker, "firewall/hn", 31)
    removed = asyncio.run(worker.run())
    assert sorted((r["source"], r["name"]) for r in removed)[0] == ("", legacy) and len(removed) == 2
    (row,) = worker.stats()["sources"]
    assert (row["source"], row["days"], row["size"]) == ("hn", 1, 10) and names(worker) == {kept}


def test_longer_retention_removes_nothing(worker):
    worker.store.state.local_storage.retention_days = 30
    kept = add(worker, "firewall", 20)
    assert asyncio.run(worker.run()) == []
    assert names(worker) == {kept}


def test_emergency_removes_oldest_until_below_limit(worker, monkeypatch):
    oldest = add(worker, "central", 3)
    second = add(worker, "firewall", 2)
    kept = {add(worker, "firewall", 1)}

    def usage(_):
        return Usage(100, 88 + len(names(worker)), 100 - 88 - len(names(worker)))
    monkeypatch.setattr(retention.shutil, "disk_usage", usage)
    removed = asyncio.run(worker.run())
    assert [r["name"] for r in removed] == [oldest, second]
    assert names(worker) == kept and not worker.disk_full


def test_emergency_spares_today_and_open_files(worker, monkeypatch):
    kept = {add(worker, "firewall", 0), add(worker, "firewall", 1, hour="23", age=60)}
    monkeypatch.setattr(retention.shutil, "disk_usage", lambda _: Usage(100, 95, 5))
    assert asyncio.run(worker.run()) == []
    assert names(worker) == kept and worker.disk_full


def test_manifest_once_and_expires(worker):
    name = add(worker, "firewall", 1)
    day = (utcnow() - timedelta(days=1)).date()
    worker._write_manifest(day)
    worker._write_manifest(day)
    path = os.path.join(worker.root, "firewall", f"manifest-{day:%Y-%m}.txt")
    assert open(path).read().count(name) == 1
    cfg = worker.store.state.local_storage
    worker._purge_expired(cfg, utcnow() + timedelta(days=13))
    assert os.path.exists(path)
    worker._purge_expired(cfg, utcnow() + timedelta(days=14))
    assert not os.path.exists(path)


def test_stats(worker):
    add(worker, "firewall", 2, size=100)
    add(worker, "central", 1, size=300)
    s = worker.stats()
    assert s["streams"] == {"firewall": 100, "central": 300}
    assert s["bytes_per_day"] == 200 and s["days_stored"] == 2


def test_central_types_have_their_own_days_and_old_files_still_expire(worker):
    for kind in ("central_audit", "central_event"):
        os.makedirs(os.path.join(worker.root, "central", "hq", kind))
        for days in (5, 20, 40):
            path = os.path.join(worker.root, "central", "hq", kind, f"central-{(utcnow() - timedelta(days=days)).date()}-00.json.gz")
            with open(path, "wb") as f:
                f.write(b"x")
    add(worker, "central/hq", 20)
    add(worker, "central/hq", 40)
    worker.store.state.local_storage.source_retention = {"hq": 30, "hq/central_audit": 7}
    removed = asyncio.run(worker.run())
    assert sorted(r["type"] for r in removed) == ["", "central_audit", "central_audit", "central_event"]
    assert [(r["type"], r["days"]) for r in worker.stats()["sources"]] == [("", 1), ("central_audit", 1), ("central_event", 2)]


def test_emergency_keeps_hours_that_s3_still_misses(worker, monkeypatch):
    only_copy = add(worker, "firewall", 3)
    other = add(worker, "firewall", 2)
    midnight = (utcnow() - timedelta(days=3)).replace(hour=0, minute=0, second=0, microsecond=0)
    worker.reports = type("Reports", (), {
        "gaps": lambda self: [{"stream": "firewall", "hour": int(midnight.timestamp())}], "set_hourly": lambda self, rows: None})()
    limit = 0
    monkeypatch.setattr(retention.shutil, "disk_usage", lambda _: Usage(100, 88 + len(names(worker)) + limit, 12 - len(names(worker)) - limit))
    assert [r["name"] for r in asyncio.run(worker.run())] == [other], "xoá file mới hơn trước, giữ bản duy nhất"
    limit = 5
    assert [r["name"] for r in asyncio.run(worker.run())] == [only_copy], "vẫn xoá khi không còn gì khác"


def fresh_stats(worker):
    return RetentionWorker(worker.store, worker.root).stats()


def without_disk(stats):
    return {k: v for k, v in stats.items() if k not in ("used", "free", "percent", "forecast_days")}


def test_index_always_matches_a_full_scan(worker):
    """Thêm, ghi thêm, đóng và xoá file ngẫu nhiên: số liệu nhớ sẵn phải giống hệt đọc lại từ đầu."""
    rng = random.Random(7)
    folders = ["firewall", "firewall/hn", "firewall/hcm", "central/hq", "central/hq/central_event", "central/hq/central_audit"]
    for step in range(400):
        folder, action = rng.choice(folders), rng.random()
        path = os.path.join(worker.root, folder)
        os.makedirs(path, exist_ok=True)
        existing = [n for n in os.listdir(path) if n.endswith(".gz")]
        if action < .45 or not existing:
            days, hour = rng.randrange(12), f"{rng.randrange(24):02}"
            if any(f"{(utcnow() - timedelta(days=days)).date()}-{hour}" in n for n in existing):
                continue  # ghi đè file đã đóng thì chỉ rebuild() mới thấy, có test riêng
            add(worker, folder, days, hour, rng.choice((0, 60, 7199, 7201, 90000)), rng.randrange(1, 999))
        elif action < .7:  # Vector ghi thêm vào file đang mở
            target = os.path.join(path, rng.choice(existing))
            if time.time() - os.stat(target).st_mtime < 7000:
                with open(target, "ab") as f:
                    f.write(b"y" * rng.randrange(1, 99))
        elif action < .8:  # file đang mở để yên quá hai giờ
            target = os.path.join(path, rng.choice(existing))
            if time.time() - os.stat(target).st_mtime < 7000 and worker.index.folders():
                folder_time = os.stat(path).st_mtime_ns
                os.utime(target, (time.time() - 8000,) * 2)
                assert os.stat(path).st_mtime_ns == folder_time
        elif action < .95:
            os.unlink(os.path.join(path, rng.choice(existing)))
        else:  # thư mục đã yên từ lâu, để lần sau dùng số nhớ sẵn
            for f in folders:
                if os.path.isdir(os.path.join(worker.root, f)):
                    os.utime(os.path.join(worker.root, f), (time.time() - 100 - step,) * 2)
        assert without_disk(worker.stats()) == without_disk(fresh_stats(worker)), step
        day = (utcnow() - timedelta(days=rng.randrange(12))).date()
        assert worker.day_files(day) == [{k: f[k] for k in ("source", "type", "name", "size")} for f in retention.list_files(worker.root) if f["day"] == day]


def test_closed_files_are_not_read_again(worker, monkeypatch):
    add(worker, "firewall", 3, size=100)
    add(worker, "firewall", 0, "01", age=0, size=5)
    folder = os.path.join(worker.root, "firewall")
    for path in (folder, os.path.join(worker.root, "central")):
        os.utime(path, (time.time() - 100,) * 2)
    worker.stats()
    monkeypatch.setattr(retention, "_scan", lambda *a: pytest.fail("đọc lại cả thư mục"))
    with open(os.path.join(folder, add(worker, "firewall", 0, "01", age=0, size=5)), "ab") as f:
        f.write(b"x" * 7)
    assert worker.stats()["streams"]["firewall"] == 112


def test_hourly_rebuild_sees_a_closed_file_that_grew(worker):
    name = add(worker, "firewall", 3, size=100)
    os.utime(os.path.join(worker.root, "firewall"), (time.time() - 100,) * 2)
    asyncio.run(worker.run())
    add(worker, "firewall", 3, size=150)
    assert worker.stats()["streams"]["firewall"] == 100, "thư mục không đổi, chưa biết"
    worker.index.built_at -= retention.FULL_SCAN_SECS
    asyncio.run(worker.run())
    assert worker.stats()["streams"]["firewall"] == 150 and names(worker) == {name}


def test_deleting_never_trusts_remembered_files(worker):
    add(worker, "firewall", 1)
    worker.stats()
    old = add(worker, "firewall", 20)
    os.utime(os.path.join(worker.root, "firewall"), ns=(0, next(iter(worker.index._folders.values())).changed or 1))
    assert [r["name"] for r in asyncio.run(worker.run())] == [old]
    assert worker.stats()["days_stored"] == 1


def test_manifest_covers_every_folder_of_that_day_only(worker):
    os.makedirs(os.path.join(worker.root, "firewall", "hn"))
    first, second = add(worker, "firewall/hn", 1, "01"), add(worker, "firewall/hn", 1, "02")
    add(worker, "firewall/hn", 2)
    add(worker, "central", 1)
    day = (utcnow() - timedelta(days=1)).date()
    worker._write_manifest(day)
    lines = open(os.path.join(worker.root, "firewall", "hn", f"manifest-{day:%Y-%m}.txt")).read().splitlines()
    assert [line.split("  ")[1] for line in lines] == [first, second]
    assert os.path.exists(os.path.join(worker.root, "central", f"manifest-{day:%Y-%m}.txt"))
