import json
import time

from history import History
from metrics import VectorMonitor, parse


def text(discarded=0, reloads=0, errors=0, uptime=1000):
    return f'''# HELP x
vector_uptime_seconds{{host="h"}} {uptime} 1766637000000
vector_reloaded_total{{host="h"}} {reloads}
vector_component_errors_total{{error_code="config_load",host="h"}} {errors}
vector_component_sent_events_total{{component_id="s3_firewall_r1",host="h"}} 5
vector_component_sent_events_total{{component_id="s3_firewall_r2",host="h"}} 7
vector_component_discarded_events_total{{component_id="s3_firewall_r2",intentional="false"}} {discarded}
vector_component_discarded_events_total{{component_id="dest_a_r3",intentional="true"}} 9
'''


def test_revisions_are_merged_and_discards_alert():
    m = VectorMonitor()
    m.update(parse(text()))
    assert m.discard_alerts == {}
    m.update(parse(text(discarded=3)))
    sinks = {s["name"]: s for s in m.sinks()}
    assert sinks["s3_firewall"]["sent"] == 12 and sinks["s3_firewall"]["discard_alert_at"]
    assert sinks["dest_a"]["dropped_by_policy"] == 9 and not sinks["dest_a"]["discard_alert_at"]


def test_reload_tracking():
    m = VectorMonitor()
    m.update(parse(text()))
    m.config_written()
    m._wait_until = 0
    m.update(parse(text()))
    assert not m.reload_failed, "mới ghi lại file, chưa kết luận"
    m._wait_until = 0
    m.update(parse(text()))
    assert m.reload_failed
    m.update(parse(text(reloads=1)))
    assert not m.reload_failed
    m.config_written()
    m.update(parse(text(reloads=1, errors=1)))
    assert m.reload_failed


def test_config_is_rewritten_when_vector_missed_it():
    """Vector đọc cấu hình cũ rồi mới bật theo dõi file: file ghi vào giữa hai lúc đó bị bỏ lỡ."""
    m, writes = VectorMonitor(), []
    m.rewrite_config = lambda: writes.append(1)
    m.config_written()  # app vừa khởi động, chưa đọc Vector lần nào
    m.update(parse(text(reloads=4, uptime=-5)))
    assert m._pending, "chưa đủ căn cứ: Vector chạy sau khi ghi file, và 4 lần nạp đều có từ trước"
    assert not writes
    m._wait_until = 0
    m.update(parse(text(reloads=4)))
    m.update(parse(text(reloads=4)))
    assert len(writes) == 1, "ghi lại một lần rồi chờ"
    m.update(parse(text(reloads=5)))
    assert not m._pending and not m.reload_failed

    m.config_written()
    m._wait_until = 0
    m.update(parse(text(reloads=0)))  # Vector khởi động lại, số đếm về 0
    m.update(parse(text(reloads=1)))
    assert len(writes) == 2 and not m._pending

    m.config_written()
    m._wait_until = 0
    m.update(parse(text(reloads=1, errors=1)))
    assert m.reload_failed and len(writes) == 2, "cấu hình bị Vector từ chối thì ghi lại cũng vô ích"


def test_unreachable_destination_counts_as_errors():
    m = VectorMonitor()
    m.update(parse(""))
    m.update(parse('''vector_http_client_errors_total{component_id="dest_a_r1",error_kind="x"} 4
vector_http_client_responses_total{component_id="dest_a_r1",status="503"} 2
vector_http_client_responses_total{component_id="dest_a_r1",status="200"} 9
'''))
    assert m.sinks()[0]["errors"] == 6 and "dest_a" in m.error_alerts


def test_rate_survives_vector_restart():
    m = VectorMonitor()
    line = 'vector_component_received_events_total{component_id="fw_syslog_udp"} %d\n'
    m.update(parse(line % 100))
    assert m.rates == {}
    m._updated_at -= 10
    m.update(parse(line % 150))
    assert round(m.rates["fw_syslog_udp"]["received"], 1) == 5
    m._updated_at -= 10
    m.update(parse(line % 20))
    assert round(m.rates["fw_syslog_udp"]["received"], 1) == 2


def buffer_text(came, stored, used):
    return f'''vector_component_sent_events_total{{component_id="pick_a_firewall"}} {came}
vector_buffer_received_events_total{{component_id="dest_a_r1"}} {stored}
vector_buffer_size_bytes{{component_id="dest_a_r1"}} {used}
vector_buffer_max_size_bytes{{component_id="dest_a_r1"}} 268435488
'''


def test_logs_dropped_by_a_full_buffer_are_counted():
    m, seen = VectorMonitor(), []
    m.flows, m.on_drop = {"dest_a_r1": ["pick_a_firewall"]}, lambda name, lost, since: seen.append((name, lost))
    full = 134108584  # số đo thật: buffer 256 MB nghẽn ở mức này
    for came, stored, used in [(1000, 1000, 10), (2000, 1900, 1000), (3000, 3000, 1000)]:
        m.update(parse(buffer_text(came, stored, used)))
    assert not seen, "log đang trên đường không phải log bị bỏ"
    for came in (4000, 5000, 6000, 7000, 8000):
        m.update(parse(buffer_text(came, 3500, full)))
    row = m.sinks()[0]
    assert sum(n for _, n in seen) == row["dropped_by_policy"] == 2500 and row["dropping"]
    assert row["buffer_bytes"] / row["buffer_usable_bytes"] > 0.99
    m.update(parse(buffer_text(10, 5000, 10)))
    m.update(parse(buffer_text(20, 5010, 10)))
    assert sum(n for _, n in seen) == 2500, "Vector khởi động lại không tính là mất log"


def test_history_survives_restarts(tmp_path):
    h, line = History(str(tmp_path / "h.db")), 'vector_component_sent_events_total{component_id="source_count",output="hn"} %d\n'
    m = VectorMonitor()
    m.update(parse(line % 100))
    m.update(parse(line % 150))
    h.record(*m.take())
    m.update(parse(line % 20))  # Vector khởi động lại
    h.record(*m.take())
    app_restarted = VectorMonitor()
    app_restarted.counted = h.get("counted")
    app_restarted.update(parse(line % 50))
    h.record(*app_restarted.take())
    assert h.totals("24h") == {"src:hn": {"count": 200, "lost": 0, "errors": 0}}
    out = h.series("src:*", "7d")
    assert len(out["points"]) == 84 and sum(p[1] for p in out["points"]) == 200
    h.record(*m.take(), now=time.time() + 31 * 86400)
    assert h.totals("30d") == {}


def test_silent_firewall():
    from state import FirewallSource
    m, fw = VectorMonitor(), FirewallSource(id="hn", ips=["10.0.0.1"])
    line = 'vector_component_sent_events_total{component_id="source_count",output="hn"} %d\n'
    m.healthy = True
    m.healthy_since = 0
    m.update(parse(line % 0))
    assert m.silent_since(fw) is None, "chưa từng gửi log"
    m.update(parse(line % 5))
    assert m.silent_since(fw) is None
    m.last_seen["hn"] = old = time.time() - 16 * 60
    m.update(parse(line % 5))
    assert m.silent_since(fw) == old
    assert m.silent_since(fw.model_copy(update={"silent_minutes": 0})) is None
    m.healthy_since = time.time()
    assert m.silent_since(fw) is None, "Vector vừa chạy lại"
    m.healthy_since = 0
    m.update(parse(line % 6))
    assert m.silent_since(fw) is None


def test_rejected_logs_are_reported_as_a_gap():
    seen = []
    m = VectorMonitor()
    m.on_drop = lambda name, lost, rejected=False, since=None: seen.append((name, lost, rejected))

    def sample(n):
        labels = 'component_id="s3_firewall_r1",intentional="false"'
        m.update(parse(f"vector_uptime_seconds 1000\nvector_component_discarded_events_total{{{labels}}} {n}"))

    sample(7)  # có từ trước khi app chạy
    assert not seen
    sample(10)
    sample(4)  # Vector chạy lại từ 0
    assert seen == [("s3_firewall", 3, True), ("s3_firewall", 4, True)]


def test_gap_covers_every_hour_a_batch_can_span(tmp_path):
    h = History(str(tmp_path / "h.db"))
    h.add_gap("a", "firewall", 1, now=7200 + 300, late=960)
    assert [g["hour"] for g in h.gaps("a")] == [3600, 7200]


def test_udp_drops_alert_and_survive_restarts():
    m, line = VectorMonitor(), 'slc_udp_dropped{host="h"} %d\n'
    m.update(parse(line % 0))
    assert m.udp_lost == 0
    m.update(parse(line % 30))
    m.update(parse(""))  # chưa có số liệu, không phải bằng 0
    m.update(parse(line % 30))
    m.update(parse(line % 4))  # container Vector chạy lại
    assert m.udp_lost == 34
    tally, counted, _ = m.take()
    assert tally["udp_dropped"] == [0, 34, 0]
    restarted = VectorMonitor()
    restarted.counted = counted
    restarted.update(parse(line % 4))
    assert restarted.udp_lost == 0


def test_counts_and_counters_are_saved_together(tmp_path):
    import sqlite3

    import pytest
    h = History(str(tmp_path / "h.db"))
    h.run("CREATE TRIGGER full BEFORE INSERT ON kv BEGIN SELECT RAISE(ABORT, 'full'); END")
    with pytest.raises(sqlite3.Error):
        h.record({"src:hn": [5, 0, 0]}, {}, {})
    assert h.totals("24h") == {}, "lần sau ghi lại, nên lần này không được giữ một nửa"


class Clock:
    def __init__(self, monkeypatch):
        self.now = 1_000_000.0
        monkeypatch.setattr("metrics.time.time", lambda: self.now)


def s3_text(uptime, came, stored, sent=0, discarded=0, used=10, got=None):
    return parse(f'''vector_uptime_seconds {uptime}
vector_component_sent_events_total{{component_id="pick_a_firewall"}} {came}
vector_component_sent_events_total{{component_id="s3_firewall_r1"}} {sent}
vector_component_discarded_events_total{{component_id="s3_firewall_r1",intentional="false"}} {discarded}
vector_buffer_received_events_total{{component_id="s3_firewall_r1"}} {stored}
vector_buffer_received_bytes_total{{component_id="s3_firewall_r1"}} {stored * 1000 if got is None else got}
vector_buffer_size_bytes{{component_id="s3_firewall_r1"}} {used}
vector_buffer_max_size_bytes{{component_id="s3_firewall_r1"}} 268435488
''')


FULL = 134108584  # số đo thật: buffer 256 MB nghẽn ở mức này


def monitor(seen, counted=None):
    m = VectorMonitor()
    m.flows, m.counted = {"s3_firewall_r1": ["pick_a_firewall"]}, json.loads(json.dumps(counted or {}))
    m.on_drop = lambda name, lost, rejected=False, since=None: seen.append((lost, rejected, since))
    return m


def test_loss_while_the_app_was_down_is_reported(monkeypatch):
    clock, seen = Clock(monkeypatch), []
    m = monitor(seen)
    m.update(s3_text(5000, 100, 100, sent=100))
    stopped, clock.now = clock.now, clock.now + 7200
    m = monitor(seen, m.counted)
    m.update(s3_text(12200, 1000, 1000, sent=700, discarded=300))
    assert [s[:2] for s in seen] == [(300, True)] and seen[0][2] <= stopped, "S3 từ chối lúc app không chạy"

    seen.clear()
    stopped, clock.now = clock.now, clock.now + 3600
    m = monitor(seen, m.counted)
    for came in (5000, 5010, 5020, 5030):  # 4000 log mới, chỉ 2500 vào được buffer
        m.update(s3_text(clock.now, came, came - 1500, sent=700, discarded=300, got=FULL + 2_000_000))
        clock.now += 10
    assert seen == [(1500, False, stopped)], "buffer đầy lúc app không chạy"


def test_app_restart_without_loss_reports_nothing(monkeypatch):
    clock, seen = Clock(monkeypatch), []
    m = monitor(seen)
    m.update(s3_text(5000, 100, 90, sent=80, discarded=7))
    clock.now += 60
    m = monitor(seen, m.counted)
    for i in range(1, 6):
        m.update(s3_text(5060 + 10 * i, 100 + 50 * i, 95 + 50 * i, sent=80, discarded=7))
        clock.now += 10
    clock.now += 600
    m = monitor(seen, m.counted)  # Vector cũng chạy lại trong lúc đó, và số đếm mới đã vượt số cũ
    m.update(s3_text(100, 9000, 400, sent=300, discarded=0))
    m.update(s3_text(110, 9000, 400, sent=300, discarded=0))
    m.update(s3_text(120, 9000, 400, sent=300, discarded=0))
    assert not seen


def test_logs_in_flight_at_a_restart_are_not_a_loss(monkeypatch):
    clock, seen = Clock(monkeypatch), []
    m, came = monitor(seen), 0
    for run in range(8):
        # Lần đọc cuối trước khi app dừng tình cờ không có log nào trên đường, các lần sau luôn có vài chục.
        for flying in (40, 55, 30, 48, 35, 60, 45, 0):
            came += 500
            m.update(s3_text(clock.now, came, came - flying))
            clock.now += 10
        m = monitor(seen, m.counted)
    assert not seen and not m.drop_alerts


def test_full_buffer_while_the_app_was_down_is_recorded_once(monkeypatch):
    clock, seen = Clock(monkeypatch), []
    m = monitor(seen)
    m.update(s3_text(clock.now, 1000, 1000))
    clock.now += 600
    # S3 hỏng rồi chạy lại trong lúc app tắt: buffer đã đầy, bỏ 700 log, và đã gửi hết khi app chạy lại.
    lost, got, came = 700, 1_000_000 + FULL, 200_000
    for reads in (1, 1, 2, 5, 5):  # app chạy lại liên tục, có lần chưa kịp kết luận đã dừng
        m = monitor(seen, m.counted)
        for _ in range(reads):
            came += 100
            m.update(s3_text(clock.now, came, came - lost, got=got))
            clock.now += 10
    assert [s[:2] for s in seen] == [(700, False)]


def test_full_buffer_just_before_the_app_stopped_is_recorded(monkeypatch):
    clock, seen = Clock(monkeypatch), []
    m = monitor(seen)
    m.update(s3_text(clock.now, 1000, 1000, used=FULL, got=FULL))
    clock.now += 10
    m.update(s3_text(clock.now, 1500, 1000, used=FULL, got=FULL))
    m = monitor(seen, m.counted)
    for came in (1600, 1700, 1800):
        clock.now += 10
        m.update(s3_text(clock.now, came, came - 500, got=FULL + came))
    assert [s[:2] for s in seen] == [(500, False)]


def test_rejected_batch_is_dated_by_when_its_logs_arrived(monkeypatch):
    clock, seen = Clock(monkeypatch), []
    m, count = monitor(seen), 0
    for _ in range(30):  # 5 giờ, S3 nhận bình thường
        count += 100
        m.update(s3_text(clock.now, count, count, sent=count - 10))
        clock.now += 600
    failed, sent = clock.now, count - 10
    for _ in range(18):  # S3 hỏng 3 giờ, log chờ trong buffer
        count += 100
        m.update(s3_text(clock.now, count, count, sent=sent))
        clock.now += 600
    m.update(s3_text(clock.now, count, count, sent=sent, discarded=200))
    assert failed - 1200 <= seen[-1][2] <= failed, "log bị từ chối đã vào buffer từ 3 giờ trước"
    clock.now += 600
    m.update(s3_text(5, 100, 1690))  # Vector chạy lại, buffer còn 1690 log cũ
    clock.now += 600
    m.update(s3_text(605, 200, 1790, discarded=100))
    assert failed - 1200 <= seen[-1][2] <= failed + 1800
    clock.now += 600
    m.update(s3_text(1205, 300, 1890, sent=1700, discarded=100))
    clock.now += 600
    m.update(s3_text(1805, 400, 1990, sent=1700, discarded=150))
    assert clock.now - seen[-1][2] <= 2400, "phần cũ đã gửi xong thì chỉ còn log mới"
    assert len(m.counted["sinks"]["s3_firewall_r1"]["marks"]) < 6
