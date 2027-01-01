import os
from datetime import timedelta

from logsentry import count_failures, find_brute_force, find_spraying, parse_lines


def make_log(entries):
    """Build log lines from (time, user, ip, status) tuples, all on the same day."""
    return [f"2026-12-01 {t} LOGIN user={u} ip={ip} status={s}" for t, u, ip, s in entries]


def parse(entries):
    records, malformed = parse_lines(make_log(entries))
    return records


# ---------- parsing ----------

def test_timestamps_become_datetimes():
    records = parse([("08:00:00", "alice", "192.168.1.5", "SUCCESS")])
    assert records[0]["timestamp"].hour == 8


def test_malformed_lines_are_counted_not_crashing():
    lines = ["garbage", "", "2026-12-01 08:00:00 LOGIN user=bob ip=192.168.1.5 status=MAYBE"]
    records, malformed = parse_lines(lines)
    assert records == []
    assert malformed == 3


# ---------- counting ----------

def test_count_failures_per_ip_ignores_successes():
    records = parse([
        ("08:00:00", "alice", "192.168.1.5", "FAILED"),
        ("08:00:10", "alice", "192.168.1.5", "FAILED"),
        ("08:00:20", "alice", "192.168.1.5", "SUCCESS"),
        ("08:00:30", "bob",   "192.168.1.6", "FAILED"),
    ])
    counts = count_failures(records, "ip")
    assert counts["192.168.1.5"] == 2
    assert counts["192.168.1.6"] == 1
    assert counts.most_common(1) == [("192.168.1.5", 2)]


# ---------- brute force rule ----------

def test_five_failures_in_two_minutes_is_flagged():
    records = parse([(f"08:00:{s:02d}", "admin", "192.168.1.99", "FAILED") for s in (0, 3, 6, 9, 12)])
    assert find_brute_force(records) == ["192.168.1.99"]


def test_five_failures_spread_over_an_hour_is_not_flagged():
    times = ["08:00:00", "08:15:00", "08:30:00", "08:45:00", "09:00:00"]
    records = parse([(t, "grace", "192.168.1.77", "FAILED") for t in times])
    assert find_brute_force(records) == []


def test_four_failures_is_below_threshold():
    records = parse([(f"08:00:0{s}", "admin", "192.168.1.99", "FAILED") for s in range(4)])
    assert find_brute_force(records) == []


def test_exactly_two_minutes_apart_is_flagged():
    times = ["08:00:00", "08:00:30", "08:01:00", "08:01:30", "08:02:00"]
    records = parse([(t, "admin", "192.168.1.99", "FAILED") for t in times])
    assert find_brute_force(records) == ["192.168.1.99"]


def test_successes_do_not_count_towards_a_burst():
    statuses = ["FAILED", "FAILED", "SUCCESS", "FAILED", "FAILED"]
    records = parse([(f"08:00:0{i}", "admin", "192.168.1.99", s) for i, s in enumerate(statuses)])
    assert find_brute_force(records) == []


def test_burst_is_found_even_when_log_is_out_of_order():
    times = ["08:00:12", "08:00:00", "08:00:09", "08:00:03", "08:00:06"]
    records = parse([(t, "admin", "192.168.1.99", "FAILED") for t in times])
    assert find_brute_force(records) == ["192.168.1.99"]


def test_burst_in_the_middle_of_slow_failures_is_flagged():
    times = ["07:00:00", "08:00:00", "08:00:10", "08:00:20", "08:00:30", "08:00:40", "09:00:00"]
    records = parse([(t, "admin", "192.168.1.99", "FAILED") for t in times])
    assert find_brute_force(records) == ["192.168.1.99"]


def test_failures_from_different_ips_are_not_added_together():
    records = parse([(f"08:00:0{i}", "admin", f"192.168.1.{i}", "FAILED") for i in range(5)])
    assert find_brute_force(records) == []


def test_threshold_and_window_can_be_changed():
    times = ["08:00:00", "08:04:00", "08:08:00"]
    records = parse([(t, "admin", "192.168.1.99", "FAILED") for t in times])
    assert find_brute_force(records) == []   # default rule: 5 in 2 minutes
    assert find_brute_force(records, threshold=3, window=timedelta(minutes=10)) == ["192.168.1.99"]


# ---------- password spraying (stretch) ----------

def test_one_ip_against_many_users_is_flagged_as_spraying():
    users = ["alice", "bob", "charlie", "dana"]
    records = parse([(f"08:0{i}:00", u, "192.168.1.150", "FAILED") for i, u in enumerate(users)])
    assert find_spraying(records) == ["192.168.1.150"]


def test_many_failures_against_one_user_is_not_spraying():
    records = parse([(f"08:00:0{i}", "admin", "192.168.1.99", "FAILED") for i in range(6)])
    assert find_spraying(records) == []


# ---------- the real sample log ----------

def test_sample_log_flags_the_right_ips():
    log_path = os.path.join(os.path.dirname(__file__), "sample_auth.log")   # next to this test file
    with open(log_path) as file:
        records, malformed = parse_lines(file)
    assert find_brute_force(records) == ["192.168.1.99"]      # the fast admin burst
    assert "192.168.1.77" not in find_brute_force(records)    # 5 failures over an hour
    assert find_spraying(records) == ["192.168.1.150"]
    assert malformed == 5
