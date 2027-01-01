import os
from datetime import timedelta

from logsentry import count_failures, find_brute_force, find_spraying, parse_lines


# ---------- parsing ----------

def test_timestamp_becomes_a_datetime():
    log = ["2026-12-01 08:30:00 LOGIN user=alice ip=192.168.1.5 status=SUCCESS"]
    records, malformed = parse_lines(log)
    assert records[0]["timestamp"].hour == 8
    assert records[0]["timestamp"].minute == 30


def test_bad_lines_are_counted_and_skipped():
    log = [
        "garbage",
        "",
        "2026-12-01 08:00:00 LOGIN user=bob ip=192.168.1.5 status=MAYBE",
    ]
    records, malformed = parse_lines(log)
    assert len(records) == 0
    assert malformed == 3


# ---------- counting ----------

def test_count_failures_per_ip():
    log = [
        "2026-12-01 08:00:00 LOGIN user=alice ip=192.168.1.5 status=FAILED",
        "2026-12-01 08:00:10 LOGIN user=alice ip=192.168.1.5 status=FAILED",
        "2026-12-01 08:00:20 LOGIN user=alice ip=192.168.1.5 status=SUCCESS",
        "2026-12-01 08:00:30 LOGIN user=bob ip=192.168.1.6 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    counts = count_failures(records, "ip")
    assert counts["192.168.1.5"] == 2   # the SUCCESS is not counted
    assert counts["192.168.1.6"] == 1


# ---------- brute force: should be flagged ----------

def test_five_failures_in_two_minutes_is_flagged():
    log = [
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:03 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:06 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:09 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:12 LOGIN user=admin ip=192.168.1.99 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_brute_force(records) == ["192.168.1.99"]


def test_failures_exactly_two_minutes_apart_are_flagged():
    log = [
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:30 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:01:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:01:30 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:02:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_brute_force(records) == ["192.168.1.99"]


def test_log_out_of_time_order_is_still_flagged():
    log = [
        "2026-12-01 08:00:12 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:09 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:03 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:06 LOGIN user=admin ip=192.168.1.99 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_brute_force(records) == ["192.168.1.99"]


# ---------- brute force: should NOT be flagged ----------

def test_five_failures_spread_over_an_hour_is_not_flagged():
    log = [
        "2026-12-01 08:00:00 LOGIN user=grace ip=192.168.1.77 status=FAILED",
        "2026-12-01 08:15:00 LOGIN user=grace ip=192.168.1.77 status=FAILED",
        "2026-12-01 08:30:00 LOGIN user=grace ip=192.168.1.77 status=FAILED",
        "2026-12-01 08:45:00 LOGIN user=grace ip=192.168.1.77 status=FAILED",
        "2026-12-01 09:00:00 LOGIN user=grace ip=192.168.1.77 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_brute_force(records) == []


def test_four_failures_is_not_enough():
    log = [
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:01 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:02 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:03 LOGIN user=admin ip=192.168.1.99 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_brute_force(records) == []


def test_failures_from_different_ips_are_not_added_together():
    log = [
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.1 status=FAILED",
        "2026-12-01 08:00:01 LOGIN user=admin ip=192.168.1.2 status=FAILED",
        "2026-12-01 08:00:02 LOGIN user=admin ip=192.168.1.3 status=FAILED",
        "2026-12-01 08:00:03 LOGIN user=admin ip=192.168.1.4 status=FAILED",
        "2026-12-01 08:00:04 LOGIN user=admin ip=192.168.1.5 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_brute_force(records) == []


# ---------- changing the settings ----------

def test_threshold_and_window_can_be_changed():
    log = [
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:04:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:08:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    # With the normal settings (5 in 2 minutes) this is not flagged
    assert find_brute_force(records) == []
    # With 3 in 10 minutes it is
    assert find_brute_force(records, 3, timedelta(minutes=10)) == ["192.168.1.99"]


# ---------- password spraying (stretch goal) ----------

def test_one_ip_trying_many_users_is_spraying():
    log = [
        "2026-12-01 08:00:00 LOGIN user=alice ip=192.168.1.150 status=FAILED",
        "2026-12-01 08:01:00 LOGIN user=bob ip=192.168.1.150 status=FAILED",
        "2026-12-01 08:02:00 LOGIN user=charlie ip=192.168.1.150 status=FAILED",
        "2026-12-01 08:03:00 LOGIN user=dana ip=192.168.1.150 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_spraying(records) == ["192.168.1.150"]


def test_one_ip_trying_one_user_many_times_is_not_spraying():
    log = [
        "2026-12-01 08:00:00 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:01 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:02 LOGIN user=admin ip=192.168.1.99 status=FAILED",
        "2026-12-01 08:00:03 LOGIN user=admin ip=192.168.1.99 status=FAILED",
    ]
    records, malformed = parse_lines(log)
    assert find_spraying(records) == []


# ---------- the real sample log ----------

def test_sample_log():
    # Find sample_auth.log in the same folder as this test file
    log_path = os.path.join(os.path.dirname(__file__), "sample_auth.log")
    with open(log_path) as file:
        records, malformed = parse_lines(file)

    assert find_brute_force(records) == ["192.168.1.99"]   # the fast burst on admin
    assert find_spraying(records) == ["192.168.1.150"]     # one IP, many users
    assert malformed == 5
