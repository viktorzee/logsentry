import csv
import json
import os

import pytest

import logsentry
from logsentry import (find_brute_force, find_spraying, parse_auth_line, parse_lines,
                       parse_simple_line, write_csv, write_json)

HERE = os.path.dirname(__file__)   # the folder this test file is in


# ---------- simple format ----------

def test_simple_line_is_parsed():
    record = parse_simple_line("2026-12-01 08:05:51 LOGIN user=charlie ip=192.168.1.27 status=FAILED")
    assert record["user"] == "charlie"
    assert record["ip"] == "192.168.1.27"
    assert record["status"] == "FAILED"
    assert record["timestamp"].hour == 8


# ---------- Linux auth.log format ----------

def test_auth_failed_password_is_parsed():
    record = parse_auth_line(
        "Dec  1 10:30:00 demo-vm sshd[4100]: Failed password for root from 192.168.1.66 port 51022 ssh2")
    assert record["user"] == "root"
    assert record["ip"] == "192.168.1.66"
    assert record["status"] == "FAILED"
    assert record["timestamp"].year == logsentry.LOG_YEAR
    assert record["timestamp"].month == 12
    assert record["timestamp"].day == 1


def test_auth_invalid_user_gives_the_real_username():
    record = parse_auth_line(
        "Dec  1 12:00:02 demo-vm sshd[4200]: Failed password for invalid user admin from 10.0.0.50 port 40100 ssh2")
    assert record["user"] == "admin"   # not "invalid"


def test_auth_accepted_publickey_is_a_success():
    record = parse_auth_line(
        "Dec  1 08:09:03 demo-vm sshd[4005]: Accepted publickey for bob from 192.168.1.11 port 59033 ssh2: ED25519 SHA256:abc")
    assert record["user"] == "bob"
    assert record["status"] == "SUCCESS"


def test_auth_two_digit_day_is_parsed():
    record = parse_auth_line(
        "Dec 15 08:00:00 demo-vm sshd[1]: Accepted password for alice from 192.168.1.10 port 5000 ssh2")
    assert record["timestamp"].day == 15


def test_auth_lines_that_are_not_logins_are_skipped():
    log = [
        "Dec  1 08:09:33 demo-vm CRON[2210]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
        "Dec  1 08:09:04 demo-vm systemd-logind[612]: New session 3 of user bob.",
        "Dec  1 12:00:00 demo-vm sshd[4201]: Invalid user admin from 10.0.0.50 port 40100",
        "Dec  1 09:12:",
        "",
    ]
    records, skipped = parse_lines(log, "auth")
    assert len(records) == 0
    assert skipped == 5


def test_wrong_format_finds_nothing():
    log = ["2026-12-01 08:05:51 LOGIN user=charlie ip=192.168.1.27 status=FAILED"]
    records, skipped = parse_lines(log, "auth")
    assert len(records) == 0


# ---------- detection works on both formats ----------

def test_sample_simple_log_alerts():
    lines = logsentry.read_log_file(os.path.join(HERE, "sample_simple.log"))
    records, skipped = parse_lines(lines, "simple")
    brute = find_brute_force(records)
    spray = find_spraying(records)
    assert len(brute) == 1
    assert brute[0]["ip"] == "192.168.1.99"
    assert len(spray) == 1
    assert spray[0]["ip"] == "192.168.1.150"


def test_sample_linux_auth_log_alerts():
    lines = logsentry.read_log_file(os.path.join(HERE, "sample_linux_auth.log"))
    records, skipped = parse_lines(lines, "auth")
    brute = find_brute_force(records)
    spray = find_spraying(records)

    assert len(brute) == 1
    assert brute[0]["ip"] == "192.168.1.66"
    assert brute[0]["user"] == "root"
    assert brute[0]["count"] == 8
    assert brute[0]["rule"] == "brute_force"

    assert len(spray) == 1
    assert spray[0]["ip"] == "10.0.0.50"
    assert spray[0]["rule"] == "password_spraying"

    # 192.168.1.77 has 5 failures 15 minutes apart: must not be flagged
    for alert in brute + spray:
        assert alert["ip"] != "192.168.1.77"


# ---------- exporting ----------

def make_alerts():
    return [{"time": "2026-12-01 10:30:00", "ip": "192.168.1.66", "user": "root",
             "count": 8, "rule": "brute_force"}]


# tmp_path is a temporary folder that pytest creates for each test and cleans up
def test_alerts_written_to_csv(tmp_path):
    path = os.path.join(tmp_path, "alerts.csv")
    write_csv(make_alerts(), path)

    with open(path) as file:
        rows = list(csv.DictReader(file))
    assert rows[0]["ip"] == "192.168.1.66"
    assert rows[0]["count"] == "8"      # CSV stores everything as text
    assert rows[0]["rule"] == "brute_force"


def test_alerts_written_to_json(tmp_path):
    path = os.path.join(tmp_path, "alerts.json")
    write_json(make_alerts(), path)

    with open(path) as file:
        data = json.load(file)
    assert data == make_alerts()


# ---------- error handling ----------
# capsys lets a test read what the program printed.
# pytest.raises(SystemExit) checks that the program stopped with sys.exit().

def test_missing_file_gives_a_helpful_message(capsys):
    with pytest.raises(SystemExit):
        logsentry.main(["no_such_file.log"])
    output = capsys.readouterr().out
    assert "file not found" in output
    assert "Traceback" not in output


def test_folder_instead_of_file_gives_a_helpful_message(capsys, tmp_path):
    with pytest.raises(SystemExit):
        logsentry.main([str(tmp_path)])
    assert "is a folder" in capsys.readouterr().out


def test_empty_file_gives_a_helpful_message(capsys, tmp_path):
    empty = os.path.join(tmp_path, "empty.log")
    with open(empty, "w") as file:
        file.write("")
    logsentry.main([empty])
    assert "empty" in capsys.readouterr().out


def test_file_with_bad_bytes_does_not_crash(tmp_path):
    path = os.path.join(tmp_path, "messy.log")
    good = b"2026-12-01 08:00:00 LOGIN user=alice ip=192.168.1.5 status=FAILED\n"
    bad = b"\xff\xfe garbage bytes \x00\n"   # bytes that aren't valid text
    with open(path, "wb") as file:             # "wb" = write bytes
        file.write(good + bad + good)
    records, skipped = parse_lines(logsentry.read_log_file(path), "simple")
    assert len(records) == 2
    assert skipped == 1


def test_full_run_writes_both_files(tmp_path, monkeypatch):
    # monkeypatch.chdir runs this test inside the temporary folder,
    # so alerts.csv and alerts.json are written there, not in the project
    log = os.path.join(HERE, "sample_linux_auth.log")
    monkeypatch.chdir(tmp_path)
    logsentry.main([log, "--format", "auth"])
    assert os.path.exists(os.path.join(tmp_path, "alerts.csv"))
    assert os.path.exists(os.path.join(tmp_path, "alerts.json"))
