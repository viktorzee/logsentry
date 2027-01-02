import argparse
import csv
import json
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta

# ---- Settings: change the detection rules here ----
FAILED_THRESHOLD = 5                # this many failed logins...
TIME_WINDOW = timedelta(minutes=2)  # ...within this much time = brute force
SPRAY_USER_THRESHOLD = 4            # one IP failing on this many different users = password spraying
TOP_N = 5                           # how many IPs and users to show in the top lists
LOG_YEAR = 2026                     # Linux auth.log lines don't include the year, so we add this one
CSV_FILE = "alerts.csv"
JSON_FILE = "alerts.json"

# Format 1 ("simple"), our own format from Weeks 1 and 2:
# 2026-12-01 08:05:51 LOGIN user=charlie ip=192.168.1.27 status=FAILED
simple_pattern = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) LOGIN "
    r"user=(?P<user>\w+) ip=(?P<ip>[\d.]+) status=(?P<status>SUCCESS|FAILED)$"
)

# Format 2 ("auth"), Linux /var/log/auth.log lines written by the SSH server:
# Dec  1 10:30:00 demo-vm sshd[4100]: Failed password for root from 192.168.1.66 port 51022 ssh2
# Dec  1 12:00:02 demo-vm sshd[4200]: Failed password for invalid user admin from 10.0.0.50 port 40100 ssh2
# Dec  1 08:09:03 demo-vm sshd[4005]: Accepted publickey for bob from 192.168.1.11 port 59033 ssh2: ED25519 ...
auth_pattern = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<result>Accepted|Failed) (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)


# ---------- parsing ----------

# Read one line in the simple format. Returns a dictionary, or None if the line doesn't match.
def parse_simple_line(line):
    match = simple_pattern.match(line.strip())
    if match is None:
        return None

    record = match.groupdict()
    record["timestamp"] = datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
    return record


# Read one line in the Linux auth.log format. Returns a dictionary, or None if the
# line isn't an SSH login attempt (auth.log also has cron, sudo and other lines).
def parse_auth_line(line):
    match = auth_pattern.match(line.strip())
    if match is None:
        return None

    # auth.log has no year, so put LOG_YEAR in front before converting
    timestamp = datetime.strptime(str(LOG_YEAR) + " " + match.group("timestamp"), "%Y %b %d %H:%M:%S")

    if match.group("result") == "Accepted":
        status = "SUCCESS"
    else:
        status = "FAILED"

    # Return the same shape of dictionary as the simple parser,
    # so the detection code works on both formats without changes.
    return {
        "timestamp": timestamp,
        "user": match.group("user"),
        "ip": match.group("ip"),
        "status": status,
    }


# Pick the right parser for the chosen format
def parse_line(line, log_format):
    if log_format == "auth":
        return parse_auth_line(line)
    return parse_simple_line(line)


# Turn log lines into a list of dictionaries.
# Returns the list and the number of lines that were skipped.
def parse_lines(lines, log_format):
    records = []
    skipped = 0

    for line in lines:
        record = parse_line(line, log_format)
        if record is None:
            skipped += 1
        else:
            records.append(record)

    return records, skipped


# Read all lines from a file. If the file can't be read, print a clear
# message and stop, instead of crashing with a traceback.
# errors="replace" means a line with strange bytes in it is still read
# (the bad characters become �) instead of crashing.
def read_log_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return file.readlines()
    except FileNotFoundError:
        print("Error: file not found:", path)
        print("Check the spelling and the folder you're running from.")
        sys.exit(1)
    except IsADirectoryError:
        print("Error:", path, "is a folder, not a file.")
        sys.exit(1)
    except PermissionError:
        print("Error: no permission to read", path)
        print("System logs like /var/log/auth.log need sudo. A safer option is to")
        print("copy the lines you need into your own file and replace real names and IPs.")
        sys.exit(1)


# ---------- detection ----------

# Used by sort() below: tells it to sort records by their timestamp
def get_time(record):
    return record["timestamp"]


# Return only the failed logins, sorted from oldest to newest
def get_failures(records):
    failures = []
    for record in records:
        if record["status"] == "FAILED":
            failures.append(record)

    failures.sort(key=get_time)
    return failures


# Count failed logins for each IP (field="ip") or each user (field="user")
def count_failures(records, field):
    counts = Counter()
    for record in get_failures(records):
        counts[record[field]] += 1
    return counts


# Group failed logins by IP, e.g. {"192.168.1.66": [record1, record2, ...]}
def group_failures_by_ip(records):
    failures_by_ip = {}
    for record in get_failures(records):
        ip = record["ip"]
        if ip not in failures_by_ip:
            failures_by_ip[ip] = []
        failures_by_ip[ip].append(record)
    return failures_by_ip


# Build one alert (a dictionary) from the failed logins that caused it
def make_alert(rule, ip, failures):
    users = []
    for record in failures:
        if record["user"] not in users:
            users.append(record["user"])

    return {
        "time": failures[0]["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),  # when it started
        "ip": ip,
        "user": ", ".join(users),   # ["admin", "test"] becomes "admin, test"
        "count": len(failures),
        "rule": rule,
    }


# Brute force: an IP with `threshold` failures within `window`
def find_brute_force(records, threshold=FAILED_THRESHOLD, window=TIME_WINDOW):
    alerts = []
    failures_by_ip = group_failures_by_ip(records)

    for ip in failures_by_ip:
        failures = failures_by_ip[ip]
        # Check every group of `threshold` failures in a row (same idea as Week 2)
        for i in range(len(failures) - threshold + 1):
            first = failures[i]["timestamp"]
            last = failures[i + threshold - 1]["timestamp"]
            if last - first <= window:
                # Collect every failure inside the window, not just the first `threshold`
                burst = []
                for record in failures[i:]:   # failures[i:] = from position i to the end
                    if record["timestamp"] - first <= window:
                        burst.append(record)
                alerts.append(make_alert("brute_force", ip, burst))
                break   # one alert per IP is enough

    return alerts


# Password spraying: one IP failing against `user_threshold` or more different users
def find_spraying(records, user_threshold=SPRAY_USER_THRESHOLD):
    alerts = []
    failures_by_ip = group_failures_by_ip(records)

    for ip in failures_by_ip:
        failures = failures_by_ip[ip]
        users = set()   # a set ignores repeats
        for record in failures:
            users.add(record["user"])
        if len(users) >= user_threshold:
            alerts.append(make_alert("password_spraying", ip, failures))

    return alerts


def find_alerts(records):
    return find_brute_force(records) + find_spraying(records)


# ---------- exporting ----------

ALERT_FIELDS = ["time", "ip", "user", "count", "rule"]


def write_csv(alerts, path):
    with open(path, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(alerts)


def write_json(alerts, path):
    with open(path, "w") as file:
        json.dump(alerts, file, indent=2)


# ---------- printing ----------

def print_summary(records, skipped):
    successful = 0
    failed = 0
    for record in records:
        if record["status"] == "SUCCESS":
            successful += 1
        else:
            failed += 1

    print("Total lines:       ", len(records) + skipped)
    print("Login attempts:    ", len(records))
    print("  Successful:      ", successful)
    print("  Failed:          ", failed)
    print("Skipped lines:     ", skipped, "(not login attempts, or unreadable)")

    print()
    print("Top", TOP_N, "IPs by failed logins:")
    for ip, count in count_failures(records, "ip").most_common(TOP_N):
        print("  ", ip, "-", count)

    print()
    print("Top", TOP_N, "users by failed logins:")
    for user, count in count_failures(records, "user").most_common(TOP_N):
        print("  ", user, "-", count)


# Print alerts as a table. ljust(n) pads text with spaces to n characters,
# so the columns line up.
def print_alerts_table(alerts):
    print()
    print("ALERTS")
    if len(alerts) == 0:
        print("  none")
        return

    header = "Rule".ljust(19) + "Started".ljust(21) + "IP".ljust(16) + "Count".ljust(7) + "Users"
    print(header)
    print("-" * len(header))
    for alert in alerts:
        print(alert["rule"].ljust(19)
              + alert["time"].ljust(21)
              + alert["ip"].ljust(16)
              + str(alert["count"]).ljust(7)
              + alert["user"])


# ---------- follow mode (stretch goal) ----------

# Watch a log file like `tail -f` and print alerts as new lines are added.
def follow(path, log_format):
    print("Watching", path, "for new lines. Press Ctrl+C to stop.")
    records = []
    already_shown = []   # (rule, ip) pairs we've already printed

    with open(path, encoding="utf-8", errors="replace") as file:
        file.read()   # read past the lines already in the file, so we only see new ones
        while True:
            line = file.readline()
            if line == "":          # nothing new yet: wait a second and try again
                time.sleep(1)
                continue

            record = parse_line(line, log_format)
            if record is None:
                continue
            records.append(record)

            for alert in find_alerts(records):
                key = (alert["rule"], alert["ip"])
                if key not in already_shown:
                    already_shown.append(key)
                    print("ALERT:", alert["rule"], "from", alert["ip"],
                          "-", alert["count"], "failures, users:", alert["user"])


# ---------- main ----------

# `arguments` lets the tests call main(["file.log"]) directly.
# When you run the script normally it is None, so argparse reads what you typed.
def main(arguments=None):
    parser = argparse.ArgumentParser(description="Detect brute-force and password-spraying logins.")
    parser.add_argument("logfile", help="path to the log file")
    parser.add_argument("--format", choices=["simple", "auth"], default="simple",
                        help="simple = our own format, auth = Linux auth.log (default: simple)")
    parser.add_argument("--follow", action="store_true",
                        help="keep watching the file and print alerts as new lines appear")
    args = parser.parse_args(arguments)

    # This also checks the file exists and can be read, before --follow starts
    lines = read_log_file(args.logfile)

    if args.follow:
        try:
            follow(args.logfile, args.format)
        except KeyboardInterrupt:   # the user pressed Ctrl+C
            print()
            print("Stopped watching.")
        return

    if len(lines) == 0:
        print("The file", args.logfile, "is empty, so there is nothing to analyse.")
        return

    records, skipped = parse_lines(lines, args.format)

    if len(records) == 0:
        print("No login attempts found in", args.logfile)
        print("Is the format right? You used --format", args.format)
        return

    print_summary(records, skipped)

    alerts = find_alerts(records)
    print_alerts_table(alerts)

    try:
        write_csv(alerts, CSV_FILE)
        write_json(alerts, JSON_FILE)
    except PermissionError:
        print()
        print("Error: could not save the alert files. Check you can write to this folder.")
        sys.exit(1)

    print()
    print("Saved", len(alerts), "alerts to", CSV_FILE, "and", JSON_FILE)


# Only run main() when this file is run directly,
# not when the test file imports it.
if __name__ == "__main__":
    main()
