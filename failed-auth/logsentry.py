import re
from collections import Counter
from datetime import datetime, timedelta

# ---- Settings: change the detection rules here, in one place ----
LOG_FILE = "sample_auth.log"
FAILED_THRESHOLD = 5                # this many failures...
TIME_WINDOW = timedelta(minutes=2)  # ...within this much time = brute force
SPRAY_USER_THRESHOLD = 4            # one IP failing against this many different users = spraying
TOP_N = 5                           # how many IPs/users to show in the top lists

# What a valid line looks like. Each (?P<name>...) captures one field.
pattern = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) LOGIN "
    r"user=(?P<user>\w+) ip=(?P<ip>[\d.]+) status=(?P<status>SUCCESS|FAILED)$"
)


def parse_lines(lines):
    """Turn raw log lines into a list of dictionaries. Returns (records, malformed_count)."""
    records = []
    malformed = 0
    for line in lines:
        match = pattern.match(line.strip())
        if match is None:
            malformed += 1
            continue
        record = match.groupdict()
        # Turn the timestamp text into a real datetime so we can do time maths with it
        record["timestamp"] = datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
        records.append(record)
    return records, malformed


def failed_only(records):
    """Keep only the failed logins, sorted from oldest to newest."""
    failures = [r for r in records if r["status"] == "FAILED"]
    failures.sort(key=lambda r: r["timestamp"])
    return failures


def count_failures(records, field):
    """Count failed logins per value of field ("ip" or "user")."""
    counts = Counter()
    for r in failed_only(records):
        counts[r[field]] += 1
    return counts


def find_brute_force(records, threshold=FAILED_THRESHOLD, window=TIME_WINDOW):
    """Return the IPs with `threshold` or more failures within `window`."""
    # Collect each IP's failure times. They come out already sorted.
    times_by_ip = {}
    for r in failed_only(records):
        times_by_ip.setdefault(r["ip"], []).append(r["timestamp"])

    flagged = []
    for ip, times in times_by_ip.items():
        # Look at every group of `threshold` failures in a row.
        # If the first and last in the group are close enough, it's a burst.
        for i in range(len(times) - threshold + 1):
            first = times[i]
            last = times[i + threshold - 1]
            if last - first <= window:
                flagged.append(ip)
                break   # one burst is enough to flag this IP
    return flagged


def find_spraying(records, user_threshold=SPRAY_USER_THRESHOLD):
    """Return the IPs that failed against `user_threshold` or more different usernames."""
    users_by_ip = {}
    for r in failed_only(records):
        users_by_ip.setdefault(r["ip"], set()).add(r["user"])   # a set ignores repeats
    return [ip for ip, users in users_by_ip.items() if len(users) >= user_threshold]


def main():
    with open(LOG_FILE) as file:
        records, malformed = parse_lines(file)

    successful = sum(1 for r in records if r["status"] == "SUCCESS")
    failed = len(records) - successful

    print("Total lines:      ", len(records) + malformed)
    print("Successful logins:", successful)
    print("Failed logins:    ", failed)
    print("Malformed lines:  ", malformed)

    print(f"\nTop {TOP_N} IPs by failed logins:")
    for ip, count in count_failures(records, "ip").most_common(TOP_N):
        print(f"  {ip:<15} {count}")

    print(f"\nTop {TOP_N} users by failed logins:")
    for user, count in count_failures(records, "user").most_common(TOP_N):
        print(f"  {user:<15} {count}")

    print(f"\nBrute force ({FAILED_THRESHOLD}+ failures within {TIME_WINDOW}):")
    print_flagged(find_brute_force(records))

    print(f"\nPassword spraying (1 IP failing against {SPRAY_USER_THRESHOLD}+ users):")
    print_flagged(find_spraying(records))


def print_flagged(ips):
    if len(ips) == 0:
        print("  none")
    for ip in ips:
        print(f"  FLAGGED: {ip}")


if __name__ == "__main__":
    main()
