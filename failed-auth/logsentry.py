import re
from collections import Counter
from datetime import datetime, timedelta

# ---- Settings: change the detection rules here ----
LOG_FILE = "sample_auth.log"
FAILED_THRESHOLD = 5                # this many failed logins...
TIME_WINDOW = timedelta(minutes=2)  # ...within this much time = brute force
SPRAY_USER_THRESHOLD = 4            # one IP failing on this many different users = password spraying
TOP_N = 5                           # how many IPs and users to show in the top lists

# What a valid line looks like. Each (?P<name>...) captures one field.
pattern = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) LOGIN "
    r"user=(?P<user>\w+) ip=(?P<ip>[\d.]+) status=(?P<status>SUCCESS|FAILED)$"
)


# Turn log lines into a list of dictionaries.
# Returns the list and the number of lines that didn't match.
def parse_lines(lines):
    records = []
    malformed = 0

    for line in lines:
        match = pattern.match(line.strip())
        if match is None:
            malformed += 1
            continue

        record = match.groupdict()
        # Change the timestamp from text into a datetime, so we can subtract times
        record["timestamp"] = datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
        records.append(record)

    return records, malformed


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


# Return a list of IPs that had `threshold` failures within `window`
def find_brute_force(records, threshold=FAILED_THRESHOLD, window=TIME_WINDOW):
    # Step 1: make a list of failure times for each IP
    # e.g. {"192.168.1.99": [time1, time2, ...]}
    times_by_ip = {}
    for record in get_failures(records):
        ip = record["ip"]
        if ip not in times_by_ip:
            times_by_ip[ip] = []
        times_by_ip[ip].append(record["timestamp"])

    # Step 2: for each IP, check every group of `threshold` failures in a row.
    # If the first and last failure in the group are close enough, flag the IP.
    flagged = []
    for ip in times_by_ip:
        times = times_by_ip[ip]
        for i in range(len(times) - threshold + 1):
            first = times[i]
            last = times[i + threshold - 1]
            if last - first <= window:
                flagged.append(ip)
                break   # one burst is enough, no need to keep checking this IP

    return flagged


# Return a list of IPs that failed against `user_threshold` or more different users
def find_spraying(records, user_threshold=SPRAY_USER_THRESHOLD):
    # Make a set of usernames for each IP. A set ignores repeats,
    # so trying "admin" three times still only counts as one user.
    users_by_ip = {}
    for record in get_failures(records):
        ip = record["ip"]
        if ip not in users_by_ip:
            users_by_ip[ip] = set()
        users_by_ip[ip].add(record["user"])

    flagged = []
    for ip in users_by_ip:
        if len(users_by_ip[ip]) >= user_threshold:
            flagged.append(ip)

    return flagged


def print_flagged(ips):
    if len(ips) == 0:
        print("  none")
    for ip in ips:
        print("  FLAGGED:", ip)


def main():
    with open(LOG_FILE) as file:
        records, malformed = parse_lines(file)

    successful = 0
    failed = 0
    for record in records:
        if record["status"] == "SUCCESS":
            successful += 1
        else:
            failed += 1

    print("Total lines:      ", len(records) + malformed)
    print("Successful logins:", successful)
    print("Failed logins:    ", failed)
    print("Malformed lines:  ", malformed)

    print()
    print("Top", TOP_N, "IPs by failed logins:")
    for ip, count in count_failures(records, "ip").most_common(TOP_N):
        print("  ", ip, "-", count)

    print()
    print("Top", TOP_N, "users by failed logins:")
    for user, count in count_failures(records, "user").most_common(TOP_N):
        print("  ", user, "-", count)

    print()
    print("Brute force:", FAILED_THRESHOLD, "or more failures within", TIME_WINDOW)
    print_flagged(find_brute_force(records))

    print()
    print("Password spraying: one IP failing on", SPRAY_USER_THRESHOLD, "or more users")
    print_flagged(find_spraying(records))


# Only run main() when this file is run directly,
# not when the test file imports it.
if __name__ == "__main__":
    main()
