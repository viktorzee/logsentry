# LogSentry — Week 2: Detecting Repeated Failed Logins

> Part of [LogSentry](../). This builds on [Week 1](../read-and-parse/), which parses each log line into a timestamp, user, IP and status. Run the commands below from inside this `failed-auth` folder.

## ⚖️ Legal and ethical note

**Scanning, attacking, or analysing systems you do not own, or do not have written permission to test, is illegal** (for example under Nigeria's Cybercrimes (Prohibition, Prevention, etc.) Act 2015, the UK Computer Misuse Act, and the US Computer Fraud and Abuse Act), and it is unethical. **This project uses only generated sample logs**, with made-up users and private `192.168.1.x` IPs.

## Goal

Count failed logins per IP and per user, and flag anything that crosses a threshold within a time window. This is the core logic behind many real brute-force detection rules.

## What was added

- Timestamps are converted from text into `datetime` objects, so the time between events can be measured.
- `collections.Counter` counts failed logins per IP and per user, and prints the top 5 of each.
- **Brute-force rule:** flag an IP with 5 or more failures within 2 minutes.
- **Password-spraying rule (stretch):** flag an IP that fails against 4 or more different usernames.
- The threshold and window are set in one place, at the top of `logsentry.py`.
- `test_logsentry.py`: 15 pytest tests using small hand-made logs.

## Configuration

```python
FAILED_THRESHOLD = 5                # this many failures...
TIME_WINDOW = timedelta(minutes=2)  # ...within this much time = brute force
SPRAY_USER_THRESHOLD = 4            # one IP failing against this many different users = spraying
TOP_N = 5                           # how many IPs/users to show in the top lists
```

## How the brute-force rule works

1. Keep only the failed logins and sort them by time, so the log doesn't have to be in order.
2. Group the failure times by IP.
3. For each IP, look at every run of 5 failures in a row. If the 1st and the 5th are no more than 2 minutes apart, flag the IP.

**Why spraying needs its own rule:** an attacker who tries one password against many accounts makes only one or two failures per account, so the brute-force rule never fires. Counting the *different* usernames per IP (a `set` ignores repeats) catches it.

## Usage

```bash
python3 logsentry.py
```

## Sample output

```
Total lines:       76
Successful logins: 37
Failed logins:     34
Malformed lines:   5

Top 5 IPs by failed logins:
  192.168.1.150   6
  192.168.1.77    5
  192.168.1.99    5
  192.168.1.11    3
  192.168.1.20    2

Top 5 users by failed logins:
  admin           8
  grace           6
  frank           5
  charlie         4
  eve             4

Brute force (5+ failures within 0:02:00):
  FLAGGED: 192.168.1.99

Password spraying (1 IP failing against 4+ users):
  FLAGGED: 192.168.1.150
```

What the sample log contains, so the results can be checked by eye:

| IP | What it does | Brute force? | Spraying? |
|---|---|---|---|
| `192.168.1.99` | 5 failures against `admin`, 3 seconds apart | ✅ flagged | no (1 user) |
| `192.168.1.77` | 5 failures against `grace`, 15 minutes apart | no (spread over an hour) | no (1 user) |
| `192.168.1.150` | 6 failures against 6 different users over about 3 minutes | no (no 5 within 2 min) | ✅ flagged |

## Tests

```bash
pip install -r requirements.txt
pytest -v
```

The tests build tiny logs by hand and check both sides of each rule: bursts that should be flagged, and near-misses that shouldn't (failures spread over an hour, only 4 failures, failures spread across different IPs, successes mixed in).

## Done-when checklist

- [x] The suspicious IP in the sample log (`192.168.1.99`) is flagged
- [x] An IP with 5 failures spread over an hour (`192.168.1.77`) is not flagged
- [x] Threshold and window can be changed in one place
- [x] All tests pass
- [x] Stretch: password-spraying detection
