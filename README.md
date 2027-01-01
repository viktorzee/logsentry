# LogSentry: Parsing and Analysing Authentication Logs

## ⚖️ Legal and ethical note

**Scanning, attacking, or analysing systems you do not own, or do not have written permission to test, is illegal** (for example under Nigeria's Cybercrimes (Prohibition, Prevention, etc.) Act 2015, the UK Computer Misuse Act, and the US Computer Fraud and Abuse Act), and it is unethical. Only analyse logs from systems you own or have explicit written authorisation to work on.

**This project uses only generated sample logs.** Every username and IP address in `sample_auth.log` is made up, and all IPs are in the private `192.168.1.x` range. No real system, user, or network was touched.

## What this is

Authentication logs record every login attempt: who, from where, when, and whether it worked. Defenders read them to spot brute-force attempts, password spraying, compromised accounts, and logins from unexpected places.

- **Week 1:** parse each log line into a timestamp, user, IP and status, and count successes, failures and malformed lines.
- **Week 2:** count failed logins per IP and per user, and flag brute-force bursts and password spraying.

## Files

- `sample_auth.log`: 76 lines of generated login events (71 valid, 5 deliberately malformed)
- `logsentry.py`: the parser and detector
- `test_logsentry.py`: pytest tests using small hand-made logs
- `requirements.txt`: test dependency (pytest)
- `README.md`: this file

## Log format

```
YYYY-MM-DD HH:MM:SS LOGIN user=<name> ip=<IPv4> status=<SUCCESS|FAILED>
```

Example: `2026-12-01 08:05:51 LOGIN user=charlie ip=192.168.1.27 status=FAILED`

## Usage

The script only needs Python 3's standard library.

```bash
python3 logsentry.py
```

## Configuration

All detection settings are at the top of `logsentry.py`:

```python
LOG_FILE = "sample_auth.log"
FAILED_THRESHOLD = 5                # this many failures...
TIME_WINDOW = timedelta(minutes=2)  # ...within this much time = brute force
SPRAY_USER_THRESHOLD = 4            # one IP failing against this many different users = spraying
TOP_N = 5                           # how many IPs/users to show in the top lists
```

## How detection works

**Week 1 parsing.** A regular expression with named groups pulls out the four fields, and each valid line becomes a dictionary in a list. Lines that don't match (garbage text, a missing IP, a `MAYBE` status, a blank line, an empty username) are counted and skipped.

**Timestamps.** Each timestamp is converted from text into a `datetime`, so times can be subtracted to get the gap between them.

**Counting.** `collections.Counter` counts failed logins per IP and per user, and `.most_common(5)` gives the top 5.

**Brute force: 5+ failures within 2 minutes.** Failures are sorted by time and grouped by IP. For each IP, the script looks at every run of 5 failures in a row. If the first and the 5th are no more than 2 minutes apart, the IP is flagged. Because failures are sorted first, the log doesn't have to be in time order.

**Password spraying (stretch).** Attackers who try one common password against many accounts keep the failures per account low, so the brute-force rule misses them. For each IP, the script collects the *different* usernames it failed against (a `set` ignores repeats). If there are 4 or more, the IP is flagged.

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

## Running the tests

```bash
pip install -r requirements.txt
pytest -v
```

The tests build tiny logs by hand and check both sides of each rule: bursts that should be flagged, and near-misses that shouldn't (failures spread over an hour, only 4 failures, failures spread across different IPs, successes mixed in).

## Done-when checklist

**Week 1**
- [x] Every valid line is parsed into timestamp, user, IP and status
- [x] Summary counts match a manual count
- [x] Malformed lines are counted and skipped without crashing
- [x] README contains the legal and ethical note

**Week 2**
- [x] The suspicious IP in the sample log (`192.168.1.99`) is flagged
- [x] An IP with 5 failures spread over an hour (`192.168.1.77`) is not flagged
- [x] Threshold and window can be changed in one place (top of `logsentry.py`)
- [x] All tests pass
- [x] Stretch: password spraying detection
