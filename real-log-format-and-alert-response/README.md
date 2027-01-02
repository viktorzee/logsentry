# LogSentry — Week 3: Real Log Formats and Alert Export

> Part of [LogSentry](../). This builds on [Week 2](../failed-auth/), which flags brute-force and password-spraying logins. Run the commands below from inside this `real-log-format-and-alert-response` folder.

## ⚖️ Legal and ethical note

**Scanning, attacking, or analysing systems you do not own, or do not have written permission to test, is illegal** (for example under Nigeria's Cybercrimes (Prohibition, Prevention, etc.) Act 2015, the UK Computer Misuse Act, and the US Computer Fraud and Abuse Act), and it is unethical.

**No real personal data is in this repo.** `sample_linux_auth.log` is written by hand to match the Linux `auth.log` format. Every username, hostname (`demo-vm`), IP address and key fingerprint in it is made up, and all IPs are private (`192.168.1.x`, `10.0.0.x`). A real `auth.log` in this folder is listed in `.gitignore`, so it can't be committed by accident.

## Goal

Support a real-world log format, handle messy input safely, and export alerts so other tools (or people) can use them.

## What was added

- **A second parser** for Linux `auth.log` lines written by the SSH server, chosen with `--format auth`.
- **The log file path as an argument** (the Week 1 stretch goal).
- **Error handling** with clear messages for a missing file, a folder instead of a file, no permission, an empty file, the wrong `--format`, and lines with unreadable bytes.
- **Alert export** to `alerts.csv` and `alerts.json`, with time, IP, user, count and rule name.
- **A summary table** in the terminal.
- **`--follow` mode** (stretch goal): watches a log file and prints alerts as new lines appear.
- `test_logsentry.py`: 16 pytest tests.

## The two log formats

**`simple`** (our own format from Weeks 1 and 2):

```
2026-12-01 08:05:51 LOGIN user=charlie ip=192.168.1.27 status=FAILED
```

**`auth`** (Linux `/var/log/auth.log`, SSH server lines):

```
Dec  1 10:30:00 demo-vm sshd[4100]: Failed password for root from 192.168.1.66 port 51022 ssh2
Dec  1 12:00:02 demo-vm sshd[4200]: Failed password for invalid user admin from 10.0.0.50 port 40100 ssh2
Dec  1 08:09:03 demo-vm sshd[4005]: Accepted publickey for bob from 192.168.1.11 port 59033 ssh2: ED25519 SHA256:...
```

Things the `auth` parser has to deal with:

- **No year in the timestamp.** The year is taken from the `LOG_YEAR` setting.
- **Single-digit days are padded with a space** (`Dec  1`).
- **`invalid user`** means the username doesn't exist on the machine, which is common in spraying attacks. The parser reads the name after it, so `invalid user admin` gives `admin`.
- **Most lines aren't logins.** `auth.log` also records cron jobs, sudo commands, sessions and `Invalid user ...` notices. Only `Failed` and `Accepted` lines count as login attempts, so each attempt is counted once. Everything else is counted as skipped.

Both parsers return the same dictionary (`timestamp`, `user`, `ip`, `status`), so the Week 2 detection code works on either format unchanged.

## Usage

```bash
python3 logsentry.py sample_linux_auth.log --format auth
python3 logsentry.py sample_simple.log                     # --format simple is the default
python3 logsentry.py sample_linux_auth.log --format auth --follow   # watch for new lines, Ctrl+C to stop
```

## Sample output

```
Total lines:        75
Login attempts:     38
  Successful:       18
  Failed:           20
Skipped lines:      37 (not login attempts, or unreadable)

Top 5 IPs by failed logins:
   192.168.1.66 - 8
   10.0.0.50 - 6
   192.168.1.77 - 5
   192.168.1.10 - 1

Top 5 users by failed logins:
   root - 8
   grace - 5
   alice - 1
   admin - 1
   test - 1

ALERTS
Rule               Started              IP              Count  Users
--------------------------------------------------------------------
brute_force        2026-12-01 10:30:00  192.168.1.66    8      root
password_spraying  2026-12-01 12:00:02  10.0.0.50       6      admin, test, oracle, ubuntu, postgres, guest

Saved 2 alerts to alerts.csv and alerts.json
```

`192.168.1.77` has 5 failures spread over an hour, so it is correctly **not** flagged.

## Exported alerts

`alerts.csv`:

```
time,ip,user,count,rule
2026-12-01 10:30:00,192.168.1.66,root,8,brute_force
2026-12-01 12:00:02,10.0.0.50,"admin, test, oracle, ubuntu, postgres, guest",6,password_spraying
```

`alerts.json`:

```json
[
  {
    "time": "2026-12-01 10:30:00",
    "ip": "192.168.1.66",
    "user": "root",
    "count": 8,
    "rule": "brute_force"
  },
  ...
]
```

## Error messages

| Problem | What you see |
|---|---|
| File doesn't exist | `Error: file not found: nope.log` plus a hint |
| A folder was given | `Error: . is a folder, not a file.` |
| No permission (e.g. `/var/log/auth.log`) | `Error: no permission to read ...` plus a safer alternative |
| Empty file | `The file auth.log is empty, so there is nothing to analyse.` |
| Wrong `--format` | `No login attempts found ... You used --format simple` |
| Strange bytes in a line | Read anyway (bad characters become `�`), and the line is skipped if it doesn't match |

Each error is caught by name (`FileNotFoundError`, `PermissionError`, ...) rather than with a bare `except`, so real bugs aren't hidden.

## Using your own machine's logs safely

1. Copy a few SSH lines from your own Linux VM: `sudo grep sshd /var/log/auth.log | tail -20 > auth.log`
2. **Replace real usernames, your hostname and real IPs with fake ones** before sharing anything.
3. Run `python3 logsentry.py auth.log --format auth`.

`auth.log` in this folder is ignored by git. Newer Ubuntu versions may write timestamps like `2026-12-01T10:30:00.123456+01:00` instead of `Dec  1 10:30:00`; this parser only reads the classic format.

## Tests

```bash
pip install -r requirements.txt
pytest -v
```

Run them from inside this folder. Each week has its own `logsentry.py`, so running every week's tests together from the repo root mixes them up.

## Done-when checklist

- [x] Both log formats parse correctly
- [x] A missing file prints a helpful message instead of a traceback
- [x] Alerts are written to both CSV and JSON
- [x] No real personal data is committed to the repo
- [x] Stretch: `--follow` mode
