# LogSentry

A beginner security project that reads authentication logs and detects suspicious login activity, built week by week during the SkillMe internship. Each week has its own folder with its own code, sample log and README.

## ⚖️ Legal and ethical note

**Scanning, attacking, or analysing systems you do not own, or do not have written permission to test, is illegal** (for example under Nigeria's Cybercrimes (Prohibition, Prevention, etc.) Act 2015, the UK Computer Misuse Act, and the US Computer Fraud and Abuse Act), and it is unethical. Only analyse logs from systems you own or have explicit written authorisation to work on.

**This project uses only generated sample logs.** Every username and IP address is made up, and all IPs are in the private `192.168.1.x` range. No real system, user, or network was touched.

## Weekly progress

| Week | Folder | What it does |
|---|---|---|
| 1 | [`read-and-parse/`](read-and-parse/) | Reads a login log and extracts the timestamp, user, IP and status from each line |
| 2 | [`failed-auth/`](failed-auth/) | Counts failed logins and flags brute-force bursts and password spraying |

## Running a week

```bash
cd failed-auth                    # or read-and-parse
python3 logsentry.py              # needs only Python 3
```

Week 2 also has tests:

```bash
cd failed-auth
pip install -r requirements.txt
pytest -v
```
