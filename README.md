# authwatch: find attacks in SSH login logs

![CI](https://github.com/Dongjeen/authwatch/actions/workflows/ci.yml/badge.svg)

Any server with SSH open to the internet gets password-guessing attacks within minutes. `authwatch` reads the server's login log (`/var/log/auth.log`), finds the attacks, ranks them by severity, and says what to do about each one. The output is a Markdown report, JSON for other tools, and a ready-to-use IP blocklist.

I built it after the cyber security part of the cloud computing course at Microsoft AI School. It also follows on from my [Azure WordPress project](https://github.com/Dongjeen/azure-wordpress-bicep), where SSH was the one port I had to protect.

[한국어 README](README.ko.md)

```bash
authwatch /var/log/auth.log -o report.md --blocklist block.txt --chart hourly.png
```

## What it detects

| Severity | Rule | Pattern | Default threshold |
|---|---|---|---|
| 🔴 critical | **Success after failures** | An IP fails repeatedly, then **logs in**: the password may have been guessed | 5 failures in the 24 h before the login |
| 🟠 high | **Brute force** | Many failed logins from one IP in a short burst | 10 within 10 min (sliding window) |
| 🟠/🟡 | **Distributed attack** | One account attacked from many IPs: a botnet that per-IP blocking won't stop (high if the account is `root`) | 5 IPs |
| 🟡 medium | **Username enumeration** | One IP trying many usernames, looking for any account that exists | 5 usernames |
| 🔵 low | **Off-hours login** | Successful login at night or on a weekend: usually fine, worth confirming | outside 08–19 or Sat/Sun |

Every finding comes with a concrete action, for example `sudo ufw deny from <ip>`, enabling fail2ban, `PermitRootLogin no`, `PasswordAuthentication no`, or "treat the account as compromised". Thresholds are flags (`--brute-force`, `--window`, `--work-hours`).

The command **exits with code 1 when there is a critical or high finding**, so a cron job or CI step can raise an alert.

## Results on a real attacked server

[Loghub](https://github.com/logpai/loghub) publishes 2,000 lines of `auth.log` from a real lab server that was attacked from the internet. The log isn't committed here; `python scripts/fetch_loghub_sample.py` downloads it.

```text
644 login events, 13 findings
  🟠 high     Brute-force password guessing        183.62.140.253   279 failed logins within 10 min (286 in total)
  🟠 high     Brute-force password guessing        187.141.143.180  80 failed logins within 7 min (80 in total)
  🟠 high     Brute-force password guessing        103.99.0.122     30 failed logins within 1 min (46 in total)
  ... 3 more brute-force IPs
  🟠 high     Same account attacked from many IPs  root             378 failures from 10 different IPs
  🟡 medium   Username enumeration                 187.141.143.180  28 different usernames tried: abc, bssh, butter, cyrus, deploy …
  🟡 medium   Same account attacked from many IPs  admin            45 failures from 6 different IPs
  ...
```

![Failed logins per hour](examples/loghub_hourly.png)

- In four hours, 531 failed logins came from 24 IPs against 62 usernames.
- **Blocking the 6 IPs on the generated blocklist would have stopped 475 of them (89%).**
- `root` alone took 378 attempts from 10 IPs. Disabling root login over SSH removes most of the attack surface.
- The one successful login in the log came from an IP with no failed attempts, during working hours. It was correctly **not** flagged.

## How I know it works

Real logs don't come with answers, so [`synthetic.py`](src/authwatch/synthetic.py) generates logs with **known attacks planted in them**. Their IPs come from the RFC 5737 documentation ranges, so none belong to real hosts:

- normal office activity (key logins on weekdays, plus **mistyped passwords followed by a correct one**, which must *not* look like a compromise)
- sparse background noise
- a brute-force burst, a slow username scan, a distributed attack on `deploy`, a **compromise** (12 guesses then a successful login at night), and a legitimate 2 a.m. login

The test asserts that the findings equal the planted attacks **exactly**, with nothing missed and nothing extra. It runs on 10 seeds × 2 timestamp formats. Other tests cover the parser on real-world line shapes (both the classic `Dec 10 06:55:46` and the newer `2026-12-10T06:55:46.123+09:00` timestamps, IPv6, `sshd-session`), rsyslog's `message repeated N times` lines (which hide attempts if ignored), the Dec → Jan year rollover, thresholds, reports and the CLI. **38 tests**, run on Ubuntu and Windows in CI.

Sample output on the synthetic log: [examples/sample_report.md](examples/sample_report.md)

![Synthetic log](examples/sample_hourly.png)

## Install and run

```bash
git clone https://github.com/Dongjeen/authwatch.git
cd authwatch
pip install -e ".[chart]"          # the analyzer itself needs only the Python standard library

authwatch examples/sample_auth.log --year 2026 -o report.md
sudo authwatch /var/log/auth.log /var/log/auth.log.1 --blocklist block.txt
```

On RHEL/CentOS the file is `/var/log/secure`. Classic syslog lines have no year, so use `--year` for old logs.

## Design notes

- **No dependencies** for the analyzer: it runs on a bare server with only Python. The chart is optional (`[chart]`).
- **Sliding window** for brute force. A fixed "per hour" count misses a 2-minute burst that crosses the hour boundary.
- **Severity sets the order.** Off-hours logins are listed but marked low: alerting loudly on every late login teaches people to ignore alerts.
- `.gitignore` excludes `*.log`, because real logs contain IP addresses and usernames.

## Limits

- Reads sshd messages only, not sudo, web servers or Windows event logs.
- Analyses a log after the fact. For live blocking, use fail2ban; this tool tells you what fail2ban (or a firewall rule) should be doing.
- Thresholds are starting points. A server behind a VPN needs different numbers from one open to the internet.

## Tools

Python (standard library) · matplotlib (optional) · pytest · GitHub Actions (Ubuntu + Windows)
