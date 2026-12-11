# SSH login report

- Source: `examples/sample_auth.log`
- Period: 2026-12-07 05:59 → 2026-12-09 17:49
- Failed logins: **104** from **32** IPs, against **16** usernames
- Successful logins: **23**
- Findings: 🔴 critical 1, 🟠 high 2, 🟡 medium 2, 🔵 low 2

## Findings

| | Finding | Subject | Detail | When |
|---|---|---|---|---|
| 🔴 | Successful login after repeated failures | `192.0.2.66` | 'bob' logged in via password after 12 failures from the same IP | 12-08 23:10 → 23:15 |
| 🟠 | Brute-force password guessing | `192.0.2.10` | 40 failed logins within 4 min (43 in total) | 12-08 02:00 → 02:30 |
| 🟠 | Brute-force password guessing | `192.0.2.66` | 12 failed logins within 4 min (12 in total) | 12-08 23:10 → 23:13 |
| 🟡 | Username enumeration | `192.0.2.20` | 10 different usernames tried: admin, ftp, git, guest, oracle, pi, postgres, support … | 12-07 14:00 → 14:27 |
| 🟡 | Same account attacked from many IPs | `deploy` | 16 failures from 8 different IPs | 12-09 00:00 → 07:30 |
| 🔵 | Login outside working hours | `192.0.2.66` | 'bob' logged in outside working hours (Tue 23:15) via password | 12-08 23:15 |
| 🔵 | Login outside working hours | `198.51.100.12` | 'carol' logged in outside working hours (Wed 02:14) via publickey | 12-09 02:14 |

## What to do

- 🔴 **192.0.2.66**: Treat 'bob' as compromised: lock the account, rotate its credentials, and review what the session did (`last`, shell history, new SSH keys).
- 🟠 **192.0.2.10**: Block the IP (e.g. `sudo ufw deny from 192.0.2.10`) and enable fail2ban for sshd.
- 🟠 **192.0.2.66**: Block the IP (e.g. `sudo ufw deny from 192.0.2.66`) and enable fail2ban for sshd.
- 🟡 **192.0.2.20**: Use key-only SSH (`PasswordAuthentication no`) so guessed usernames are useless.
- 🟡 **deploy**: Check that 'deploy' has a strong password or key-only login; consider MFA.
- 🔵 **192.0.2.66**: Confirm with 'bob' that this was them.
- 🔵 **198.51.100.12**: Confirm with 'carol' that this was them.

## Top sources of failed logins

| IP | Failures |
|---|---|
| `192.0.2.10` | 43 |
| `192.0.2.66` | 12 |
| `192.0.2.20` | 10 |
| `198.51.100.11` | 3 |
| `192.0.2.100` | 2 |
| `192.0.2.101` | 2 |
| `192.0.2.102` | 2 |
| `192.0.2.103` | 2 |
| `192.0.2.104` | 2 |
| `192.0.2.105` | 2 |

## Most-tried usernames

| Username | Failures |
|---|---|
| `root` | 46 |
| `deploy` | 16 |
| `bob` | 15 |
| `admin` | 4 |
| `test` | 4 |
| `oracle` | 4 |
| `ubuntu` | 4 |
| `user` | 3 |
| `carol` | 1 |
| `postgres` | 1 |
