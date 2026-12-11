"""Generate a realistic auth.log with known attacks planted in it.

Because we plant the attacks ourselves, the tests can check the detector against a ground truth:
every planted attack must be found, and normal office activity must not raise alarms.
IPs come from the documentation ranges (RFC 5737), so none of them belong to a real host.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

HOST = "web-01"
STAFF = {"alice": "198.51.100.10", "bob": "198.51.100.11", "carol": "198.51.100.12"}
SCAN_NAMES = ["admin", "test", "oracle", "postgres", "ubuntu", "guest", "ftp", "git", "pi", "support"]


@dataclass(frozen=True)
class Planted:
    rule: str
    subject: str  # IP or username the detector should report


def _line(t: datetime, msg: str, iso: bool, pid: int) -> str:
    # Syslog pads the day with a space ("Dec  8"). strftime's %e does that but doesn't exist on Windows.
    stamp = t.strftime("%Y-%m-%dT%H:%M:%S.000000+09:00") if iso else f"{t:%b} {t.day:>2} {t:%H:%M:%S}"
    return f"{stamp} {HOST} sshd[{pid}]: {msg}"


def make_log(seed: int = 0, days: int = 3, iso: bool = False) -> tuple[list[str], list[Planted]]:
    """Return (log lines, attacks that a correct detector must report)."""
    rng = random.Random(seed)
    start = datetime(2026, 12, 7)  # a Monday
    events: list[tuple[datetime, str]] = []

    def add(t: datetime, msg: str) -> None:
        events.append((t, msg))

    def failed(t, user, ip, invalid=False):
        prefix = "invalid user " if invalid else ""
        add(t, f"Failed password for {prefix}{user} from {ip} port {rng.randint(30000, 65000)} ssh2")

    def accepted(t, user, ip, method="publickey"):
        add(t, f"Accepted {method} for {user} from {ip} port {rng.randint(30000, 65000)} ssh2")

    # --- normal office activity: key logins on weekdays, an occasional mistyped password --------
    for d in range(days):
        day = start + timedelta(days=d)
        if day.weekday() >= 5:
            continue
        for user, ip in STAFF.items():
            for _ in range(rng.randint(1, 3)):
                t = day + timedelta(hours=rng.uniform(8.5, 18), seconds=rng.randint(0, 59))
                if rng.random() < 0.3:  # typo, then success: must NOT look like a compromise
                    failed(t, user, ip)
                    accepted(t + timedelta(seconds=8), user, ip, "password")
                else:
                    accepted(t, user, ip)

    # --- background noise: a few stray failures, each username from fewer than 5 IPs ---------------
    noise_users = ["root", "admin", "user", "test", "oracle", "ubuntu"]
    for k in range(18):
        t = start + timedelta(seconds=rng.randint(0, days * 86400))
        failed(t, noise_users[k % len(noise_users)], f"203.0.113.{100 + k}", invalid=k % 2 == 1)

    planted: list[Planted] = []

    # 1. brute force: 40 tries in ~4 minutes
    ip, t = "192.0.2.10", start + timedelta(days=1, hours=2)
    for i in range(40):
        failed(t + timedelta(seconds=6 * i), "root", ip)
    planted.append(Planted("brute_force", ip))

    # 2. username enumeration: one try each for many names, slowly (stays under the brute-force rule)
    ip, t = "192.0.2.20", start + timedelta(hours=14)
    for i, name in enumerate(SCAN_NAMES):
        failed(t + timedelta(minutes=3 * i), name, ip, invalid=True)
        add(t + timedelta(minutes=3 * i), f"Invalid user {name} from {ip} port 4444")
    planted.append(Planted("user_enumeration", ip))

    # 3. distributed attack on one account from 8 IPs, 2 tries each
    for k in range(8):
        for j in range(2):
            failed(start + timedelta(days=2, hours=k, minutes=j * 30), "deploy", f"192.0.2.{100 + k}")
    planted.append(Planted("distributed_attack", "deploy"))

    # 4. compromise: 12 password guesses for bob, then a successful password login, at night
    ip, t = "192.0.2.66", start + timedelta(days=1, hours=23, minutes=10)
    for i in range(12):
        failed(t + timedelta(seconds=20 * i), "bob", ip)
    accepted(t + timedelta(minutes=5), "bob", ip, "password")
    planted += [Planted("success_after_failures", ip), Planted("off_hours_login", ip), Planted("brute_force", ip)]

    # 5. off-hours login by a staff member (legitimate key, 02:14): low-severity heads-up
    accepted(start + timedelta(days=2, hours=2, minutes=14), "carol", STAFF["carol"])
    planted.append(Planted("off_hours_login", STAFF["carol"]))

    events.sort(key=lambda e: e[0])
    lines = [_line(t, msg, iso, 1000 + i) for i, (t, msg) in enumerate(events)]

    # rsyslog collapses identical consecutive lines; real logs contain this, so ours do too.
    collapsed_t = start + timedelta(days=1, hours=2, minutes=30)
    lines.append(
        _line(
            collapsed_t, "message repeated 3 times: [ Failed password for root from 192.0.2.10 port 5555 ssh2]", iso, 9
        )
    )
    return lines, planted
