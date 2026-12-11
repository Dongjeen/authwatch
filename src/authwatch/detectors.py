"""Detection rules. Each rule looks at parsed events and returns Findings.

Thresholds live in Rules so that they are visible, documented, and easy to tune per server.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parser import ACCEPTED, FAILED, Event

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Rules:
    brute_force_attempts: int = 10  # failures from one IP ...
    brute_force_window: timedelta = timedelta(minutes=10)  # ... within this time
    enumeration_users: int = 5  # distinct usernames tried by one IP
    distributed_ips: int = 5  # distinct IPs failing against one username
    compromise_failures: int = 5  # failures from an IP before it logs in successfully ...
    compromise_lookback: timedelta = timedelta(hours=24)  # ... within this time
    work_start: int = 8  # successful logins outside these hours (or on weekends) are flagged
    work_end: int = 19


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    subject: str  # the IP or username the finding is about
    detail: str
    first_seen: datetime
    last_seen: datetime
    count: int
    action: str
    evidence: list[int] = field(default_factory=list)  # line numbers in the log

    def sort_key(self):
        return (SEVERITY_ORDER[self.severity], -self.count, self.subject)


def _failures_by_ip(events: list[Event]) -> dict[str, list[Event]]:
    out: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == FAILED:
            out[e.ip].append(e)
    return out


def brute_force(events: list[Event], rules: Rules) -> list[Finding]:
    """Many failures from one IP in a short time: someone guessing passwords."""
    findings = []
    for ip, fails in _failures_by_ip(events).items():
        window: deque[Event] = deque()
        best: list[Event] = []
        for e in sorted(fails, key=lambda e: e.time):  # sliding window over time
            window.append(e)
            while e.time - window[0].time > rules.brute_force_window:
                window.popleft()
            if len(window) > len(best):
                best = list(window)
        if len(best) >= rules.brute_force_attempts:
            minutes = max((best[-1].time - best[0].time).total_seconds() / 60, 1 / 60)
            findings.append(
                Finding(
                    rule="brute_force",
                    severity="high",
                    title="Brute-force password guessing",
                    subject=ip,
                    detail=f"{len(best)} failed logins within {minutes:.0f} min ({len(fails)} in total)",
                    first_seen=fails[0].time,
                    last_seen=fails[-1].time,
                    count=len(fails),
                    action=f"Block the IP (e.g. `sudo ufw deny from {ip}`) and enable fail2ban for sshd.",
                    evidence=[e.line_no for e in best[:5]],
                )
            )
    return findings


def user_enumeration(events: list[Event], rules: Rules) -> list[Finding]:
    """One IP trying many different usernames: looking for any account that exists."""
    findings = []
    for ip, fails in _failures_by_ip(events).items():
        users = sorted({e.user for e in fails})
        if len(users) >= rules.enumeration_users:
            shown = ", ".join(users[:8]) + (" …" if len(users) > 8 else "")
            findings.append(
                Finding(
                    rule="user_enumeration",
                    severity="medium",
                    title="Username enumeration",
                    subject=ip,
                    detail=f"{len(users)} different usernames tried: {shown}",
                    first_seen=fails[0].time,
                    last_seen=fails[-1].time,
                    count=len(users),
                    action="Use key-only SSH (`PasswordAuthentication no`) so guessed usernames are useless.",
                    evidence=[e.line_no for e in fails[:5]],
                )
            )
    return findings


def distributed_attack(events: list[Event], rules: Rules) -> list[Finding]:
    """One username attacked from many IPs: a botnet, which per-IP blocking won't stop."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == FAILED:
            by_user[e.user].append(e)
    findings = []
    for user, fails in by_user.items():
        ips = {e.ip for e in fails}
        if len(ips) >= rules.distributed_ips:
            findings.append(
                Finding(
                    rule="distributed_attack",
                    severity="medium" if user != "root" else "high",
                    title="Same account attacked from many IPs",
                    subject=user,
                    detail=f"{len(fails)} failures from {len(ips)} different IPs",
                    first_seen=fails[0].time,
                    last_seen=fails[-1].time,
                    count=len(ips),
                    action=(
                        "Disable direct root login (`PermitRootLogin no`)."
                        if user == "root"
                        else f"Check that '{user}' has a strong password or key-only login; consider MFA."
                    ),
                    evidence=[e.line_no for e in fails[:5]],
                )
            )
    return findings


def success_after_failures(events: list[Event], rules: Rules) -> list[Finding]:
    """An IP that failed repeatedly and then got in: the password may have been guessed."""
    findings = []
    recent: dict[str, deque[Event]] = defaultdict(deque)
    for e in sorted(events, key=lambda e: e.time):
        q = recent[e.ip]
        while q and e.time - q[0].time > rules.compromise_lookback:
            q.popleft()
        if e.kind == FAILED:
            q.append(e)
        elif e.kind == ACCEPTED and len(q) >= rules.compromise_failures:
            findings.append(
                Finding(
                    rule="success_after_failures",
                    severity="critical",
                    title="Successful login after repeated failures",
                    subject=e.ip,
                    detail=f"'{e.user}' logged in via {e.method} after {len(q)} failures from the same IP",
                    first_seen=q[0].time,
                    last_seen=e.time,
                    count=len(q),
                    action=(
                        f"Treat '{e.user}' as compromised: lock the account, rotate its credentials, "
                        "and review what the session did (`last`, shell history, new SSH keys)."
                    ),
                    evidence=[q[-1].line_no, e.line_no],
                )
            )
            q.clear()
    return findings


def off_hours_login(events: list[Event], rules: Rules) -> list[Finding]:
    """Successful logins at night or on weekends: often fine, but worth a glance."""
    findings = []
    for e in events:
        if e.kind != ACCEPTED:
            continue
        weekend = e.time.weekday() >= 5
        night = not rules.work_start <= e.time.hour < rules.work_end
        if weekend or night:
            when = "weekend" if weekend else "outside working hours"
            findings.append(
                Finding(
                    rule="off_hours_login",
                    severity="low",
                    title="Login outside working hours",
                    subject=e.ip,
                    detail=f"'{e.user}' logged in {when} ({e.time:%a %H:%M}) via {e.method}",
                    first_seen=e.time,
                    last_seen=e.time,
                    count=1,
                    action=f"Confirm with '{e.user}' that this was them.",
                    evidence=[e.line_no],
                )
            )
    return findings


ALL_RULES = [success_after_failures, brute_force, distributed_attack, user_enumeration, off_hours_login]


def analyze(events: list[Event], rules: Rules | None = None) -> list[Finding]:
    rules = rules or Rules()
    events = sorted(events, key=lambda e: (e.time, e.line_no))
    findings = [f for rule in ALL_RULES for f in rule(events, rules)]
    return sorted(findings, key=Finding.sort_key)
