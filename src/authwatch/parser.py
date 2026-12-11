"""Read sshd lines from a Linux auth log into simple Event objects.

Handles the two timestamp styles found on real servers:

    Dec 10 06:55:46 host sshd[24200]: Failed password for root from 1.2.3.4 port 22 ssh2       (classic syslog)
    2026-12-10T06:55:46.123456+09:00 host sshd[24200]: Failed password for root from ...       (Ubuntu 24.04+)

and rsyslog's de-duplication line, which hides repeated attempts:

    Dec 10 06:55:50 host sshd[24200]: message repeated 5 times: [ Failed password for root from 1.2.3.4 ... ]
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime

FAILED = "failed"  # wrong password / key for a user
ACCEPTED = "accepted"  # successful login
INVALID_USER = "invalid_user"  # the username does not exist on the server

_CLASSIC = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<rest>.*)$"
)
_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)? (?P<host>\S+) (?P<rest>.*)$"
)
_SSHD = re.compile(r"^sshd(?:-session)?\[\d+\]: (?P<msg>.*)$")
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*?) ?\]$")

_MESSAGES = [
    (FAILED, re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+) port \d+")),
    (ACCEPTED, re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+")),
    (INVALID_USER, re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)")),
]
_MONTHS = {
    m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)
}


@dataclass(frozen=True)
class Event:
    time: datetime
    kind: str  # FAILED | ACCEPTED | INVALID_USER
    ip: str
    user: str
    host: str
    method: str = ""  # for ACCEPTED: password / publickey / ...
    line_no: int = 0


def _match_message(msg: str) -> tuple[str, re.Match] | None:
    for kind, pattern in _MESSAGES:
        m = pattern.match(msg)
        if m:
            return kind, m
    return None


def parse_lines(lines: Iterable[str], year: int | None = None) -> Iterator[Event]:
    """Yield one Event per login-related sshd message. Unrelated lines are skipped.

    Classic syslog timestamps have no year. `year` is the year of the first line
    (default: the current year), and it is bumped when the month wraps from Dec to Jan.
    """
    year = year or datetime.now().year
    last_month = None
    for line_no, raw in enumerate(lines, 1):
        line = raw.rstrip("\n")
        m = _ISO.match(line)
        if m:
            when = datetime.fromisoformat(m["ts"])
        else:
            m = _CLASSIC.match(line)
            if not m or m["mon"] not in _MONTHS:
                continue
            month = _MONTHS[m["mon"]]
            if last_month is not None and month < last_month - 6:  # Dec -> Jan: new year
                year += 1
            last_month = month
            when = datetime.strptime(f"{year}-{month:02d}-{int(m['day']):02d} {m['time']}", "%Y-%m-%d %H:%M:%S")

        sshd = _SSHD.match(m["rest"])
        if not sshd:
            continue
        msg, repeats = sshd["msg"], 1
        rep = _REPEATED.match(msg)
        if rep:
            msg, repeats = rep["msg"], int(rep["n"])

        matched = _match_message(msg)
        if not matched:
            continue
        kind, fields = matched
        event = Event(
            time=when,
            kind=kind,
            ip=fields["ip"],
            user=fields["user"] or "(empty)",
            host=m["host"],
            method=fields.groupdict().get("method") or "",
            line_no=line_no,
        )
        for _ in range(repeats):
            yield event


def parse_file(path, year: int | None = None) -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as f:
        return list(parse_lines(f, year))
