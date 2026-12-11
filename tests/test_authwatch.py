import json
from datetime import datetime, timedelta

import pytest

from authwatch import detectors as D
from authwatch.cli import EXIT_ALERT, EXIT_ERROR, EXIT_OK, main
from authwatch.parser import ACCEPTED, FAILED, INVALID_USER, parse_lines
from authwatch.report import blocklist, to_json, to_markdown
from authwatch.synthetic import STAFF, make_log


def stamp(t: datetime) -> str:
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S}"  # syslog style, portable (no %e)


# --- parser ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line, kind, user, ip",
    [
        (
            "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2",
            FAILED,
            "webmaster",
            "173.234.31.186",
        ),
        (
            "Dec 10 07:07:38 LabSZ sshd[24206]: Failed password for root from 112.95.230.3 port 49960 ssh2",
            FAILED,
            "root",
            "112.95.230.3",
        ),
        (
            "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2",
            ACCEPTED,
            "fztu",
            "119.137.62.142",
        ),
        (
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186",
            INVALID_USER,
            "webmaster",
            "173.234.31.186",
        ),
        (
            "2026-12-10T06:55:46.123456+09:00 web-01 sshd[1]: Accepted publickey for alice from 2001:db8::5 port 22 ssh2",
            ACCEPTED,
            "alice",
            "2001:db8::5",
        ),
        (
            "2026-12-10T06:55:46.123456+09:00 web-01 sshd-session[7]: Failed publickey for git from 192.0.2.1 port 22 ssh2",
            FAILED,
            "git",
            "192.0.2.1",
        ),
    ],
)
def test_parses_real_world_line_shapes(line, kind, user, ip):
    (event,) = parse_lines([line], year=2015)
    assert (event.kind, event.user, event.ip) == (kind, user, ip)


def test_ignores_unrelated_lines():
    lines = [
        "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 1.2.3.4: 11: Bye Bye [preauth]",
        "Dec 10 06:55:46 LabSZ CRON[1]: pam_unix(cron:session): session opened for user root",
        "garbage",
        "",
    ]
    assert list(parse_lines(lines)) == []


def test_message_repeated_is_expanded():
    line = "Dec 10 06:55:50 host sshd[1]: message repeated 5 times: [ Failed password for root from 192.0.2.9 port 22 ssh2]"
    events = list(parse_lines([line], year=2026))
    assert len(events) == 5 and all(e.kind == FAILED and e.ip == "192.0.2.9" for e in events)


def test_year_rolls_over_from_december_to_january():
    lines = [
        "Dec 31 23:59:59 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        "Jan  1 00:00:05 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
    ]
    a, b = parse_lines(lines, year=2026)
    assert (a.time.year, b.time.year) == (2026, 2027)


# --- detectors on planted attacks ---------------------------------------------------------------


@pytest.mark.parametrize("seed", range(10))
@pytest.mark.parametrize("iso", [False, True])
def test_finds_every_planted_attack_and_nothing_else(seed, iso):
    lines, planted = make_log(seed, iso=iso)
    findings = D.analyze(list(parse_lines(lines, year=2026)))
    assert {(f.rule, f.subject) for f in findings} == {(p.rule, p.subject) for p in planted}


def test_typo_then_success_is_not_a_compromise():
    t = datetime(2026, 12, 8, 10)
    lines = [
        f"{stamp(t + timedelta(seconds=i))} h sshd[1]: Failed password for alice from {STAFF['alice']} port 1 ssh2"
        for i in range(2)
    ] + [f"{stamp(t + timedelta(seconds=9))} h sshd[1]: Accepted password for alice from {STAFF['alice']} port 1 ssh2"]
    assert D.analyze(list(parse_lines(lines, year=2026))) == []


def _burst(n: int, minutes_apart: float, ip="192.0.2.50"):
    t = datetime(2026, 12, 8, 3)
    return [
        f"{stamp(t + timedelta(minutes=minutes_apart * i))} h sshd[1]: Failed password for root from {ip} port 1 ssh2"
        for i in range(n)
    ]


def test_brute_force_threshold_and_window():
    assert any(f.rule == "brute_force" for f in D.analyze(list(parse_lines(_burst(10, 0.5), year=2026))))
    # The same 10 attempts spread over 3 hours is not a brute-force burst.
    assert not any(f.rule == "brute_force" for f in D.analyze(list(parse_lines(_burst(10, 20), year=2026))))


def test_custom_rules():
    rules = D.Rules(brute_force_attempts=3, brute_force_window=timedelta(minutes=1))
    assert any(f.rule == "brute_force" for f in D.analyze(list(parse_lines(_burst(3, 0.2), year=2026)), rules))


def test_findings_sorted_by_severity():
    lines, _ = make_log(1)
    findings = D.analyze(list(parse_lines(lines, year=2026)))
    ranks = [D.SEVERITY_ORDER[f.severity] for f in findings]
    assert ranks == sorted(ranks) and findings[0].severity == "critical"


# --- reports and CLI ------------------------------------------------------------------------------


def test_blocklist_contains_attackers_not_staff():
    lines, _ = make_log(2)
    ips = blocklist(D.analyze(list(parse_lines(lines, year=2026))))
    assert {"192.0.2.10", "192.0.2.20", "192.0.2.66"} <= set(ips)
    assert not set(STAFF.values()) & set(ips)


def test_markdown_and_json_reports():
    lines, _ = make_log(3)
    events = list(parse_lines(lines, year=2026))
    findings = D.analyze(events)
    md = to_markdown(events, findings, "auth.log")
    assert "## Findings" in md and "192.0.2.66" in md and "## What to do" in md
    data = json.loads(to_json(events, findings))
    assert data["summary"]["successful_logins"] > 0 and data["findings"][0]["severity"] == "critical"


def test_cli_end_to_end(tmp_path, capsys):
    lines, _ = make_log(4)
    log = tmp_path / "auth.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out, js, bl = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "block.txt"
    code = main([str(log), "--year", "2026", "-o", str(out), "--json", str(js), "--blocklist", str(bl)])
    assert code == EXIT_ALERT  # critical/high findings present
    assert out.exists() and js.exists() and "192.0.2.10" in bl.read_text()
    assert "critical" in capsys.readouterr().out


def test_cli_quiet_log_exits_zero(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(f"Dec  8 10:00:00 h sshd[1]: Accepted publickey for alice from {STAFF['alice']} port 1 ssh2\n")
    assert main([str(log), "--year", "2026"]) == EXIT_OK


def test_cli_rejects_non_auth_log(tmp_path):
    log = tmp_path / "nginx.log"
    log.write_text('127.0.0.1 - - [10/Dec/2026:06:55:46 +0000] "GET / HTTP/1.1" 200 612\n')
    assert main([str(log)]) == EXIT_ERROR
