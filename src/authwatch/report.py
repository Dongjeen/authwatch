"""Turn findings into a Markdown report, JSON, and a plain blocklist."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime

from .detectors import Finding
from .parser import ACCEPTED, FAILED, Event

ICONS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}


def summary(events: list[Event], findings: list[Finding]) -> dict:
    failed = [e for e in events if e.kind == FAILED]
    accepted = [e for e in events if e.kind == ACCEPTED]
    return {
        "period": [min(e.time for e in events).isoformat(), max(e.time for e in events).isoformat()]
        if events
        else None,
        "failed_logins": len(failed),
        "successful_logins": len(accepted),
        "attacking_ips": len({e.ip for e in failed}),
        "usernames_tried": len({e.user for e in failed}),
        "findings": dict(Counter(f.severity for f in findings)),
        "top_ips": Counter(e.ip for e in failed).most_common(10),
        "top_usernames": Counter(e.user for e in failed).most_common(10),
    }


def blocklist(findings: list[Finding]) -> list[str]:
    """IPs worth blocking: anything behind a critical/high/medium IP-based finding."""
    ips = {
        f.subject
        for f in findings
        if f.severity in ("critical", "high", "medium")
        and f.rule in ("brute_force", "user_enumeration", "success_after_failures")
    }
    return sorted(ips)


def to_json(events: list[Event], findings: list[Finding]) -> str:
    def default(o):
        if isinstance(o, datetime):
            return o.isoformat()
        raise TypeError(o)

    return json.dumps(
        {"summary": summary(events, findings), "findings": [asdict(f) for f in findings]},
        default=default,
        ensure_ascii=False,
        indent=2,
    )


def to_markdown(events: list[Event], findings: list[Finding], source: str = "") -> str:
    s = summary(events, findings)
    lines = ["# SSH login report", ""]
    if source:
        lines.append(f"- Source: `{source}`")
    if s["period"]:
        lines.append(f"- Period: {s['period'][0][:16].replace('T', ' ')} → {s['period'][1][:16].replace('T', ' ')}")
    lines += [
        f"- Failed logins: **{s['failed_logins']:,}** from **{s['attacking_ips']}** IPs, "
        f"against **{s['usernames_tried']}** usernames",
        f"- Successful logins: **{s['successful_logins']}**",
        "- Findings: "
        + (
            ", ".join(
                f"{ICONS[k]} {k} {v}" for k, v in sorted(s["findings"].items(), key=lambda kv: list(ICONS).index(kv[0]))
            )
            or "none"
        ),
        "",
    ]

    if findings:
        lines += ["## Findings", "", "| | Finding | Subject | Detail | When |", "|---|---|---|---|---|"]
        for f in findings:
            when = f"{f.first_seen:%m-%d %H:%M}" + ("" if f.first_seen == f.last_seen else f" → {f.last_seen:%H:%M}")
            lines.append(f"| {ICONS[f.severity]} | {f.title} | `{f.subject}` | {f.detail} | {when} |")
        lines += ["", "## What to do", ""]
        seen = set()
        for f in findings:
            key = (f.rule, f.subject)
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"- {ICONS[f.severity]} **{f.subject}**: {f.action}")
        lines.append("")

    lines += ["## Top sources of failed logins", "", "| IP | Failures |", "|---|---|"]
    lines += [f"| `{ip}` | {n} |" for ip, n in s["top_ips"]]
    lines += ["", "## Most-tried usernames", "", "| Username | Failures |", "|---|---|"]
    lines += [f"| `{u}` | {n} |" for u, n in s["top_usernames"]]
    return "\n".join(lines) + "\n"
