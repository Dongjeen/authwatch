"""authwatch /var/log/auth.log [-o report.md] [--json out.json] [--blocklist ips.txt] [--chart hourly.png]"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from .detectors import Rules, analyze
from .parser import parse_file
from .report import ICONS, blocklist, to_json, to_markdown

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="authwatch", description="Find attacks in SSH login logs (auth.log / secure).")
    p.add_argument("logs", nargs="+", type=Path, help="auth.log files (rotated files are fine)")
    p.add_argument("-o", "--out", type=Path, help="write a Markdown report here")
    p.add_argument("--json", type=Path, help="write findings as JSON here")
    p.add_argument("--blocklist", type=Path, help="write IPs worth blocking, one per line")
    p.add_argument("--chart", type=Path, help="save an hourly chart of failed logins (needs matplotlib)")
    p.add_argument("--year", type=int, help="year of the first line, for logs without a year (default: this year)")
    p.add_argument(
        "--brute-force",
        type=int,
        default=Rules.brute_force_attempts,
        metavar="N",
        help="failures from one IP within --window minutes that count as brute force (default 10)",
    )
    p.add_argument("--window", type=int, default=10, metavar="MIN", help="brute-force window in minutes (default 10)")
    p.add_argument("--work-hours", default="8-19", metavar="START-END", help="normal login hours (default 8-19)")
    args = p.parse_args(argv)

    try:
        start, end = (int(x) for x in args.work_hours.split("-"))
        rules = Rules(
            brute_force_attempts=args.brute_force,
            brute_force_window=timedelta(minutes=args.window),
            work_start=start,
            work_end=end,
        )
        events = []
        for path in args.logs:
            events += parse_file(path, args.year)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if not events:
        print("No sshd login lines found. Is this an auth.log (Debian/Ubuntu) or secure (RHEL) file?", file=sys.stderr)
        return EXIT_ERROR

    findings = analyze(events, rules)
    source = ", ".join(str(p) for p in args.logs)

    if args.out:
        args.out.write_text(to_markdown(events, findings, source), encoding="utf-8")
    if args.json:
        args.json.write_text(to_json(events, findings), encoding="utf-8")
    if args.blocklist:
        args.blocklist.write_text("".join(ip + "\n" for ip in blocklist(findings)), encoding="utf-8")
    if args.chart:
        from .chart import hourly_failures  # optional dependency

        hourly_failures(events, args.chart)

    print(f"{len(events):,} login events, {len(findings)} findings")
    for f in findings:
        print(f"  {ICONS[f.severity]} {f.severity:<8} {f.title:<42} {f.subject:<18} {f.detail}")
    # Non-zero exit when something needs attention, so cron or CI can alert on it.
    return EXIT_ALERT if any(f.severity in ("critical", "high") for f in findings) else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
