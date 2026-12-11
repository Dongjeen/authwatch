"""Optional chart: failed logins per hour, the attacks visible as spikes. Needs matplotlib."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path

from .parser import FAILED, Event


def hourly_failures(events: list[Event], path: Path, top: int = 3) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.dates as mdates
    import matplotlib.pyplot as plt

    failed = [e for e in events if e.kind == FAILED]
    if not failed:
        return
    hour = lambda e: e.time.replace(minute=0, second=0, microsecond=0)  # noqa: E731
    top_ips = [ip for ip, _ in Counter(e.ip for e in failed).most_common(top)]
    hours = sorted({hour(e) for e in failed})
    hours = [datetime.fromordinal(1)] if not hours else hours
    span = range(int((hours[-1] - hours[0]).total_seconds() // 3600) + 1)
    axis = [hours[0].replace() + __import__("datetime").timedelta(hours=h) for h in span]

    colors = ["#257de0", "#f47230", "#00a37a"]  # fixed categorical order; "other" in neutral grey
    series = [(ip, Counter(hour(e) for e in failed if e.ip == ip)) for ip in top_ips]
    other = Counter(hour(e) for e in failed if e.ip not in top_ips)

    fig, ax = plt.subplots(figsize=(10, 4))
    bottom = [0] * len(axis)
    for (label, counts), color in [*zip(series, colors, strict=False), (("other IPs", other), "#b8b8b8")]:
        values = [counts.get(h, 0) for h in axis]
        ax.bar(axis, values, bottom=bottom, width=0.035, color=color, label=label, edgecolor="white", linewidth=0.5)
        bottom = [b + v for b, v in zip(bottom, values, strict=True)]
    ax.set_ylabel("Failed logins per hour")
    ax.set_title("Failed SSH logins by hour and source", loc="left", fontweight="bold", pad=30)
    # Legend above the plot, so it never covers the tallest bars (the attacks are the point).
    ax.legend(frameon=False, ncol=4, loc="lower left", bbox_to_anchor=(0, 1.0), borderaxespad=0.2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", color="#e6e6e6")
    ax.set_axisbelow(True)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%m-%d %H:00"))
    fig.autofmt_xdate()
    fig.savefig(path, dpi=150, bbox_inches="tight", facecolor="white")
    plt.close(fig)
