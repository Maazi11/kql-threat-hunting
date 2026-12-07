"""Render hunt results as JSON, Markdown and a self-contained HTML report."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .hunts import HuntResult, hosts_by_hunt_count
from .kql import format_value, rows_for_output


def to_json(results: list[HuntResult], now: datetime) -> str:
    return json.dumps({
        "tool": f"kqlhunt {__version__}",
        "now": format_value(now),
        "hunts": [{
            "id": r.hunt.id, "title": r.hunt.title, "severity": r.hunt.severity, "attack": r.hunt.attack,
            "table": r.hunt.table, "hits": len(r.rows), "rows": rows_for_output(r.rows),
        } for r in results],
        "hosts": [{"host": h, "hunts": ids} for h, ids in hosts_by_hunt_count(results)],
    }, indent=2)


def to_markdown(results: list[HuntResult], now: datetime) -> str:
    lines = [f"# Hunt results (data up to {format_value(now)})", "",
             "| Hunt | Severity | ATT&CK | Hits |", "|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r.hunt.id} {r.hunt.title} | {r.hunt.severity} | {', '.join(r.hunt.attack)} | {len(r.rows)} |")
    hosts = hosts_by_hunt_count(results)
    if hosts:
        lines += ["", "## Hosts by number of hunts that matched", ""]
        lines += [f"- **{h}**: {', '.join(ids)}" for h, ids in hosts]
    return "\n".join(lines) + "\n"


def to_html(results: list[HuntResult], now: datetime) -> str:
    env = Environment(loader=PackageLoader("kqlhunt", "templates"), autoescape=select_autoescape(["html", "j2"]))
    return env.get_template("report.html.j2").render(
        results=results, now=format_value(now), version=__version__,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        hosts=hosts_by_hunt_count(results), rows_for_output=rows_for_output,
        total_hits=sum(len(r.rows) for r in results), hunts_hit=sum(1 for r in results if r.hit),
    )


def write_reports(results: list[HuntResult], now: datetime, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, text in [("hunt-results.json", to_json(results, now)), ("hunt-results.md", to_markdown(results, now)),
                       ("hunt-report.html", to_html(results, now))]:
        p = out_dir / name
        p.write_text(text, encoding="utf-8")
        paths.append(p)
    return paths
