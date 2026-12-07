"""Command line interface: kqlhunt list | run | query."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .hunts import latest_timestamp, load_hunts, load_tables, run_hunts
from .kql import KQLError, parse_datetime, rows_for_output, run_query
from .report import write_reports


def _table(rows: list[dict], limit: int = 20) -> str:
    rows = rows_for_output(rows)[:limit]
    if not rows:
        return "(no rows)"
    cols = list(rows[0].keys())
    widths = {c: min(60, max(len(c), *(len(str(r.get(c, ""))) for r in rows))) for c in cols}
    line = "  ".join(c.ljust(widths[c]) for c in cols)
    out = [line, "  ".join("-" * widths[c] for c in cols)]
    for r in rows:
        out.append("  ".join(str(r.get(c, ""))[: widths[c]].ljust(widths[c]) for c in cols))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="kqlhunt", description="Run KQL threat-hunting queries against local JSONL tables.")
    ap.add_argument("--data", type=Path, default=Path("data"), help="folder with <Table>.jsonl files")
    ap.add_argument("--hunts", type=Path, default=Path("hunts"), help="folder with .kql hunt files")
    ap.add_argument("--now", help="anchor for ago(), ISO 8601 (default: latest Timestamp in the data)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list hunts")
    run = sub.add_parser("run", help="run all hunts and write reports")
    run.add_argument("--out", type=Path, default=Path("reports"))
    q = sub.add_parser("query", help="run one ad-hoc KQL query")
    q.add_argument("kql", help="query text, or @file.kql")
    q.add_argument("--limit", type=int, default=20)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "list":
            for h in load_hunts(args.hunts):
                print(f"{h.id}  {h.severity:<8}  {', '.join(h.attack):<26}  {h.title}")
            return 0
        tables = load_tables(args.data)
        now = parse_datetime(args.now) if args.now else latest_timestamp(tables)
        if args.cmd == "query":
            text = Path(args.kql[1:]).read_text(encoding="utf-8") if args.kql.startswith("@") else args.kql
            rows = run_query(text, tables, now)
            print(_table(rows, args.limit))
            print(f"\n{len(rows)} row(s)")
            return 0
        results = run_hunts(load_hunts(args.hunts), tables, now)
        for r in results:
            mark = "HIT " if r.hit else "    "
            print(f"{mark}{r.hunt.id}  {r.hunt.severity:<8}  {len(r.rows):>3} row(s)  {r.hunt.title}")
        for p in write_reports(results, now, args.out):
            print(f"wrote {p}")
        return 0
    except (KQLError, ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
