"""Load hunting queries (.kql files with a // key: value header) and the JSONL tables they run on."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .kql import parse, parse_datetime, run_query

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Hunt:
    id: str
    title: str
    attack: list[str]
    severity: str
    table: str
    description: str
    query: str
    path: Path


@dataclass
class HuntResult:
    hunt: Hunt
    rows: list[dict] = field(default_factory=list)

    @property
    def hit(self) -> bool:
        return bool(self.rows)


def load_hunt(path: Path) -> Hunt:
    meta: dict[str, str] = {}
    last = None
    body = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("//") and not body:
            text = s[2:].strip()
            if ":" in text and text.split(":", 1)[0].strip().isidentifier():
                key, value = text.split(":", 1)
                last = key.strip().lower()
                meta[last] = value.strip()
            elif last:
                meta[last] += " " + text
            continue
        body.append(line)
    query = "\n".join(body).strip()
    missing = {"id", "title", "attack", "severity", "table"} - meta.keys()
    if missing:
        raise ValueError(f"{path.name}: missing header field(s): {', '.join(sorted(missing))}")
    table, _ = parse(query)  # syntax check at load time
    if table != meta["table"]:
        raise ValueError(f"{path.name}: header says table {meta['table']} but the query reads {table}")
    severity = meta["severity"].lower()
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"{path.name}: unknown severity {severity!r}")
    return Hunt(id=meta["id"], title=meta["title"], attack=[t.strip() for t in meta["attack"].split(",")],
                severity=severity, table=table, description=meta.get("description", ""), query=query, path=path)


def load_hunts(directory: Path) -> list[Hunt]:
    hunts = [load_hunt(p) for p in sorted(Path(directory).glob("*.kql"))]
    ids = [h.id for h in hunts]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate hunt ids: {', '.join(sorted(dupes))}")
    return hunts


def load_tables(directory: Path) -> dict[str, list[dict]]:
    tables: dict[str, list[dict]] = {}
    for path in sorted(Path(directory).glob("*.jsonl")):
        rows = []
        with path.open(encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path.name}:{n}: invalid JSON ({exc.msg})") from None
                if isinstance(row.get("Timestamp"), str):
                    row["Timestamp"] = parse_datetime(row["Timestamp"])
                rows.append(row)
        tables[path.stem] = rows
    if not tables:
        raise ValueError(f"no .jsonl tables found in {directory}")
    return tables


def latest_timestamp(tables: dict[str, list[dict]]) -> datetime:
    stamps = [r["Timestamp"] for rows in tables.values() for r in rows if isinstance(r.get("Timestamp"), datetime)]
    if not stamps:
        raise ValueError("tables contain no Timestamp values")
    return max(stamps)


def run_hunts(hunts: list[Hunt], tables: dict[str, list[dict]], now: datetime) -> list[HuntResult]:
    results = [HuntResult(h, run_query(h.query, tables, now)) for h in hunts]
    return sorted(results, key=lambda r: (SEVERITY_ORDER[r.hunt.severity], r.hunt.id))


def hosts_by_hunt_count(results: list[HuntResult]) -> list[tuple[str, list[str]]]:
    """Which hosts were hit by which hunts, most-hit first. Hunts without a DeviceName column are skipped."""
    hits: dict[str, set[str]] = {}
    for res in results:
        for row in res.rows:
            host = row.get("DeviceName")
            if host:
                hits.setdefault(host, set()).add(res.hunt.id)
    return sorted(((h, sorted(ids)) for h, ids in hits.items()), key=lambda x: (-len(x[1]), x[0]))
