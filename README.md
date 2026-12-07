# KQL Threat Hunting

![CI](https://github.com/Maazi11/kql-threat-hunting/actions/workflows/ci.yml/badge.svg)

Eight threat-hunting queries in **KQL** for Microsoft Defender XDR Advanced Hunting and Microsoft Sentinel. Each one is tested offline in CI against synthetic Defender-style tables, using a small KQL interpreter I wrote in Python.

The idea: treat hunts like code. Every query has to find the planted attack in the lab data **and** stay quiet on benign activity that looks like it (SCCM's encoded PowerShell, `certutil -hashfile`, help-desk group changes, backup agents, hourly update checks).

![Report overview](screenshots/report-overview.png)

## The hunts

| ID | Hunt | ATT&CK | Table |
|---|---|---|---|
| H01 | Office app spawns encoded PowerShell | T1566.001, T1059.001, T1027 | DeviceProcessEvents |
| H02 | certutil used to download a file | T1105, T1140 | DeviceProcessEvents |
| H03 | LSASS dump via `comsvcs.dll MiniDump` | T1003.001 | DeviceProcessEvents |
| H04 | Account added to local Administrators | T1098, T1136.001 | DeviceProcessEvents |
| H05 | Volume shadow copies deleted | T1490 | DeviceProcessEvents |
| H06 | Password spray: one source, many accounts | T1110.003 | DeviceLogonEvents |
| H07 | C2 beaconing candidates (frequent, steady connections) | T1071.001, T1573 | DeviceNetworkEvents |
| H08 | Rare parent-child process pairs (stack counting) | T1059, T1204.002 | DeviceProcessEvents |

Each `.kql` file in [`hunts/`](hunts) starts with a header (id, title, ATT&CK, severity, table, description) followed by the query, so it can be pasted straight into Advanced Hunting.

Example, H06:

```kql
DeviceLogonEvents
| where Timestamp > ago(7d)
| where ActionType == "LogonFailed" and isnotempty(RemoteIP)
| summarize FailedAccounts = dcount(AccountName), Attempts = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by RemoteIP, DeviceName, Window = bin(Timestamp, 30m)
| where FailedAccounts >= 10
| order by FailedAccounts desc
```

A brute-force rule counts failures per account. A spray stays under that by trying one password against many accounts, so this hunt counts distinct accounts per source instead.

## Results on the lab data

```
HIT H03  critical    1 row(s)  LSASS memory dump via comsvcs.dll MiniDump
HIT H05  critical    1 row(s)  Volume shadow copies deleted
HIT H01  high        1 row(s)  Office application spawns encoded PowerShell
HIT H02  high        1 row(s)  certutil used to download a file
HIT H04  high        1 row(s)  Account added to the local Administrators group
HIT H06  high        1 row(s)  Password spray: one source, many accounts
HIT H07  medium      1 row(s)  C2 beaconing candidates (frequent, steady connections)
HIT H08  low         8 row(s)  Rare parent-child process pairs (stack counting)
```

- **WS-FIN-07** (user a.weber) matched 6 of 8 hunts: macro → encoded download cradle → certutil download → beacon every ~300 s → LSASS dump → backdoor admin → shadow copies deleted.
- **DC-01**: 15 accounts sprayed from 203.0.113.45 in under two minutes.
- H08 returns 5 attack-related pairs plus 3 harmless admin one-offs. That's normal for stack counting: it gives a human a short list to review, not a verdict.

The full walk-through is in [docs/investigation-notes.md](docs/investigation-notes.md).

| | |
|---|---|
| ![Beaconing](screenshots/hunt-beaconing.png) | ![Office PowerShell](screenshots/hunt-office-powershell.png) |

## Run it

```bash
pip install -e ".[dev]"
kqlhunt list
kqlhunt run --out reports          # HTML + Markdown + JSON reports
kqlhunt query "DeviceProcessEvents | where FileName =~ 'net.exe' | project Timestamp, DeviceName, ProcessCommandLine"
kqlhunt query @hunts/H07-beaconing.kql
pytest -v                          # 46 tests
```

`ago()` is anchored to the latest event in the data (or `--now 2026-12-05T00:00:00Z`), so results are reproducible.

## How it's built

```
hunts/                 8 hunting queries (.kql with metadata header)
data/                  synthetic DeviceProcessEvents / DeviceNetworkEvents / DeviceLogonEvents (JSONL)
scripts/               deterministic dataset generator (fixed seed)
src/kqlhunt/kql.py     KQL subset: lexer, parser, evaluator
src/kqlhunt/hunts.py   hunt loader, runner, host correlation
src/kqlhunt/report.py  HTML (autoescaped) / Markdown / JSON reports
tests/                 engine semantics, per-hunt expectations, CLI, report escaping
```

The interpreter supports `where`, `project`, `extend`, `summarize` (count, dcount, countif, min, max, sum, avg, make_set), `bin`, `ago`, `has` / `has_any` / `contains` / `in~` / `matches regex`, ordering and more. The full list is in [docs/kql-subset.md](docs/kql-subset.md). Anything outside the subset (e.g. `join`) raises an error instead of returning wrong results.

## Limits

- **All data is synthetic** (RFC 5737 IPs, fictional CORP domain). The results prove the query logic, not a real-world detection rate.
- The interpreter is a subset of KQL. The queries use standard Advanced Hunting column names; running them in a real Defender or Sentinel tenant is the next validation step.
- Thresholds are tuned for the lab. In production they'd be tuned against a baseline.

## Related projects

- [sigma-detection-ir-lab](https://github.com/Maazi11/sigma-detection-ir-lab): the same WS-FIN-07 scenario as Sigma rules on Sysmon data, with incident grouping and a NIST 800-61 report
- [auth-log-attack-detector](https://github.com/Maazi11/auth-log-attack-detector): brute force, spraying and persistence in Linux auth.log and Windows Security events
- [network-traffic-analyzer](https://github.com/Maazi11/network-traffic-analyzer): beaconing and DNS tunnelling from pcaps

## License

MIT
