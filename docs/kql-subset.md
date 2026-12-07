# Supported KQL subset

The interpreter in `src/kqlhunt/kql.py` exists so the hunts can be tested offline. It supports what the hunts in this repository need, and it raises `KQLError` on anything else. Nothing is silently ignored.

| Area | Supported |
|---|---|
| Tabular operators | `where`, `project`, `project-away`, `extend`, `summarize ... by ...`, `order by` / `sort by` (default `desc`, like KQL), `top N by`, `take` / `limit`, `distinct`, `count` |
| Comparison | `==` `!=` `=~` `!~` `<` `>` `<=` `>=` `between (a .. b)` |
| String | `has`, `!has`, `has_any (...)`, `contains`, `!contains`, `contains_cs`, `startswith`, `!startswith`, `endswith`, `matches regex` |
| Sets | `in`, `!in`, `in~`, `!in~` |
| Logic and arithmetic | `and`, `or`, `not(...)`, `+ - * /` (timespan / timespan gives a number, e.g. `(Last - First) / 1s`) |
| Scalar functions | `ago()`, `now()`, `bin()`, `datetime()`, `todatetime()`, `tolower()`, `toupper()`, `strlen()`, `isempty()`, `isnotempty()`, `tostring()`, `toint()`, `iff()`, `strcat()` |
| Aggregations | `count()`, `countif()`, `dcount()`, `min()`, `max()`, `sum()`, `avg()`, `make_set()` |
| Literals | strings `'..'` `".."` `@'..'`, ints, floats, timespans (`30s`, `5m`, `1h`, `7d`, `100ms`), `true`/`false` |

Not supported (yet): `join`, `union`, `let`, `mv-expand`, `parse`, `make-series`, `dynamic()`, `arg_max()`.

## Semantics worth knowing
- `has` matches whole terms, case-insensitive: `has "enc"` matches `-enc` but not `encode`. `contains` matches substrings.
- `dcount()` here is exact. In Kusto it is an estimate, which makes no difference at lab-data sizes.
- `ago()` is anchored to `--now` (default: latest event in the data), so results are reproducible in CI.
- Summarize column names follow KQL: `count_`, `dcount_X`, `max_X`; `bin(Timestamp, 1h)` in `by` keeps the name `Timestamp`.
