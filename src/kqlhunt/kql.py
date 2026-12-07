"""A small, dependency-free interpreter for a subset of the Kusto Query Language (KQL).

It exists so the hunting queries in this repository can be tested offline, in CI, against
synthetic Microsoft Defender XDR style tables. It is not a full KQL implementation: the
supported operators and functions are listed in docs/kql-subset.md, and anything outside
that subset raises KQLError instead of being silently ignored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable


class KQLError(Exception):
    """Raised for syntax errors and for features outside the supported subset."""


# --------------------------------------------------------------------------- values

_SPAN_UNITS = {"d": 86400.0, "h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001}


def parse_datetime(value: str) -> datetime:
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?)(?:\.(\d+))?)?(.*)$", v)
    if not m:
        raise KQLError(f"invalid datetime literal: {value!r}")
    day, clock, frac, offset = m.groups()
    text = day + "T" + (clock or "00:00:00")
    if clock and clock.count(":") == 1:
        text += ":00"
    if frac:
        text += "." + (frac + "000000")[:6]
    dt = datetime.fromisoformat(text + (offset or ""))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def format_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, timedelta):
        return str(value)
    if isinstance(value, float):
        return round(value, 2)
    if isinstance(value, (set, frozenset)):
        return sorted(format_value(v) for v in value)
    if isinstance(value, list):
        return [format_value(v) for v in value]
    return value


# --------------------------------------------------------------------------- lexer

@dataclass
class Tok:
    kind: str  # ident, str, num, span, op, kw, eof
    value: Any
    pos: int


_OPS = ["!contains", "!startswith", "!has", "!in~", "in~", "!in", "==", "!=", "=~", "!~", "<=", ">=",
        "..", "|", ",", "(", ")", "<", ">", "=", "+", "-", "*", "/", ";", "[", "]"]


def tokenize(text: str) -> list[Tok]:
    toks: list[Tok] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if c in "'\"" or (c == "@" and i + 1 < n and text[i + 1] in "'\""):
            verbatim = c == "@"
            if verbatim:
                i += 1
            q = text[i]
            j, buf = i + 1, []
            while j < n and text[j] != q:
                if text[j] == "\\" and not verbatim and j + 1 < n:
                    nxt = text[j + 1]
                    buf.append({"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"'}.get(nxt, "\\" + nxt))
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                raise KQLError(f"unterminated string at position {i}")
            toks.append(Tok("str", "".join(buf), i))
            i = j + 1
            continue
        m = re.match(r"\d+(?:\.\d+)?(ms|d|h|m|s)\b", text[i:])
        if m:
            num = float(m.group(0)[: -len(m.group(1))])
            toks.append(Tok("span", timedelta(seconds=num * _SPAN_UNITS[m.group(1)]), i))
            i += m.end()
            continue
        m = re.match(r"\d+(?:\.\d+)?", text[i:])
        if m:
            s = m.group(0)
            toks.append(Tok("num", float(s) if "." in s else int(s), i))
            i += m.end()
            continue
        if re.match(r"in~(?![A-Za-z0-9_])", text[i:]):
            toks.append(Tok("op", "in~", i))
            i += 3
            continue
        m = re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z]+)?", text[i:])
        if m:
            word = m.group(0)
            if word.lower() in ("datetime",) and text[i + m.end():].lstrip().startswith("("):
                j = text.index("(", i + m.end())
                k = text.find(")", j)
                if k == -1:
                    raise KQLError("unterminated datetime(...)")
                toks.append(Tok("dt", parse_datetime(text[j + 1:k]), i))
                i = k + 1
                continue
            # "project-away" style operator names are only valid in that form
            if "-" in word and word.lower() not in ("project-away", "project-rename"):
                word = word.split("-")[0]
            toks.append(Tok("ident", word, i))
            i += len(word)
            continue
        for op in _OPS:
            if text.startswith(op, i):
                # "!has" etc. must not swallow "!=" style tokens; ordering in _OPS handles that
                toks.append(Tok("op", op, i))
                i += len(op)
                break
        else:
            raise KQLError(f"unexpected character {c!r} at position {i}")
    toks.append(Tok("eof", None, n))
    return toks


# --------------------------------------------------------------------------- AST

@dataclass
class Lit:
    value: Any


@dataclass
class Col:
    name: str


@dataclass
class Call:
    name: str
    args: list


@dataclass
class Unary:
    op: str
    arg: Any


@dataclass
class Bin:
    op: str
    left: Any
    right: Any


@dataclass
class ListLit:
    items: list


_STR_OPS = {"has", "!has", "contains", "!contains", "startswith", "!startswith", "endswith", "has_any",
            "contains_cs", "matches"}
_CMP_OPS = {"==", "!=", "=~", "!~", "<", ">", "<=", ">=", "in", "!in", "in~", "!in~", "between"} | _STR_OPS


class Parser:
    def __init__(self, text: str):
        self.toks = tokenize(text)
        self.i = 0

    # helpers
    def peek(self, k: int = 0) -> Tok:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def next(self) -> Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def is_op(self, *ops: str) -> bool:
        t = self.peek()
        return t.kind == "op" and t.value in ops

    def is_word(self, *words: str) -> bool:
        t = self.peek()
        return t.kind == "ident" and t.value.lower() in words

    def expect_op(self, op: str) -> None:
        t = self.next()
        if t.kind != "op" or t.value != op:
            raise KQLError(f"expected {op!r} at position {t.pos}, found {t.value!r}")

    def expect_word(self, word: str) -> None:
        t = self.next()
        if t.kind != "ident" or t.value.lower() != word:
            raise KQLError(f"expected {word!r} at position {t.pos}, found {t.value!r}")

    def ident(self) -> str:
        t = self.next()
        if t.kind != "ident":
            raise KQLError(f"expected a name at position {t.pos}, found {t.value!r}")
        return t.value

    # query
    def parse_query(self) -> tuple[str, list]:
        table = self.ident()
        ops = []
        while self.is_op("|"):
            self.next()
            ops.append(self.parse_operator())
        if self.is_op(";"):
            self.next()
        if self.peek().kind != "eof":
            t = self.peek()
            raise KQLError(f"unexpected {t.value!r} at position {t.pos}")
        return table, ops

    def parse_operator(self):
        name = self.ident().lower()
        if name == "where":
            return ("where", self.expr())
        if name in ("project", "extend"):
            return (name, self.assignments())
        if name == "project-away":
            return ("project-away", self.name_list())
        if name == "summarize":
            aggs = [] if self.is_word("by") else self.assignments()
            by = []
            if self.is_word("by"):
                self.next()
                by = self.assignments()
            return ("summarize", aggs, by)
        if name in ("order", "sort"):
            self.expect_word("by")
            return ("order", self.sort_keys())
        if name in ("take", "limit"):
            return ("take", self.int_lit())
        if name == "top":
            n = self.int_lit()
            self.expect_word("by")
            return ("top", n, self.sort_keys())
        if name == "distinct":
            return ("distinct", self.name_list())
        if name == "count":
            return ("count",)
        raise KQLError(f"operator {name!r} is not supported by this interpreter")

    def int_lit(self) -> int:
        t = self.next()
        if t.kind != "num" or not isinstance(t.value, int):
            raise KQLError(f"expected an integer at position {t.pos}")
        return t.value

    def name_list(self) -> list[str]:
        names = [self.ident()]
        while self.is_op(","):
            self.next()
            names.append(self.ident())
        return names

    def assignments(self) -> list[tuple[str | None, Any]]:
        out = []
        while True:
            if self.peek().kind == "ident" and self.peek(1).kind == "op" and self.peek(1).value == "=":
                name = self.ident()
                self.next()
                out.append((name, self.expr()))
            else:
                out.append((None, self.expr()))
            if not self.is_op(","):
                return out
            self.next()

    def sort_keys(self):
        keys = []
        while True:
            e = self.expr()
            desc = True  # KQL default is descending
            if self.is_word("asc", "desc"):
                desc = self.next().value.lower() == "desc"
            keys.append((e, desc))
            if not self.is_op(","):
                return keys
            self.next()

    # expressions
    def expr(self):
        return self.or_expr()

    def or_expr(self):
        left = self.and_expr()
        while self.is_word("or"):
            self.next()
            left = Bin("or", left, self.and_expr())
        return left

    def and_expr(self):
        left = self.not_expr()
        while self.is_word("and"):
            self.next()
            left = Bin("and", left, self.not_expr())
        return left

    def not_expr(self):
        if self.is_word("not") and self.peek(1).kind == "op" and self.peek(1).value == "(":
            self.next()
            return Unary("not", self.primary())
        return self.cmp_expr()

    def cmp_expr(self):
        left = self.add_expr()
        t = self.peek()
        op = None
        if t.kind == "op" and t.value in _CMP_OPS:
            op = t.value
        elif t.kind == "ident" and t.value.lower() in _CMP_OPS:
            op = t.value.lower()
        if op is None:
            return left
        self.next()
        if op == "matches":
            self.expect_word("regex")
        if op in ("in", "!in", "in~", "!in~", "has_any"):
            return Bin(op, left, self.paren_list())
        if op == "between":
            self.expect_op("(")
            lo = self.add_expr()
            if not self.is_op("..", ","):
                raise KQLError(f"expected '..' in between() at position {self.peek().pos}")
            self.next()
            hi = self.add_expr()
            self.expect_op(")")
            return Bin("between", left, ListLit([lo, hi]))
        return Bin(op, left, self.add_expr())

    def paren_list(self):
        self.expect_op("(")
        items = [self.add_expr()]
        while self.is_op(","):
            self.next()
            items.append(self.add_expr())
        self.expect_op(")")
        return ListLit(items)

    def add_expr(self):
        left = self.mul_expr()
        while self.is_op("+", "-"):
            op = self.next().value
            left = Bin(op, left, self.mul_expr())
        return left

    def mul_expr(self):
        left = self.unary()
        while self.is_op("*", "/"):
            op = self.next().value
            left = Bin(op, left, self.unary())
        return left

    def unary(self):
        if self.is_op("-"):
            self.next()
            return Unary("-", self.unary())
        return self.primary()

    def primary(self):
        t = self.next()
        if t.kind in ("str", "num", "span", "dt"):
            return Lit(t.value)
        if t.kind == "op" and t.value == "(":
            e = self.expr()
            self.expect_op(")")
            return e
        if t.kind == "ident":
            low = t.value.lower()
            if low in ("true", "false"):
                return Lit(low == "true")
            if self.is_op("("):
                self.next()
                args = []
                if not self.is_op(")"):
                    args.append(self.expr())
                    while self.is_op(","):
                        self.next()
                        args.append(self.expr())
                self.expect_op(")")
                return Call(low, args)
            return Col(t.value)
        raise KQLError(f"unexpected {t.value!r} at position {t.pos}")


# --------------------------------------------------------------------------- evaluation

_AGGS = {"count", "countif", "dcount", "min", "max", "sum", "avg", "make_set"}


def _has(text: Any, term: str) -> bool:
    if text is None:
        return False
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", str(text), re.I) is not None


def _bin(value: Any, size: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, datetime):
        secs = size.total_seconds()
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        n = (value - epoch).total_seconds() // secs
        return epoch + timedelta(seconds=n * secs)
    return (value // size) * size


class Evaluator:
    def __init__(self, now: datetime):
        self.now = now
        self.funcs: dict[str, Callable[..., Any]] = {
            "ago": lambda span: self.now - span,
            "now": lambda: self.now,
            "bin": _bin,
            "tolower": lambda s: None if s is None else str(s).lower(),
            "toupper": lambda s: None if s is None else str(s).upper(),
            "strlen": lambda s: 0 if s is None else len(str(s)),
            "isempty": lambda s: s is None or s == "",
            "isnotempty": lambda s: not (s is None or s == ""),
            "tostring": lambda s: "" if s is None else format_value(s) if not isinstance(s, str) else s,
            "toint": lambda s: None if s in (None, "") else int(float(s)),
            "iff": lambda c, a, b: a if c else b,
            "strcat": lambda *a: "".join("" if x is None else str(format_value(x)) for x in a),
            "todatetime": lambda s: parse_datetime(s) if isinstance(s, str) else s,
        }

    def eval(self, node: Any, row: dict) -> Any:
        if isinstance(node, Lit):
            return node.value
        if isinstance(node, Col):
            return row.get(node.name)
        if isinstance(node, ListLit):
            return [self.eval(x, row) for x in node.items]
        if isinstance(node, Unary):
            v = self.eval(node.arg, row)
            return (not v) if node.op == "not" else (None if v is None else -v)
        if isinstance(node, Call):
            if node.name in _AGGS:
                raise KQLError(f"aggregation {node.name}() is only allowed in summarize")
            fn = self.funcs.get(node.name)
            if fn is None:
                raise KQLError(f"function {node.name}() is not supported by this interpreter")
            return fn(*[self.eval(a, row) for a in node.args])
        if isinstance(node, Bin):
            return self.binary(node, row)
        raise KQLError(f"cannot evaluate {node!r}")

    def binary(self, node: Bin, row: dict) -> Any:
        op = node.op
        if op == "and":
            return bool(self.eval(node.left, row)) and bool(self.eval(node.right, row))
        if op == "or":
            return bool(self.eval(node.left, row)) or bool(self.eval(node.right, row))
        left = self.eval(node.left, row)
        right = self.eval(node.right, row)
        low = lambda v: None if v is None else str(v).lower()  # noqa: E731
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if op == "=~":
            return low(left) == low(right)
        if op == "!~":
            return low(left) != low(right)
        if op in ("in", "!in"):
            hit = left in right
            return hit if op == "in" else not hit
        if op in ("in~", "!in~"):
            hit = low(left) in [low(x) for x in right]
            return hit if op == "in~" else not hit
        if op == "has":
            return _has(left, str(right))
        if op == "!has":
            return not _has(left, str(right))
        if op == "has_any":
            return any(_has(left, str(x)) for x in right)
        if op in ("contains", "!contains"):
            hit = left is not None and low(right) in low(left)
            return hit if op == "contains" else not hit
        if op == "contains_cs":
            return left is not None and str(right) in str(left)
        if op in ("startswith", "!startswith"):
            hit = left is not None and low(left).startswith(low(right))
            return hit if op == "startswith" else not hit
        if op == "endswith":
            return left is not None and low(left).endswith(low(right))
        if op == "matches":
            return left is not None and re.search(str(right), str(left)) is not None
        if op == "between":
            return left is not None and right[0] <= left <= right[1]
        if left is None or right is None:
            return None if op in "+-*/" else False
        if op == "<":
            return left < right
        if op == ">":
            return left > right
        if op == "<=":
            return left <= right
        if op == ">=":
            return left >= right
        if op == "+":
            return left + right
        if op == "-":
            return left - right
        if op == "*":
            return left * right
        if op == "/":
            if isinstance(left, timedelta) and isinstance(right, timedelta):
                return left / right
            return left / right
        raise KQLError(f"operator {op!r} not supported")

    # ----------------------------------------------------------------------- operators

    def run(self, rows: list[dict], ops: list) -> list[dict]:
        for op in ops:
            kind = op[0]
            if kind == "where":
                rows = [r for r in rows if self.eval(op[1], r)]
            elif kind == "extend":
                out = []
                for r in rows:
                    r = dict(r)
                    for i, (name, e) in enumerate(op[1]):
                        r[name or _auto_name(e, i)] = self.eval(e, r)
                    out.append(r)
                rows = out
            elif kind == "project":
                rows = [{(name or _auto_name(e, i)): self.eval(e, r) for i, (name, e) in enumerate(op[1])}
                        for r in rows]
            elif kind == "project-away":
                rows = [{k: v for k, v in r.items() if k not in op[1]} for r in rows]
            elif kind == "summarize":
                rows = self.summarize(rows, op[1], op[2])
            elif kind == "order":
                rows = self.order(rows, op[1])
            elif kind == "take":
                rows = rows[: op[1]]
            elif kind == "top":
                rows = self.order(rows, op[2])[: op[1]]
            elif kind == "distinct":
                seen, out = set(), []
                for r in rows:
                    key = tuple(_hashable(r.get(c)) for c in op[1])
                    if key not in seen:
                        seen.add(key)
                        out.append({c: r.get(c) for c in op[1]})
                rows = out
            elif kind == "count":
                rows = [{"Count": len(rows)}]
        return rows

    def order(self, rows: list[dict], keys) -> list[dict]:
        out = list(rows)
        for expr, desc in reversed(keys):
            present = [r for r in out if self.eval(expr, r) is not None]
            missing = [r for r in out if self.eval(expr, r) is None]
            present.sort(key=lambda r: _sort_key(self.eval(expr, r)), reverse=desc)
            out = present + missing
        return out

    def summarize(self, rows, aggs, by) -> list[dict]:
        groups: dict[tuple, list[dict]] = {}
        keys_by_group: dict[tuple, dict] = {}
        by_names = [name or _auto_name(e, i) for i, (name, e) in enumerate(by)]
        for r in rows:
            vals = [self.eval(e, r) for _, e in by]
            key = tuple(_hashable(v) for v in vals)
            groups.setdefault(key, []).append(r)
            keys_by_group.setdefault(key, dict(zip(by_names, vals)))
        if not by and not groups:
            groups[()] = []
            keys_by_group[()] = {}
        out = []
        for key, members in groups.items():
            row = dict(keys_by_group[key])
            for i, (name, e) in enumerate(aggs):
                if not isinstance(e, Call) or e.name not in _AGGS:
                    raise KQLError("summarize expects aggregation functions such as count() or dcount(x)")
                row[name or _agg_name(e)] = self.aggregate(e, members)
            out.append(row)
        return out

    def aggregate(self, call: Call, rows: list[dict]) -> Any:
        name = call.name
        if name == "count":
            return len(rows)
        if name == "countif":
            return sum(1 for r in rows if self.eval(call.args[0], r))
        vals = [self.eval(call.args[0], r) for r in rows]
        vals = [v for v in vals if v is not None]
        if name == "dcount":
            return len({_hashable(v) for v in vals})
        if name == "make_set":
            seen, out = set(), []
            for v in vals:
                if _hashable(v) not in seen:
                    seen.add(_hashable(v))
                    out.append(v)
            return out
        if not vals:
            return None
        if name == "min":
            return min(vals)
        if name == "max":
            return max(vals)
        if name == "sum":
            return sum(vals)
        if name == "avg":
            return sum(vals) / len(vals)
        raise KQLError(f"aggregation {name}() not supported")


def _hashable(v: Any) -> Any:
    return tuple(v) if isinstance(v, list) else v


def _sort_key(v: Any) -> Any:
    return (0, v) if isinstance(v, (int, float)) else (1, v) if isinstance(v, datetime) else (2, str(v))


def _auto_name(e: Any, i: int) -> str:
    if isinstance(e, Col):
        return e.name
    if isinstance(e, Call) and e.name == "bin" and e.args and isinstance(e.args[0], Col):
        return e.args[0].name
    return f"Column{i + 1}"


def _agg_name(e: Call) -> str:
    if e.name == "count":
        return "count_"
    if e.name == "countif":
        return "countif_"
    arg = e.args[0].name if e.args and isinstance(e.args[0], Col) else ""
    prefix = {"make_set": "set"}.get(e.name, e.name)
    return f"{prefix}_{arg}"


# --------------------------------------------------------------------------- public API

def parse(query: str):
    """Parse a KQL query into (table_name, operators). Raises KQLError on unsupported input."""
    return Parser(query).parse_query()


def run_query(query: str, tables: dict[str, list[dict]], now: datetime) -> list[dict]:
    """Run a KQL query against in-memory tables. `now` anchors ago() so results are reproducible."""
    table, ops = parse(query)
    if table not in tables:
        raise KQLError(f"unknown table {table!r}; available: {', '.join(sorted(tables))}")
    return Evaluator(now).run([dict(r) for r in tables[table]], ops)


def rows_for_output(rows: Iterable[dict]) -> list[dict]:
    return [{k: format_value(v) for k, v in r.items()} for r in rows]
