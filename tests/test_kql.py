from datetime import datetime, timedelta, timezone

import pytest

from kqlhunt.kql import KQLError, parse, parse_datetime, run_query, tokenize

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
T = {
    "Ev": [
        {"Timestamp": NOW - timedelta(hours=1), "Host": "a", "User": "x", "Cmd": "powershell -enc AAA", "N": 3},
        {"Timestamp": NOW - timedelta(hours=2), "Host": "a", "User": "y", "Cmd": "certutil -hashfile f", "N": 5},
        {"Timestamp": NOW - timedelta(days=9), "Host": "b", "User": "x", "Cmd": "cmd /c whoami", "N": 1},
        {"Timestamp": NOW - timedelta(minutes=5), "Host": "B", "User": None, "Cmd": "Net LocalGroup Administrators bob /ADD", "N": 7},
    ]
}


def q(text):
    return run_query(text, T, NOW)


def test_tokenize_spans_and_strings():
    toks = tokenize("Ev | where Timestamp > ago(1h) and Cmd has 'a\\'b' // comment")
    kinds = [t.kind for t in toks]
    assert "span" in kinds and kinds[-1] == "eof"
    assert any(t.kind == "str" and t.value == "a'b" for t in toks)
    assert not any(t.value == "comment" for t in toks)


def test_datetime_literal_and_parse():
    assert parse_datetime("2026-12-03T09:14:06Z") == datetime(2026, 12, 3, 9, 14, 6, tzinfo=timezone.utc)
    assert parse_datetime("2026-12-03T09:14:06.5+01:00").hour == 9
    rows = q("Ev | where Timestamp >= datetime(2026-12-04T22:30:00Z)")
    assert len(rows) == 2


def test_where_ago_filters_time_window():
    assert len(q("Ev | where Timestamp > ago(1d)")) == 3


def test_has_is_term_match_and_case_insensitive():
    assert len(q("Ev | where Cmd has 'ENC'")) == 1          # "enc" is a whole term in "-enc", any case
    assert len(q("Ev | where Cmd has '-enc'")) == 1
    assert len(q("Ev | where Cmd has 'power'")) == 0         # partial word is not a term
    assert len(q("Ev | where Cmd contains 'power'")) == 1


def test_has_any_in_and_case_insensitive_in():
    assert len(q("Ev | where Cmd has_any ('-enc', 'whoami')")) == 2
    assert len(q("Ev | where Host in ('b')")) == 1
    assert len(q("Ev | where Host in~ ('b')")) == 2
    assert len(q("Ev | where Host !in~ ('b')")) == 2


def test_equality_operators():
    assert len(q("Ev | where Host == 'b'")) == 1
    assert len(q("Ev | where Host =~ 'b'")) == 2
    assert len(q("Ev | where Host != 'a'")) == 2
    assert len(q("Ev | where Host !~ 'a'")) == 2


def test_and_or_not_precedence():
    rows = q("Ev | where Host == 'a' and N > 4 or Host == 'b'")
    assert sorted(r["N"] for r in rows) == [1, 5]
    assert len(q("Ev | where not(Host == 'a')")) == 2


def test_between_and_arithmetic():
    assert len(q("Ev | where N between (3 .. 5)")) == 2
    assert q("Ev | where N == 7 | extend D = N * 2 + 1 | project D") == [{"D": 15}]


def test_project_extend_and_project_away():
    rows = q("Ev | extend U = tolower(Host) | project U, N | take 1")
    assert rows == [{"U": "a", "N": 3}]
    rows = q("Ev | project-away Cmd, Timestamp | take 1")
    assert set(rows[0]) == {"Host", "User", "N"}


def test_summarize_aggregations_and_auto_names():
    rows = q("Ev | summarize count(), dcount(User), max(N), Users = make_set(User) by H = tolower(Host) | order by H asc")
    assert rows[0] == {"H": "a", "count_": 2, "dcount_User": 2, "max_N": 5, "Users": ["x", "y"]}
    assert rows[1]["count_"] == 2 and rows[1]["dcount_User"] == 1  # None is not counted


def test_summarize_bin_and_countif():
    rows = q("Ev | where Timestamp > ago(1d) | summarize Big = countif(N > 4) by bin(Timestamp, 1d)")
    assert rows == [{"Timestamp": datetime(2026, 12, 4, tzinfo=timezone.utc), "Big": 2}]


def test_summarize_without_rows_returns_zero_count():
    assert q("Ev | where N > 100 | summarize Total = count()") == [{"Total": 0}]


def test_order_default_desc_and_top_distinct_count():
    assert [r["N"] for r in q("Ev | order by N")] == [7, 5, 3, 1]
    assert [r["N"] for r in q("Ev | sort by N asc")] == [1, 3, 5, 7]
    assert [r["N"] for r in q("Ev | top 2 by N")] == [7, 5]
    assert q("Ev | distinct Host | count") == [{"Count": 3}]


def test_timespan_division_gives_seconds():
    rows = q("Ev | summarize F = min(Timestamp), L = max(Timestamp) | extend S = (L - F) / 1s")
    assert rows[0]["S"] == timedelta(days=9, minutes=-5).total_seconds()


def test_matches_regex_and_string_functions():
    assert len(q("Ev | where Cmd matches regex '(?i)localgroup\\\\s+administrators'")) == 1
    assert q("Ev | where N == 1 | project L = strlen(Cmd), E = isempty(User), S = strcat(Host, '-', N)") == [
        {"L": 13, "E": False, "S": "b-1"}]


@pytest.mark.parametrize("bad, msg", [
    ("Ev | join (Other) on Host", "not supported"),
    ("Ev | where Cmd has", "unexpected"),
    ("Ev | where foo(Cmd)", "not supported"),
    ("Ev | where count() > 1", "only allowed in summarize"),
    ("Nope | take 1", "unknown table"),
    ("Ev | take 1 extra", "unexpected"),
    ("Ev | where Cmd == 'open", "unterminated"),
])
def test_unsupported_or_invalid_queries_raise(bad, msg):
    with pytest.raises(KQLError, match=msg):
        q(bad)


def test_parse_returns_table_and_operator_list():
    table, ops = parse("Ev | where N > 1 | take 5")
    assert table == "Ev" and [o[0] for o in ops] == ["where", "take"]
