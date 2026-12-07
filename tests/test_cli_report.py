import json

from kqlhunt.cli import main
from kqlhunt.hunts import Hunt, HuntResult
from kqlhunt.report import to_html, to_markdown

from conftest import NOW, ROOT

ARGS = ["--data", str(ROOT / "data"), "--hunts", str(ROOT / "hunts")]


def test_cli_list(capsys):
    assert main(ARGS + ["list"]) == 0
    out = capsys.readouterr().out
    assert "H01" in out and "T1003.001" in out


def test_cli_run_writes_three_reports(tmp_path, capsys):
    assert main(ARGS + ["run", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert out.count("HIT ") == 8
    data = json.loads((tmp_path / "hunt-results.json").read_text(encoding="utf-8"))
    assert data["now"] == "2026-12-04T23:58:31Z"  # defaults to the latest event in the data
    assert {h["id"] for h in data["hunts"]} == {f"H0{i}" for i in range(1, 9)}
    assert (tmp_path / "hunt-report.html").read_text(encoding="utf-8").startswith("<!doctype html>")
    assert "WS-FIN-07.corp.local" in (tmp_path / "hunt-results.md").read_text(encoding="utf-8")


def test_cli_adhoc_query(capsys):
    assert main(ARGS + ["query", "DeviceLogonEvents | where ActionType == 'LogonFailed' | count"]) == 0
    assert "Count" in capsys.readouterr().out


def test_cli_query_from_file(capsys):
    assert main(ARGS + ["query", "@" + str(ROOT / "hunts" / "H06-password-spray.kql")]) == 0
    assert "203.0.113.45" in capsys.readouterr().out


def test_cli_reports_errors_without_traceback(capsys):
    assert main(ARGS + ["query", "DeviceLogonEvents | join (X) on A"]) == 2
    assert "not supported" in capsys.readouterr().err
    assert main(["--data", str(ROOT / "nope")] + ["run"]) == 2


def test_html_report_escapes_log_content():
    hunt = Hunt("X1", "t", ["T1059"], "high", "DeviceProcessEvents", "d", "DeviceProcessEvents | take 1", ROOT)
    row = {"DeviceName": "<script>alert(1)</script>", "ProcessCommandLine": "\"><img src=x onerror=alert(1)>"}
    html = to_html([HuntResult(hunt, [row])], NOW)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "<img src=x" not in html


def test_markdown_summary_lists_hosts():
    hunt = Hunt("X1", "t", ["T1059"], "high", "T", "d", "T | take 1", ROOT)
    md = to_markdown([HuntResult(hunt, [{"DeviceName": "H1"}])], NOW)
    assert "| X1 t | high | T1059 | 1 |" in md and "**H1**: X1" in md
