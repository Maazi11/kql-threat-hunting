"""Each hunt must find the planted attack activity and none of the benign look-alikes in the lab data."""
import json
from pathlib import Path

import pytest

from kqlhunt.hunts import hosts_by_hunt_count, load_hunt, run_hunts
from kqlhunt.kql import run_query

from conftest import NOW, ROOT

VICTIM = "WS-FIN-07.corp.local"

EXPECTED_SINGLE_HOST_HITS = {
    "H01": ("WINWORD.EXE", "powershell.exe -nop -w hidden -enc"),
    "H02": ("powershell.exe", "certutil.exe -urlcache"),
    "H03": ("u.exe", "comsvcs.dll, MiniDump"),
    "H04": ("u.exe", "localgroup administrators svc_backup2 /add"),
    "H05": ("u.exe", "vssadmin.exe delete shadows"),
}


@pytest.fixture(scope="module")
def results(hunts, tables):
    return {r.hunt.id: r for r in run_hunts(hunts, tables, NOW)}


def test_all_hunts_load_with_metadata(hunts):
    assert [h.id for h in hunts] == [f"H0{i}" for i in range(1, 9)]
    for h in hunts:
        assert h.attack and all(t.startswith("T") for t in h.attack)
        assert h.description


@pytest.mark.parametrize("hunt_id", sorted(EXPECTED_SINGLE_HOST_HITS))
def test_process_hunts_find_exactly_the_attack_event(results, hunt_id):
    parent, cmd_fragment = EXPECTED_SINGLE_HOST_HITS[hunt_id]
    rows = results[hunt_id].rows
    assert len(rows) == 1, f"{hunt_id} returned {len(rows)} rows"
    row = rows[0]
    assert row["DeviceName"] == VICTIM and row["AccountName"] == "a.weber"
    assert row["InitiatingProcessFileName"] == parent
    assert cmd_fragment in row["ProcessCommandLine"]


def test_process_hunts_return_no_benign_lookalikes(tables, results):
    attack_cmds = {r["ProcessCommandLine"] for r in tables["DeviceProcessEvents"] if r["Label"] == "attack"}
    for hunt_id in EXPECTED_SINGLE_HOST_HITS:
        for row in results[hunt_id].rows:
            assert row["ProcessCommandLine"] in attack_cmds


def test_benign_lookalikes_exist_in_data(tables):
    """Guard: the tests above are only meaningful if the look-alikes are really in the dataset."""
    cmds = " ".join(r["ProcessCommandLine"] for r in tables["DeviceProcessEvents"] if r["Label"] == "benign")
    for fragment in ["-enc", "certutil.exe -hashfile", "Remote Desktop Users", "vssadmin.exe list shadows"]:
        assert fragment in cmds


def test_password_spray(results):
    rows = results["H06"].rows
    assert len(rows) == 1
    assert rows[0]["RemoteIP"] == "203.0.113.45" and rows[0]["FailedAccounts"] == 15
    assert rows[0]["DeviceName"] == "DC-01.corp.local"


def test_beaconing_finds_c2_and_not_update_checks(results):
    rows = results["H07"].rows
    assert [(r["DeviceName"], r["RemoteIP"]) for r in rows] == [(VICTIM, "198.51.100.200")]
    assert 280 <= rows[0]["AvgIntervalSec"] <= 320


def test_rare_pairs_surface_the_macro_and_dropped_tool(results):
    pairs = {(r["Parent"], r["Child"]) for r in results["H08"].rows}
    assert ("winword.exe", "powershell.exe") in pairs
    assert ("powershell.exe", "u.exe") in pairs
    assert ("explorer.exe", "chrome.exe") not in pairs


def test_host_correlation_ranks_victim_first(results):
    ranked = hosts_by_hunt_count(list(results.values()))
    assert ranked[0] == (VICTIM, ["H01", "H02", "H03", "H04", "H05", "H07"])


def test_hunts_are_time_bounded(hunts, tables):
    """Moving 'now' 30 days past the data must make every hunt return nothing (all use ago(7d))."""
    from datetime import timedelta
    for h in hunts:
        assert run_query(h.query, tables, NOW + timedelta(days=30)) == []


def test_bad_header_is_rejected(tmp_path):
    p = tmp_path / "bad.kql"
    p.write_text("// id: X1\n// title: t\nDeviceProcessEvents | take 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing header"):
        load_hunt(p)
    p.write_text("// id: X1\n// title: t\n// attack: T1\n// severity: high\n// table: DeviceLogonEvents\n"
                 "DeviceProcessEvents | take 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="header says table"):
        load_hunt(p)


def test_dataset_is_reproducible(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts" / "generate_dataset.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.main(tmp_path)
    for f in (ROOT / "data").glob("*.jsonl"):
        assert (tmp_path / f.name).read_text(encoding="utf-8") == f.read_text(encoding="utf-8"), f.name


def test_data_rows_are_valid_json_with_labels():
    for f in (ROOT / "data").glob("*.jsonl"):
        for line in f.read_text(encoding="utf-8").splitlines():
            assert json.loads(line)["Label"] in ("benign", "attack")
