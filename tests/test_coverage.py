import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import coverage  # noqa: E402
import evtx_to_jsonl  # noqa: E402
import windows_scenario as ws  # noqa: E402

DETECTABLE = {"T1204.002", "T1059.001", "T1562.001", "T1105", "T1053.005", "T1547.001",
              "T1136.001", "T1098", "T1003.001", "T1070.001"}


@pytest.fixture(scope="module")
def report():
    return coverage.build_report()


# ---------- scenario ground truth ----------

def test_scenario_is_deterministic():
    assert ws.build_scenario() == ws.build_scenario()


def test_scenario_labels_and_content():
    events = ws.build_scenario()
    labelled = [e for e in events if "_truth" in e]
    assert {e["_truth"] for e in labelled} >= DETECTABLE | {"T1021.002"}
    assert len(events) - len(labelled) >= 50  # plenty of normal activity around the attack
    assert all(e["Computer"] == ws.HOST for e in events)
    assert [e["UtcTime"] for e in events] == sorted(e["UtcTime"] for e in events)


def test_scenario_uses_only_documentation_addresses_and_fake_hosts():
    blob = json.dumps(ws.build_scenario())
    assert ws.ATTACKER_IP in blob
    assert not re.search(r"\b(?!203\.0\.113|198\.51\.100|10\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", blob.replace("4.18.2309.6", ""))


# ---------- detections scored against ground truth ----------

def test_every_detectable_attack_step_is_caught(report):
    caught = {s["technique"] for s in report["windows"]["steps"] if s["detected"]}
    assert DETECTABLE <= caught, f"missed: {DETECTABLE - caught}"


def test_no_alerts_on_normal_events(report):
    assert report["windows"]["false_positives"] == 0, report["windows"]["false_positive_rules"]


def test_report_numbers_are_consistent(report):
    assert report["steps_total"] == len(report["windows"]["steps"]) == 11
    assert report["steps_detected"] <= report["steps_total"]
    assert report["techniques_total"] == len(report["rows"])
    assert report["techniques_detected"] == sum(r["detected"] for r in report["rows"])
    assert all(r["name"] for r in report["rows"]), "add the technique name to coverage.NAMES"


def test_linux_rules_appear_in_the_report(report):
    by_tech = {r["technique"]: r for r in report["rows"]}
    for tech in ("T1110", "T1078", "T1190", "T1505.003", "T1110.003", "T1595.003"):
        assert by_tech[tech]["detected"]


def test_a_missing_rule_shows_up_as_a_gap():
    import sigma_engine

    rules = [r for r in sigma_engine.load_rules(ROOT / "rules" / "sigma") if "Certutil" not in r.title]
    rep = coverage.build_report(rules=rules, linux={})
    row = next(r for r in rep["rows"] if r["technique"] == "T1105")
    assert not row["detected"]
    assert "GAP" in coverage.render_markdown(rep)


# ---------- generated files ----------

def test_navigator_layer_is_well_formed(report):
    layer = coverage.navigator_layer(report)
    json.dumps(layer)
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    ids = [t["techniqueID"] for t in layer["techniques"]]
    assert len(ids) == len(set(ids)) and all(re.fullmatch(r"T\d{4}(\.\d{3})?", i) for i in ids)
    assert {t["score"] for t in layer["techniques"]} <= {0, 100}
    assert {t["color"] for t in layer["techniques"]} <= {coverage.DETECTED, coverage.MISSED}


def test_committed_coverage_files_are_not_stale(report):
    def strip(text):
        return "\n".join(line for line in text.splitlines() if not line.startswith("Generated "))

    md = ROOT / "docs" / "coverage.md"
    js = ROOT / "docs" / "attack_navigator_layer.json"
    if not md.exists() or not js.exists():
        pytest.skip("run python3 coverage.py first")
    assert strip(md.read_text()) == strip(coverage.render_markdown(report)), "docs/coverage.md is stale: run python3 coverage.py"
    assert json.loads(js.read_text()) == coverage.navigator_layer(report), "layer json is stale: run python3 coverage.py"


# ---------- EVTX converter ----------

SYSMON_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Computer>LAB-PC</Computer>
<TimeCreated SystemTime="2026-11-01T09:41:00.123456Z"/></System>
<EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd.exe /c whoami</Data>
<Data Name="ParentImage">C:\\Windows\\explorer.exe</Data><Data Name="Empty"/></EventData></Event>"""


def test_event_xml_to_dict_maps_sysmon_fields():
    ev = evtx_to_jsonl.event_xml_to_dict(SYSMON_XML)
    assert ev["EventID"] == 1 and ev["Computer"] == "LAB-PC"
    assert ev["Image"].endswith("cmd.exe") and ev["CommandLine"] == "cmd.exe /c whoami" and ev["Empty"] == ""
    assert ev["UtcTime"] == "2026-11-01T09:41:00.123456Z"


def test_converted_event_is_usable_by_the_engine():
    import sigma_engine

    ev = evtx_to_jsonl.event_xml_to_dict(SYSMON_XML.replace("cmd.exe /c whoami", "net user x y /add").replace("cmd.exe</Data>", "net.exe</Data>"))
    alerts = sigma_engine.evaluate(sigma_engine.load_rules(ROOT / "rules" / "sigma"), [ev])
    assert [a["rule"] for a in alerts] == ["Local User Account Added With net.exe"]


@pytest.mark.parametrize("bad", ['<!DOCTYPE x [<!ENTITY a "b">]><Event/>', "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'/>"])
def test_event_xml_rejects_hostile_or_malformed_input(bad):
    with pytest.raises(ValueError):
        evtx_to_jsonl.event_xml_to_dict(bad)


# ---------- README patch script ----------

def test_patch_readme_sigma_is_idempotent_and_honest(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    import patch_readme_sigma as p

    sample = ("# Lab\n\n## Optional SIEM\n\nx\n\n## Roadmap\n\n- [ ] Add Windows event and Sysmon log scenarios\n"
              "- [ ] Sigma rule export\n- [ ] Purple-team coverage table using Atomic Red Team on isolated VMs\n- [ ] Add Wazuh, Zeek and Suricata telemetry\n")
    once, notes = p.patch(sample)
    assert "## Windows detections (Sigma)" in once and "replay-based" in once
    assert "- [x] Windows Sysmon scenario" in once and "- [x] Sigma rules" in once
    assert "- [ ] Live purple-team runs" in once and "- [ ] Add Wazuh" in once  # not ticked: not done
    twice, _ = p.patch(once)
    assert twice == once
    gi = tmp_path / ".gitignore"
    gi.write_text(".env\n")
    assert p.ensure_gitignore(gi) and not p.ensure_gitignore(gi)
    assert gi.read_text() == ".env\ndata/\n"
