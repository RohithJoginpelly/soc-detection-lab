"""Detection coverage report and ATT&CK Navigator layer, built by REPLAYING telemetry through the rules.

What it measures: for every attack step in the labelled Windows scenario, did a Sigma rule alert on it? Plus how
many alerts fired on normal events (false positives). Linux/web techniques come from detect.py run on the lab's
generated logs. This is replay-based: nothing is executed on a live machine, so say "replayed" and not "tested live".

Usage:
    python3 coverage.py                 # writes docs/coverage.md and docs/attack_navigator_layer.json
Open the .json in https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer, Upload from local).
"""
import datetime
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import sigma_engine
import windows_scenario

ROOT = Path(__file__).resolve().parent
DETECTED, MISSED = "#3fa34d", "#d1495b"

NAMES = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1053": "Scheduled Task/Job",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1078": "Valid Accounts",
    "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1110.003": "Brute Force: Password Spraying",
    "T1136": "Create Account",
    "T1136.001": "Create Account: Local Account",
    "T1190": "Exploit Public-Facing Application",
    "T1204.002": "User Execution: Malicious File",
    "T1505.003": "Server Software Component: Web Shell",
    "T1547.001": "Boot or Logon Autostart: Registry Run Keys",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1595": "Active Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
}


def related(a, b):
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def linux_techniques():
    """Techniques detect.py reports on the generated lab logs, with the rules that report them."""
    sys.path.insert(0, str(ROOT))
    import detect

    old = (detect.AUTH, detect.WEB)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(ROOT / "generate_logs.py")], cwd=tmp, check=True, capture_output=True)
        detect.AUTH, detect.WEB = f"{tmp}/sample_logs/auth.log", f"{tmp}/sample_logs/web_access.log"
        try:
            findings = detect.run()
        finally:
            detect.AUTH, detect.WEB = old
    found = {}
    for f in findings:
        for tech in re.findall(r"T\d{4}(?:\.\d{3})?", f["mitre"]):
            found.setdefault(tech, set()).add(f["rule"])
    return {t: sorted(r) for t, r in found.items()}


def windows_results(rules=None, events=None):
    rules = rules or sigma_engine.load_rules(ROOT / "rules" / "sigma")
    events = events or windows_scenario.build_scenario()
    alerts = sigma_engine.evaluate(rules, events)
    steps = []
    for i, ev in enumerate(events):
        if "_truth" not in ev:
            continue
        hits = sorted({a["rule"] for a in alerts if a["event_index"] == i and any(related(m, ev["_truth"]) for m in a["mitre"])})
        steps.append(dict(technique=ev["_truth"], time=ev["UtcTime"], rules=hits, detected=bool(hits)))
    benign_alerts = [a for a in alerts if "_truth" not in events[a["event_index"]]]
    return dict(steps=steps, benign_events=sum("_truth" not in e for e in events), false_positives=len(benign_alerts),
                false_positive_rules=sorted({a["rule"] for a in benign_alerts}), rule_count=len(rules))


def build_report(rules=None, events=None, linux=None):
    win = windows_results(rules, events)
    linux = linux_techniques() if linux is None else linux
    techniques = {}
    for s in win["steps"]:
        t = techniques.setdefault(s["technique"], dict(technique=s["technique"], sources=set(), rules=set(), detected=False))
        t["sources"].add("Windows Sysmon replay")
        t["rules"].update(s["rules"])
        t["detected"] |= s["detected"]
    for tech, rule_names in linux.items():
        t = techniques.setdefault(tech, dict(technique=tech, sources=set(), rules=set(), detected=False))
        t["sources"].add("Linux/web logs (detect.py)")
        t["rules"].update(rule_names)
        t["detected"] = True
    rows = sorted(techniques.values(), key=lambda r: (r["detected"], r["technique"]))
    for r in rows:
        r["sources"], r["rules"] = sorted(r["sources"]), sorted(r["rules"])
        r["name"] = NAMES.get(r["technique"], "")
    steps = win["steps"]
    return dict(rows=rows, windows=win, steps_total=len(steps), steps_detected=sum(s["detected"] for s in steps),
                techniques_total=len(rows), techniques_detected=sum(r["detected"] for r in rows))


def render_markdown(report):
    w = report["windows"]
    out = ["# Detection coverage (replay-based)\n",
           f"Generated {datetime.date.today().isoformat()} by `coverage.py`.\n",
           "> Attacks here are **replayed telemetry**, not live execution on a victim machine. Windows events are synthetic "
           "Sysmon-style records with ground-truth labels; Linux/web results come from `detect.py` on the lab's generated logs.\n",
           "## Summary\n",
           "| Measure | Result |", "|---|---|",
           f"| Windows attack steps replayed | {report['steps_total']} |",
           f"| Steps with an alert | {report['steps_detected']} |",
           f"| Steps missed | {report['steps_total'] - report['steps_detected']} |",
           f"| Normal events replayed | {w['benign_events']} |",
           f"| Alerts on normal events (false positives) | {w['false_positives']} |",
           f"| Sigma rules loaded | {w['rule_count']} |",
           f"| Techniques in the Navigator layer | {report['techniques_total']} ({report['techniques_detected']} detected) |\n",
           "Zero false positives is expected here: the normal-activity set is small and was written alongside the rules. "
           "Treat it as a regression check, not proof of production accuracy.\n",
           "## Techniques\n",
           "| Technique | Name | Status | Rules | Source |", "|---|---|---|---|---|"]
    for r in report["rows"]:
        status = "Detected" if r["detected"] else "**GAP: replayed, no alert**"
        out.append(f"| {r['technique']} | {r['name']} | {status} | {', '.join(r['rules']) or '-'} | {'; '.join(r['sources'])} |")
    gaps = [r for r in report["rows"] if not r["detected"]]
    if gaps:
        out += ["\n## Gaps to close\n"] + [f"- **{g['technique']}** {g['name']}: write a Sigma rule, add its positive and negative test, then rerun `python3 coverage.py`." for g in gaps]
    return "\n".join(out) + "\n"


def navigator_layer(report):
    techniques = []
    for r in report["rows"]:
        comment = f"{'Detected' if r['detected'] else 'Gap'} | rules: {', '.join(r['rules']) or 'none'} | {'; '.join(r['sources'])}"
        techniques.append(dict(techniqueID=r["technique"], score=100 if r["detected"] else 0,
                               color=DETECTED if r["detected"] else MISSED, comment=comment, enabled=True, showSubtechniques=False))
    return {
        "name": "SOC Detection Lab coverage",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques replayed through the lab's detections. Green: alert fired. Red: attack replayed but no rule alerted.",
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": [MISSED, DETECTED], "minValue": 0, "maxValue": 100},
        "legendItems": [{"label": "Detected (replay-verified)", "color": DETECTED}, {"label": "Gap (replayed, no alert)", "color": MISSED}],
        "metadata": [], "links": [], "showTacticRowBackground": False, "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True, "selectSubtechniquesWithParent": False,
    }


def main():
    report = build_report()
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "coverage.md").write_text(render_markdown(report))
    (docs / "attack_navigator_layer.json").write_text(json.dumps(navigator_layer(report), indent=2) + "\n")
    print(f"{report['steps_detected']}/{report['steps_total']} Windows attack steps detected, "
          f"{report['windows']['false_positives']} false positives, {report['techniques_total']} techniques in the layer")
    print("wrote docs/coverage.md and docs/attack_navigator_layer.json")


if __name__ == "__main__":
    main()
