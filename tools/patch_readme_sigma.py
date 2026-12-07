"""Update README.md and .gitignore for the Sigma / Sysmon / coverage add-on. Safe to run more than once.

Usage:  python3 tools/patch_readme_sigma.py [README.md]
"""
import re
import sys
from pathlib import Path

SECTION = """## Windows detections (Sigma) and coverage

10 Sigma rules in `rules/sigma/` run over Sysmon-style events with a small engine (`sigma_engine.py`), so everything works on a laptop with 2 GB of RAM, and the rules convert to Elastic, Splunk and others with sigma-cli. A labelled synthetic intrusion (`windows_scenario.py`) is replayed through the rules and `coverage.py` writes a coverage table and an ATT&CK Navigator layer.

```bash
pip install -r requirements-dev.txt
python3 windows_scenario.py events.jsonl && python3 sigma_engine.py events.jsonl
python3 coverage.py     # docs/coverage.md and docs/attack_navigator_layer.json
```

Current result: 10 of 11 replayed Windows attack steps detected, 1 deliberate gap (T1021.002), 0 alerts on 71 normal events. These are replayed, synthetic events, not live attacks. Method and limits: [docs/sigma_and_coverage.md](docs/sigma_and_coverage.md). Coverage table: [docs/coverage.md](docs/coverage.md).

"""

ROADMAP = [
    ("- [ ] Add Windows event and Sysmon log scenarios",
     "- [x] Windows Sysmon scenario (synthetic, labelled) and an EVTX-to-JSON converter for public datasets"),
    ("- [ ] Sigma rule export",
     "- [x] Sigma rules with a tested engine, validated by pySigma and convertible with sigma-cli"),
    ("- [ ] Purple-team coverage table using Atomic Red Team on isolated VMs",
     "- [ ] Live purple-team runs with Atomic Red Team on isolated VMs (needs a machine with 4 GB+ RAM)"),
]
NEW_ITEM = "- [x] Detection coverage table and ATT&CK Navigator layer (replay-based)\n"


def patch(text):
    notes = []
    if "## Windows detections (Sigma)" not in text:
        for anchor in ("## Optional SIEM", "## Using AI responsibly"):
            if anchor in text:
                text = text.replace(anchor, SECTION + anchor, 1)
                notes.append("Windows/Sigma section added")
                break
        else:
            notes.append("WARNING: no place for the Sigma section, skipped")
    for old, new in ROADMAP:
        if old in text:
            text = text.replace(old, new, 1)
            notes.append("roadmap item updated")
    if NEW_ITEM not in text and "## Roadmap\n\n" in text:
        text = text.replace("## Roadmap\n\n", "## Roadmap\n\n" + NEW_ITEM, 1)
        notes.append("roadmap item added")
    return text, notes


def ensure_gitignore(path):
    p = Path(path)
    body = p.read_text() if p.exists() else ""
    if not re.search(r"^data/\s*$", body, re.M):
        p.write_text(body + ("" if body.endswith("\n") or not body else "\n") + "data/\n")
        return True
    return False


if __name__ == "__main__":
    readme = Path(sys.argv[1] if len(sys.argv) > 1 else "README.md")
    original = readme.read_text()
    updated, notes = patch(original)
    if updated != original:
        readme.write_text(updated)
    if ensure_gitignore(readme.parent / ".gitignore"):
        notes.append(".gitignore: added data/")
    print("; ".join(notes) or "nothing to do")
