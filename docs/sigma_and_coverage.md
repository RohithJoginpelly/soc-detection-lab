# Sigma Rules, Windows Telemetry and Coverage

This part of the lab needs no VM and almost no memory (it runs on a 2 GB machine). It answers three questions:
what Windows attacker behavior do my rules catch, how do I know, and where are the gaps?

## Pieces

| File | Role |
|---|---|
| `rules/sigma/*.yml` | 10 detection rules in standard Sigma format, each with ATT&CK tags and documented false positives |
| `sigma_engine.py` | Small local engine that runs a documented subset of Sigma over JSON events |
| `windows_scenario.py` | Synthetic Sysmon-style events: 71 normal events (with near-misses) plus an 11-step intrusion, labelled with ground truth |
| `evtx_to_jsonl.py` | Converts real `.evtx` files (public datasets) to the JSON the engine reads |
| `coverage.py` | Replays the scenario through the rules and writes `docs/coverage.md` and an ATT&CK Navigator layer |

## Run it

```bash
pip install -r requirements-dev.txt
python3 windows_scenario.py events.jsonl
python3 sigma_engine.py events.jsonl        # alert table
python3 coverage.py                         # docs/coverage.md + docs/attack_navigator_layer.json
pytest -q
```

To get the heatmap: open https://mitre-attack.github.io/attack-navigator/, choose Open Existing Layer, upload `docs/attack_navigator_layer.json`, and save a screenshot as `docs/images/navigator.png` for the README. Green techniques fired an alert; red is a gap.

## What the engine supports

Selections (a map is AND, a list of maps is OR); modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cased`; wildcards `*` and `?`; null; conditions with `and`, `or`, `not`, parentheses, `1 of x*`, `all of x*`, `1 of them`, `all of them`. Log source categories map to Sysmon EventIDs (process creation 1, network 3, image load 7, process access 10, file 11, registry 12 to 14).

It rejects anything else with an error instead of ignoring it: count and near aggregations, keyword lists, base64 and windash modifiers. A rule that cannot be evaluated must never look like a rule that found nothing.

Matching is case-insensitive unless `cased` is set. Because the rules are standard Sigma, `pySigma` validates every one of them in the tests, and they can be converted to a real SIEM:

```bash
pip install sigma-cli
sigma list targets          # check current target and pipeline names; they change between versions
sigma plugin install elasticsearch
sigma convert -t lucene -p ecs_windows rules/sigma/
```

## Using real datasets

Real Windows telemetry makes the work far more convincing than synthetic events.

1. Pick a public dataset with Sysmon `.evtx` or JSON (for example the OTRF Security-Datasets project or the EVTX-ATTACK-SAMPLES collection). Read each dataset's license and terms.
2. Download it yourself into `data/`. That folder is git-ignored: do not commit third-party datasets.
3. For `.evtx`: `pip install python-evtx`, then `python3 evtx_to_jsonl.py data/x.evtx > data/x.jsonl`.
4. Run `python3 sigma_engine.py data/x.jsonl` and write up what fired, what did not, and why. That write-up is your next incident report.

`evtx_to_jsonl.py` maps Sysmon events only. Windows Security log events (such as 4688) use different field names and need their own mapping. The XML-to-dict step is unit tested; the file-reading step needs `python-evtx` and has not been run against a real `.evtx` file here, so test it on your first dataset and fix anything that differs.

For heavier lightweight tooling on a small machine, Hayabusa and Chainsaw run Sigma rules over `.evtx` files directly; check their current install instructions.

## Honest limits

- **Replay, not live execution.** No attack ran on a victim machine. The scenario shows that the rules fire on attacker command lines; it does not show how real malware or Atomic Red Team behaves. When you have a machine with 4 GB or more for a Windows VM, run real tests and feed the Sysmon export through the same pipeline.
- **Zero false positives is by construction.** The normal-activity set is small and was written next to the rules. It is a regression check. Real environments are noisier.
- **String matching is easy to evade.** `powershell -e` (short form), renamed binaries or split command lines get past several rules. That is why each rule lists its false positives and blind spots.
- **The Linux half comes from `detect.py`**, run on this lab's generated logs.

## Exercises

1. Close the gap: write a Sigma rule for `net use \\host\C$` (T1021.002), add a positive and a near-miss to `CASES` in `tests/test_sigma.py`, then rerun `python3 coverage.py` and watch the layer turn green.
2. Evade your own rule: make `powershell -e <base64>` get past the encoded-command rule, then fix the rule and add the test.
3. Add a false positive on purpose (a legitimate installer writing a Run key), then tune the rule with a filter selection.
4. Investigate a real public dataset and publish the report in `docs/reports/`.
