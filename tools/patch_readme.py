"""Update README.md in place for the AI evaluation add-on. Safe to run more than once.

Usage:  python3 tools/patch_readme.py [README.md]
It (1) replaces the detection rules table with all 9 rules, (2) adds an AI evaluation section,
(3) ticks the new roadmap items. Your username and other edits are left alone.
"""
import re
import sys

RULES = """## Detection rules

| Rule | Detects | Severity | Technique |
|---|---|---|---|
| `ssh_bruteforce` | 10+ failed logins from one IP within 10 minutes (spray if 4+ usernames) | High | T1110 |
| `ssh_success_after_bruteforce` | Successful login from an IP after a brute-force burst | Critical | T1078 |
| `suspicious_sudo` | Privileged account creation, cron changes, payload downloads | High | T1136, T1053, T1105 |
| `new_user_then_cron` | Correlation: a new account gets a scheduled job within 5 minutes | High | T1136, T1053 |
| `slow_spray` | 4+ distinct usernames from one IP within 30 minutes, below the brute-force threshold | Medium | T1110.003 |
| `scanner_ua` | Known scanner User-Agents (Nikto, sqlmap, etc.) | Medium | T1595 |
| `404_burst` | 5+ different missing pages from one IP within 10 seconds, whatever the User-Agent | Medium | T1595.003 |
| `sqli_attempt` | SQL injection patterns in URLs | High | T1190 |
| `webshell` | Upload followed by command execution via uploaded script | Critical | T1505.003 |

"""

AI = """## AI triage evaluation

`triage.py` returns a validated JSON verdict and checks that every log line the model cites really exists, so invented evidence is caught. `evaluate.py` scores it on 5 ground-truth cases, including a false-positive alert, an ambiguous admin change and a prompt-injection attack.

```bash
python3 evaluate.py --mock                                # harness check, not model results
python3 evaluate.py --runs 3 --out docs/eval_results.md   # real run (needs ANTHROPIC_API_KEY)
```

Method, metrics and limitations: [docs/ai_evaluation.md](docs/ai_evaluation.md). Results table: see that file after your first run.

"""

ROADMAP_NEW = "- [x] Measured AI triage: structured output, evidence grounding and an evaluation harness\n"


def patch(text):
    notes = []
    m = re.search(r"## Detection rules\n.*?(?=Full rule documentation)", text, re.S)
    if m:
        text = text[:m.start()] + RULES + text[m.end():]
        notes.append("rules table updated")
    else:
        notes.append("WARNING: '## Detection rules' section not found, skipped")
    if "## AI triage evaluation" not in text:
        for anchor in ("## Optional SIEM", "## Using AI responsibly"):
            if anchor in text:
                text = text.replace(anchor, AI + anchor, 1)
                notes.append("AI evaluation section added")
                break
        else:
            notes.append("WARNING: no place to insert the AI section, skipped")
    if ROADMAP_NEW not in text and "## Roadmap\n\n" in text:
        text = text.replace("## Roadmap\n\n", "## Roadmap\n\n" + ROADMAP_NEW, 1)
        notes.append("roadmap updated")
    return text, notes


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "README.md"
    original = open(path).read()
    updated, notes = patch(original)
    if updated != original:
        open(path, "w").write(updated)
    print("; ".join(notes) or "nothing to do")
