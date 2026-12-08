# SOC Detection Lab

![tests](https://github.com/RohithJoginpelly/soc-detection-lab/actions/workflows/ci.yml/badge.svg)

![ATT&CK Navigator coverage map of replayed attacks](docs/images/navigator.png)

A hands-on Security Operations Center (SOC) lab for practicing attack detection, log analysis and incident investigation, with an LLM-assisted triage analyst that produces incident reports.

It generates realistic synthetic logs containing two hidden multi-stage intrusions, detects them with MITRE ATT&CK-mapped rules, and uses an AI model to build an evidence-backed incident report. The synthetic data uses RFC 5737 documentation IPs. One investigation in this repo is a real attack against a real running application; everything else is synthetic. No production systems or real customer data are involved anywhere.

## What it demonstrates

- Log analysis: parsing SSH (auth.log) and web server (combined format) logs, and raw packet captures from a real attack
- Detection engineering: rules for brute force, password spraying, login after brute force, suspicious privileged commands, scanner traffic, SQL injection and web shells, each mapped to MITRE ATT&CK
- Incident investigation: timelines, scoping, containment and eradication reasoning
- AI-assisted triage: LLM analyst with evidence citation and prompt-injection-aware design, evaluated against a real model
- Real attack execution: a live SQL injection against OWASP Juice Shop, captured with tcpdump and investigated in Splunk
- Engineering practice: automated tests (pytest) and CI (GitHub Actions)

## Architecture

```
generate_logs.py --> sample_logs/ (auth.log, web_access.log)
                          |
                          v
                     detect.py  --> findings (JSON, MITRE-mapped)
                          |
                          v
                    ai_triage.py --> LLM incident report / interactive chat
```

## Scenarios (hidden in the generated logs)

| Scenario | Attacker IP | Chain | MITRE ATT&CK |
|---|---|---|---|
| SSH takeover | 203.0.113.45 | Password spray, valid account login, new user, scheduled job, payload download | T1110, T1078, T1136, T1053, T1105 |
| Web compromise | 198.51.100.77 | Nikto scan, SQL injection, file upload, web shell commands | T1595, T1190, T1505.003 |

## Detection rules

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

Full rule documentation (hypothesis, logic, false positives, limitations): [docs/detection_rules.md](docs/detection_rules.md).


## Quick start

```bash
git clone https://github.com/RohithJoginpelly/soc-detection-lab.git
cd soc-detection-lab
python3 generate_logs.py      # create synthetic logs
python3 detect.py             # run detections
```

AI triage (optional, requires an Anthropic API key):

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=your-key
python3 ai_triage.py          # one-shot report
python3 ai_triage.py --chat   # interactive investigation
```

Run the tests:

```bash
pip install pytest
pytest
```

## AI triage evaluation

`triage.py` returns a validated JSON verdict and checks that every log line the model cites really exists, so invented evidence is caught. `evaluate.py` scores it on 5 ground-truth cases, including a false-positive alert, an ambiguous admin change and a prompt-injection attack. A free-tier provider (Gemini, Groq or OpenRouter) can be used instead of Anthropic with `--provider` and `--model`.

```bash
python3 evaluate.py --mock                                # harness check, not model results
python3 evaluate.py --runs 3 --out docs/eval_results.md   # real run (needs an API key)
```

Real run result: 15 answers from `gemini-3.5-flash-lite` (free tier). It caught every attack and resisted all 3 prompt injections, but called a benign password-typo login malicious in 3 of 3 runs. Method, metrics and limitations: [docs/ai_evaluation.md](docs/ai_evaluation.md). Full results table: [docs/eval_results.md](docs/eval_results.md).

## Windows detections (Sigma) and coverage

10 Sigma rules in `rules/sigma/` run over Sysmon-style events with a small engine (`sigma_engine.py`), so everything works on a laptop with 2 GB of RAM, and the rules convert to Elastic, Splunk and others with sigma-cli. A labelled synthetic intrusion (`windows_scenario.py`) is replayed through the rules and `coverage.py` writes a coverage table and an ATT&CK Navigator layer.

```bash
pip install -r requirements-dev.txt
python3 windows_scenario.py events.jsonl && python3 sigma_engine.py events.jsonl
python3 coverage.py     # docs/coverage.md and docs/attack_navigator_layer.json
```

Current result: all 11 replayed Windows attack steps detected (the T1021.002 gap was closed with win_smb_admin_share.yml), 0 alerts on 71 normal events. These are replayed, synthetic events, not live attacks. Method and limits: [docs/sigma_and_coverage.md](docs/sigma_and_coverage.md). Coverage table: [docs/coverage.md](docs/coverage.md).

## Real attack investigation: SQL injection in Splunk

Attacked a real OWASP Juice Shop instance with a SQL injection login bypass, captured the traffic with tcpdump (the application itself logged nothing), and built a two-panel Splunk dashboard from the real packet data showing the attack timeline and request-volume spike. Full write-up: [docs/reports/02-juice-shop-sqli.md](docs/reports/02-juice-shop-sqli.md).

![Splunk dashboard showing the Juice Shop SQL injection attack timeline and traffic spike](docs/images/splunk_dashboard.png)

## Optional: Splunk / SIEM integration

Events from this lab can be shipped into any SIEM as a learning exercise. Two paths are included:

- Synthetic JSONL events (`events.jsonl`) → ingest directly as a file monitor input.
- Real captured traffic (`juice_attack_readable.txt`, from tcpdump) → ingest the same way, then build searches/dashboards with SPL.

This mirrors a real SOC workflow: get raw data into the SIEM first, then use search commands to find what matters instead of eyeballing raw text.

## Using AI responsibly for triage

The AI triage layer is a second opinion, not a verdict. It reads an alert plus its raw evidence and returns a plausible/not-plausible call with reasoning, which an analyst still has to check against the evidence. The real evaluation above shows it is not perfect (3 false positives out of 15 cases) which is the point of measuring it instead of trusting it blindly.

## Investigation write-ups

Full incident reports, written the way a SOC analyst would document a real investigation:

- [docs/reports/01-web01-intrusion.md](docs/reports/01-web01-intrusion.md) — multi-stage intrusion against WEB01 (recon, brute force, persistence, lateral movement via admin share).
- [docs/reports/02-juice-shop-sqli.md](docs/reports/02-juice-shop-sqli.md) — real SQL injection login bypass against OWASP Juice Shop, captured with tcpdump and investigated in Splunk.

## Roadmap

- [x] Cover all 11 mapped ATT&CK techniques with detections
- [x] Add an AI triage layer and measure it against real model output
- [x] Run a real attack (not just replayed/synthetic data) and investigate it in a SIEM
- [ ] Live Windows attack execution with Sysmon + Atomic Red Team in a disposable cloud VM
- [ ] Expand detection coverage to cloud/identity techniques (e.g. Azure AD, AWS IAM)

## Ethics and safety

All attacks in this lab were run against systems the author owns or deployed specifically for this purpose: a local Docker container (OWASP Juice Shop) and an isolated test environment. Nothing here was run against a system without authorization. Do not run these techniques against systems you do not own or have explicit written permission to test.

## License

MIT
