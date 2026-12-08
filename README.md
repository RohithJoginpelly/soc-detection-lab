# SOC Detection Lab

![ATT&CK Navigator coverage map of replayed attacks](docs/images/navigator.png)


A hands-on Security Operations Center (SOC) lab for practicing **attack detection, log analysis and incident investigation**, with an **LLM-assisted triage analyst** that produces incident reports.

It generates realistic synthetic logs containing two hidden multi-stage intrusions, detects them with MITRE ATT&CK-mapped rules, and uses an AI model to build an evidence-backed incident report. Everything is synthetic (RFC 5737 documentation IPs): no real systems or data are involved.

## What it demonstrates

- **Log analysis:** parsing SSH (`auth.log`) and web server (combined format) logs
- **Detection engineering:** rules for brute force, password spraying, login after brute force, suspicious privileged commands, scanner traffic, SQL injection and web shells, each mapped to MITRE ATT&CK
- **Incident investigation:** timelines, scoping, containment and eradication reasoning
- **AI-assisted triage:** LLM analyst with evidence citation and prompt-injection-aware design
- **Engineering practice:** automated tests (pytest) and CI (GitHub Actions)

## Architecture

```
generate_logs.py ──► sample_logs/ (auth.log, web_access.log)
                          │
                          ▼
                     detect.py  ──► findings (JSON, MITRE-mapped)
                          │
                          ▼
                    ai_triage.py ──► LLM incident report / interactive chat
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

`triage.py` returns a validated JSON verdict and checks that every log line the model cites really exists, so invented evidence is caught. `evaluate.py` scores it on 5 ground-truth cases, including a false-positive alert, an ambiguous admin change and a prompt-injection attack.

```bash
python3 evaluate.py --mock                                # harness check, not model results
python3 evaluate.py --runs 3 --out docs/eval_results.md   # real run (needs ANTHROPIC_API_KEY)
```

Method, metrics and limitations: [docs/ai_evaluation.md](docs/ai_evaluation.md). Results table: see that file after your first run.

## Windows detections (Sigma) and coverage

10 Sigma rules in `rules/sigma/` run over Sysmon-style events with a small engine (`sigma_engine.py`), so everything works on a laptop with 2 GB of RAM, and the rules convert to Elastic, Splunk and others with sigma-cli. A labelled synthetic intrusion (`windows_scenario.py`) is replayed through the rules and `coverage.py` writes a coverage table and an ATT&CK Navigator layer.

```bash
pip install -r requirements-dev.txt
python3 windows_scenario.py events.jsonl && python3 sigma_engine.py events.jsonl
python3 coverage.py     # docs/coverage.md and docs/attack_navigator_layer.json
```

Current result: all 11 replayed Windows attack steps detected (the T1021.002 gap was closed with win_smb_admin_share.yml), 0 alerts on 71 normal events. These are replayed, synthetic events, not live attacks. Method and limits: [docs/sigma_and_coverage.md](docs/sigma_and_coverage.md). Coverage table: [docs/coverage.md](docs/coverage.md).

## Optional SIEM

`docker-compose.yml` starts Elasticsearch and Kibana on localhost for hands-on searching and dashboards. Security is disabled for lab convenience: never expose it beyond localhost.

## Using AI responsibly in a SOC

- The model proposes; the analyst verifies every claim against raw log lines.
- Logs are attacker-controlled input. The triage prompt treats them as untrusted data to reduce prompt-injection risk.
- Humans decide containment actions.
- Never send real customer or production data to an external AI service without approval.

## Investigation write-ups

See [docs/incident_report_template.md](docs/incident_report_template.md) for the report format used. Add your own completed reports under `docs/reports/`.
- [Incident 01: web01 intrusion](docs/reports/01-web01-intrusion.md)
## Roadmap

- [x] Detection coverage table and ATT&CK Navigator layer (replay-based)
- [x] Measured AI triage: structured output, evidence grounding and an evaluation harness
- [ ] Ship logs to Elastic/Kibana with Filebeat and build a dashboard
- [x] Windows Sysmon scenario (synthetic, labelled) and an EVTX-to-JSON converter for public datasets
- [ ] Add Wazuh, Zeek and Suricata telemetry
- [ ] Live purple-team runs with Atomic Red Team on isolated VMs (needs a machine with 4 GB+ RAM)
- [x] Sigma rules with a tested engine, validated by pySigma and convertible with sigma-cli

## Ethics and safety

All data is synthetic. Any attack simulation added later must run only against systems you own, on an isolated network.

## License

MIT, see [LICENSE](LICENSE).

**AI triage evaluation:** 15 answers from `gemini-3.5-flash-lite` (free tier). It caught every attack and resisted all 3 prompt injections, but called a benign password-typo login malicious in 3 of 3 runs. See [docs/ai_evaluation.md](docs/ai_evaluation.md).

## Real attack investigation: SQL injection in Splunk

Attacked a real OWASP Juice Shop instance with a SQL injection login bypass, captured the traffic with `tcpdump` (the app itself logged nothing), and built a two-panel Splunk dashboard from the real packet data showing the attack timeline and request-volume spike.

![Splunk dashboard showing the Juice Shop SQL injection attack timeline and traffic spike](docs/images/splunk_dashboard.png)
