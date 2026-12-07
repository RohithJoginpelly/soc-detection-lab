# Detection coverage (replay-based)

Generated 2026-12-07 by `coverage.py`.

> Attacks here are **replayed telemetry**, not live execution on a victim machine. Windows events are synthetic Sysmon-style records with ground-truth labels; Linux/web results come from `detect.py` on the lab's generated logs.

## Summary

| Measure | Result |
|---|---|
| Windows attack steps replayed | 11 |
| Steps with an alert | 10 |
| Steps missed | 1 |
| Normal events replayed | 71 |
| Alerts on normal events (false positives) | 0 |
| Sigma rules loaded | 10 |
| Techniques in the Navigator layer | 20 (19 detected) |

Zero false positives is expected here: the normal-activity set is small and was written alongside the rules. Treat it as a regression check, not proof of production accuracy.

## Techniques

| Technique | Name | Status | Rules | Source |
|---|---|---|---|---|
| T1021.002 | Remote Services: SMB/Windows Admin Shares | **GAP: replayed, no alert** | - | Windows Sysmon replay |
| T1003.001 | OS Credential Dumping: LSASS Memory | Detected | Suspicious Process Access To LSASS | Windows Sysmon replay |
| T1053 | Scheduled Task/Job | Detected | new_user_then_cron, suspicious_sudo | Linux/web logs (detect.py) |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Detected | Scheduled Task Created With schtasks | Windows Sysmon replay |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Detected | PowerShell Encoded Command | Windows Sysmon replay |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | Detected | Windows Event Log Cleared With wevtutil | Windows Sysmon replay |
| T1078 | Valid Accounts | Detected | ssh_success_after_bruteforce | Linux/web logs (detect.py) |
| T1098 | Account Manipulation | Detected | Account Added To Local Administrators Group | Windows Sysmon replay |
| T1105 | Ingress Tool Transfer | Detected | Certutil Used To Download A File, suspicious_sudo | Linux/web logs (detect.py); Windows Sysmon replay |
| T1110 | Brute Force | Detected | ssh_bruteforce | Linux/web logs (detect.py) |
| T1110.003 | Brute Force: Password Spraying | Detected | slow_spray | Linux/web logs (detect.py) |
| T1136 | Create Account | Detected | new_user_then_cron, suspicious_sudo | Linux/web logs (detect.py) |
| T1136.001 | Create Account: Local Account | Detected | Local User Account Added With net.exe | Windows Sysmon replay |
| T1190 | Exploit Public-Facing Application | Detected | sqli_attempt | Linux/web logs (detect.py) |
| T1204.002 | User Execution: Malicious File | Detected | Office Application Spawns Command Shell | Windows Sysmon replay |
| T1505.003 | Server Software Component: Web Shell | Detected | webshell | Linux/web logs (detect.py) |
| T1547.001 | Boot or Logon Autostart: Registry Run Keys | Detected | Registry Run Key Value Set | Windows Sysmon replay |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Detected | Defender Real-Time Protection Disabled Via PowerShell | Windows Sysmon replay |
| T1595 | Active Scanning | Detected | scanner_ua | Linux/web logs (detect.py) |
| T1595.003 | Active Scanning: Wordlist Scanning | Detected | 404_burst | Linux/web logs (detect.py) |

## Gaps to close

- **T1021.002** Remote Services: SMB/Windows Admin Shares: write a Sigma rule, add its positive and negative test, then rerun `python3 coverage.py`.
