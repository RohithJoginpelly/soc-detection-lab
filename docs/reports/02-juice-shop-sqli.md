# Incident Report 02: SQL Injection Authentication Bypass — OWASP Juice Shop

## Summary

A live attack was executed against a real, running instance of OWASP Juice Shop
(a deliberately vulnerable web application), using a SQL injection payload to
bypass authentication and gain administrator-level access. Unlike the rest of
this repository, which uses replayed/synthetic log data, this incident is based
on a real exploit against a real running service, with evidence captured at the
network level.

- **Target:** OWASP Juice Shop (`bkimminich/juice-shop`), running in Docker on
  `localhost:3000`
- **Technique:** SQL injection authentication bypass
- **Result:** Full administrator access obtained
- **MITRE ATT&CK:** T1190 (Exploit Public-Facing Application), T1087 (Account
  Discovery)

## Key finding: the application logged nothing

Juice Shop's default console output logs application-level events (server
startup, challenge completions) but does not log incoming HTTP requests,
successful or malicious. Searching the application's own logs for the attack
(docker logs juice | grep -i "login") returned no trace of the actual request
- only an unrelated internal "challenge solved" notification. This is a real,
common blind spot: if this were a production system with this same default
logging, a SOC team would have had zero visibility into this attack.

Because of this gap, evidence had to be captured at the network level with
tcpdump instead of relying on the application's own logs.

## Timeline

All times are from the packet capture, which is authoritative since the
application log provided none.

| Time | Method | Path | Notes |
|---|---|---|---|
| 17:22:52.588 | GET | /rest/saveLoginIp | Normal browsing |
| 17:22:52.650 | GET | /api/Quantitys/ | Normal browsing |
| 17:22:52.653 | GET | /rest/products/search?q= | Normal browsing |
| 17:22:55.423 | GET | /rest/admin/application-configuration | Reconnaissance - admin-only endpoint probed 22 seconds before the exploit, while still unauthenticated |
| 17:23:17.992 | POST | /rest/user/login | SQL injection authentication bypass |
| 17:23:17.994 | GET | /rest/user/whoami?fields=email | Identity verification immediately after exploit |
| 17:23:17.994 | GET | /rest/user/whoami | Identity verification immediately after exploit |
| 17:23:18.106 | GET | /rest/basket/1 | Exploring access gained |
| 17:23:18.107 | GET | /rest/user/whoami?fields=email | Repeated identity check |
| 17:23:18.109 | GET | /rest/user/whoami | Repeated identity check |

## Evidence

Captured with:
sudo tcpdump -i lo -w juice_attack.pcap port 3000

Full raw request (tcpdump -tttt -A -r juice_attack.pcap):

2026-12-07 17:23:17.992607 IP localhost.59034 > localhost.3000: Flags [P.], seq 1:707, ack 1, win 512, length 706
POST /rest/user/login HTTP/1.1
Host: localhost:3000
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0
Accept: application/json, text/plain, */*
Content-Type: application/json
Content-Length: 38
Origin: http://localhost:3000
Connection: keep-alive

{"email":"' OR 1=1--","password":".x"}

Integrity check: the request body is exactly 38 characters, matching the
claimed Content-Length: 38 header, confirming the capture is complete and
untampered.

## Technical analysis

The login endpoint builds a query equivalent to:

SELECT * FROM users WHERE email = INPUT1 AND password = INPUT2

The injected email value, ' OR 1=1--, has two effects:

1. OR 1=1 makes the WHERE clause evaluate to true for every row in the
   users table, regardless of the actual email or password supplied.
2. -- begins a SQL comment, causing the database to discard everything after
   it, including the entire password check.

The query returns every user in the table. The application takes the first row
returned, which is conventionally the first account created (the administrator
account), and authenticates the request as that user with no valid credentials
at all.

The 22-second gap between the admin-endpoint probe and the exploit, combined
with the immediate whoami calls after the bypass, indicates this was
deliberate and targeted rather than incidental: the attacker checked for the
existence of an admin surface first, then executed a known bypass technique,
then confirmed exactly which privileges were gained before proceeding further.

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1190 - Exploit Public-Facing Application | SQL injection against the login endpoint |
| Discovery | T1087 - Account Discovery | whoami calls immediately following the bypass |

## Impact

Full administrator access to the application, including whatever data and
functionality the admin role exposes (in Juice Shop's case, this includes
application configuration and other users' data).

## Recommendations

1. Parameterize all database queries. The root cause is string-concatenated
   SQL. Parameterized queries or an ORM with proper escaping make this class of
   injection structurally impossible.
2. Log authentication requests at the application layer, including failed
   and successful attempts, with enough detail (source, timestamp, outcome) to
   investigate without needing a packet capture.
3. Alert on requests to administrative endpoints from unauthenticated or
   newly-authenticated sessions, since legitimate users have no reason to
   probe them.
4. Rate-limit and monitor the login endpoint for anomalous payloads (quote
   characters, SQL keywords) as a defense-in-depth signal, independent of
   fixing the underlying query.

## Lessons learned

This incident demonstrated that an application's own logs cannot be assumed to
capture security-relevant events. A SOC analyst must know, in advance, what
evidence actually exists for a given system - logs, network captures, EDR,
proxy/WAF - rather than assuming logs alone are sufficient. For this
investigation, full packet capture at the network layer was the only reason
the attack was reconstructible at all; against the same attack over HTTPS, as
in a real production deployment, this specific capture technique would not
have worked, since TLS encrypts the payload.
