<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,100:00d4ff&height=180&section=header&text=Watchtower&fontSize=56&fontColor=ffffff&fontAlignY=34&desc=a%20lightweight%20SIEM%20for%20log-based%20threat%20detection&descAlignY=56&descSize=17" alt="Watchtower: a lightweight SIEM for log-based threat detection" width="100%"/>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=500&size=19&pause=1200&color=00D4FF&center=true&vCenter=true&width=640&lines=19%20ATT%26CK-mapped%20detections;Alerts%20grouped%20into%20incidents;Tested%20on%20a%20real%20lab%20attack;Live%20tail%20-F%20and%20syslog" alt="19 ATT&CK-mapped detections · Alerts grouped into incidents · Tested on a real lab attack · Live tail -F and syslog"/>
</p>

<p align="center">
  <a href="https://github.com/3xcv/watchtower/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/3xcv/watchtower/tests.yml?branch=main&style=for-the-badge&label=tests&labelColor=0d1117" alt="tests"/></a>
  <a href="https://github.com/3xcv/watchtower/releases/latest"><img src="https://img.shields.io/github/v/release/3xcv/watchtower?style=for-the-badge&labelColor=0d1117&color=00d4ff" alt="latest release"/></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&labelColor=0d1117" alt="Python: 3.10+"/>
  <img src="https://img.shields.io/badge/Dependencies-none-2ea44f?style=for-the-badge&labelColor=0d1117" alt="Dependencies: none"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge&labelColor=0d1117" alt="License: MIT"/>
</p>
<p align="center">
  <img src="https://img.shields.io/badge/ATT%26CK-19%20rules-C8102E?style=for-the-badge&labelColor=0d1117" alt="ATT&CK: 19 rules"/>
  <img src="https://img.shields.io/badge/SQLite-storage-003B57?style=for-the-badge&labelColor=0d1117" alt="SQLite: storage"/>
</p>

<p align="center"><a href="#quick-start">Quick start</a> · <a href="#real-attack-data">Real attack data</a> · <a href="#supported-log-sources">Supported log sources</a> · <a href="#detection-coverage">Detection coverage</a> · <a href="#writing-a-rule">Writing a rule</a> · <a href="#the-demo-attack-story">The demo attack story</a></p>

---

<p align="center"><img src="docs/demo.gif" alt="Watchtower ingesting the real lab attack and grouping 10 alerts into one incident" width="100%"/></p>

Watchtower ingests logs from Linux servers, web servers, firewalls and Windows hosts, normalizes them into one
event format, runs detection rules mapped to **MITRE ATT&CK**, and gives a SOC analyst a dashboard to triage the
alerts, plus a Markdown incident report.

It is pure Python 3.10+ standard library: no installs, no external services.

![Watchtower dashboard](docs/dashboard.png)

**What this project demonstrates:** log analysis across Linux, web, firewall and Windows sources, detection
engineering (threshold, distinct-count, correlation and IOC rules), MITRE ATT&CK mapping, alert triage and tuning
against false positives, incident reporting, and secure handling of attacker-controlled data.

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | pipeline, normalized event schema, detection engine, database, JSON API, CLI reference |
| [docs/PLAYBOOKS.md](docs/PLAYBOOKS.md) | L1 triage playbook for every detection: validate, scope, decide, contain |
| [docs/sample-incident-report.md](docs/sample-incident-report.md) | the incident report Watchtower generates for the demo attack |

```
 auth.log ─┐                                       ┌─> SQLite ─> Dashboard (triage: new / investigating / closed)
access.log ─┼─> parsers ─> normalized ─> detection ─┤
   ufw.log ─┤   (auto-     events       engine     └─> Markdown incident report
4624/4625… ─┘   detect)    sorted by    19 JSON rules + threat-intel IOC list
 (JSON)                    time
```

## Quick start

```bash
python -m watchtower demo
```

This generates 3 hours of realistic logs (~1,350 events) with an attack story hidden in normal traffic, runs the
detections, prints the alert queue, writes `reports/incident-report.md`, and opens the dashboard at
http://127.0.0.1:8800.

Run it on your own logs:

```bash
python -m watchtower ingest /var/log/auth.log /var/log/nginx/access.log /var/log/ufw.log
python -m watchtower alerts      # alert queue in the terminal
python -m watchtower report      # reports/incident-report.md
python -m watchtower export alerts.csv   # or alerts.json, for ticketing / Excel
python -m watchtower serve       # dashboard
python -m watchtower incidents   # alerts grouped into attack stories
```

Ingest appends: each log line is stored once (by SHA-256), so running it again, or on a growing file, never
double counts. Use `--replace` to start over, and `--year` for syslog files from an earlier year.

**Live monitoring:**

```bash
python -m watchtower follow /var/log/auth.log /var/log/nginx/access.log --serve   # tail -F, alerts as they happen
python -m watchtower syslog --host 0.0.0.0 --listen 5514 --serve                  # receive syslog over UDP
```

The syslog receiver reads RFC 3164 and RFC 5424. To forward from rsyslog, add `*.* @WATCHTOWER_IP:5514`.

## Real attack data

`datasets/lab/` holds real logs from [`lab/attack-lab.sh`](lab/attack-lab.sh), which runs Nmap, Nikto, curl
payloads and Hydra against a throwaway Linux victim in WSL2, then logs in with the cracked password and uses sudo
to get a root shell and create a backdoor account. Watchtower turns it into 10 alerts and **one incident**:

```bash
python -m watchtower lab
```

![The lab attack as one incident](docs/lab-incident.png)

Alerts become an incident when they share an attacker IP or an account (not root), or hit the same host within
30 minutes. The kill chain is listed in the order the attacker reached each tactic. See
[`datasets/lab/README.md`](datasets/lab/README.md) for the timeline and every alert.

Windows Security events are read as JSON lines. To export them from a Windows machine (run as Administrator):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4688,4720,4732,1102} -MaxEvents 5000 |
  ForEach-Object { $x = [xml]$_.ToXml(); $d = @{ EventID = $_.Id; TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o'); Computer = $_.MachineName }
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; $d | ConvertTo-Json -Compress } |
  Set-Content -Encoding utf8 windows_security.jsonl
```

## Supported log sources

| Source | Format | Events extracted |
|---|---|---|
| Linux auth | syslog `auth.log` / `secure` | SSH failed / accepted logins, sudo commands, `useradd` account creation |
| Web server | Apache / Nginx combined log | requests (URL is URL-decoded before detection), status, User-Agent |
| Firewall | UFW kernel log | blocked / allowed connections, destination port |
| Windows | Security log as JSON lines | 4624, 4625, 4688, 4720, 4732, 1102 |

## Detection coverage

| ID | Detection | Type | ATT&CK | Tactic | Severity |
|---|---|---|---|---|---|
| WT-001 | SSH brute force (8 fails / 60 s per IP) | threshold | T1110.001 | Credential Access | high |
| WT-002 | Password spraying (6 users / 5 min per IP, SSH + Windows) | distinct count | T1110.003 | Credential Access | high |
| WT-003 | Successful SSH login after brute force | correlation | T1078 | Initial Access | critical |
| WT-004 | Direct root SSH login | match | T1078.003 | Privilege Escalation | medium |
| WT-005 | Interactive root shell via sudo | match | T1548.003 | Privilege Escalation | medium |
| WT-006 | SQL injection attempt | regex | T1190 | Initial Access | high |
| WT-007 | Cross-site scripting attempt | regex | T1190 | Initial Access | medium |
| WT-008 | Path traversal attempt | regex | T1190 | Initial Access | high |
| WT-009 | Web vulnerability scanner User-Agent | regex | T1595.002 | Reconnaissance | low |
| WT-010 | Web content discovery (20 × 404 / 60 s) | threshold | T1595.003 | Reconnaissance | medium |
| WT-011 | Port scan (10 ports / 60 s) | distinct count | T1046 | Discovery | medium |
| WT-012 | Windows logon brute force (10 × 4625 / 2 min) | threshold | T1110.001 | Credential Access | high |
| WT-013 | Local user account created (4720) | match | T1136.001 | Persistence | medium |
| WT-014 | Account added to admin group (4732) | regex | T1098 | Persistence | high |
| WT-015 | Encoded / hidden PowerShell (4688) | regex | T1059.001 | Execution | high |
| WT-016 | Security event log cleared (1102) | match | T1070.001 | Defense Evasion | critical |
| WT-017 | Traffic from known malicious IP | IOC lookup | T1071 | Command and Control | high |
| WT-018 | Successful Windows logon after brute force | correlation | T1078 | Initial Access | critical |
| WT-019 | Linux user account created (`useradd`) | match | T1136.001 | Persistence | medium |

Every rule is suppressed for 5 minutes per entity (IP, user or host) after it fires, so one attack produces one
alert instead of hundreds. This is the alert-fatigue problem real SOCs tune for.

## Writing a rule

Rules live in [`watchtower/rules.json`](watchtower/rules.json). A rule's kind follows from its keys:

```json
{"id": "WT-011", "title": "Port scan", "severity": "medium", "mitre": "T1046", "tactic": "Discovery",
 "match": {"event": "fw_block"},
 "group_by": "src_ip", "threshold": {"count": 10, "window": 60, "distinct": "dst_port"}}
```

- `match`: field equals a value, is one of a list, or (key ending in `~`) matches a case-insensitive regex.
- `threshold`: `count` events (or `distinct` values of a field) sharing `group_by` within `window` seconds.
- `after` + `join` + `within`: correlation. Fires only if rule `after` already fired for the same `join` value.
- `ioc`: the named field must be in `intel/bad_ips.txt`.
- `suppress`: seconds before the same rule can fire again for the same entity (default 300).
- `entity`: which field names the alert's entity (default `src_ip`), for example `user` or `host`.

## The demo attack story

| Time | Actor | What happens | Caught by |
|---|---|---|---|
| +30 min | 203.0.113.45 | Port scan of 20 ports | WT-011 |
| +40 min | 203.0.113.45 | gobuster directory brute force | WT-009, WT-010 |
| +50 min | 203.0.113.45 | sqlmap SQL injection, XSS, `../../etc/passwd` | WT-006, WT-007, WT-008 |
| +67 min | 203.0.113.45 | SSH brute force, logs in as `deploy`, `sudo /bin/bash`, creates backdoor user `sysupdate` | WT-001, WT-003, WT-005, WT-019 |
| +83 min | 198.51.100.23 | Password spray against the domain controller | WT-002 |
| +93 min | 198.51.100.77 | Brute force against `administrator`, then logs on with the guessed password | WT-012, WT-018 |
| +108 min | WS07 (insider) | Creates `svc_backup2`, adds it to Administrators, runs encoded PowerShell, clears the Security log | WT-013, WT-014, WT-015, WT-016 |
| +117 min | 192.0.2.66 | Known-bad IP browses the site | WT-017 |
| +120 min | 10.0.0.99 | Direct root SSH login | WT-004 |

All attacker IPs come from the RFC 5737 documentation ranges.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests check the parsers, that **every rule fires exactly once** on the attack story, that **normal activity
produces zero alerts** (no false positives over ~1,300 benign events), that thresholds expire, that each correlation rule
needs its prior alert, and that the API validates input.

## Security notes

- The dashboard binds to `127.0.0.1` only and has no login: it is a single-analyst local tool.
- Log lines are attacker-controlled, so the dashboard writes all data with `textContent`, never `innerHTML`, and
  sends a strict Content-Security-Policy (no inline script or style, no framing). Without this, an XSS payload in
  a request URL would execute in the analyst's browser.
- The API accepts only `application/json` POSTs, which a cross-site HTML form cannot send.
- All SQL is parameterized. Malformed log lines are skipped, not fatal.

## Limitations and next steps

- Batch ingest: logs are loaded into memory and re-ingesting replaces stored alerts and triage notes. Next: a
  `watch` mode that tails files and keeps alerts across runs.
- Syslog lines carry no year or time zone; Watchtower assumes the current year and UTC.
- Next: Sigma rule import, GeoIP / AbuseIPDB enrichment, impossible-travel detection, email/Slack alerting.

## Project layout

```
watchtower/
  parsers.py      log formats -> normalized events
  engine.py       detection engine (match, threshold, distinct, correlation, IOC, suppression)
  rules.json      detection rules
  store.py        SQLite storage and summary stats
  server.py       dashboard + JSON API
  incidents.py    alert grouping into incidents
  dashboard.html  analyst UI (markup only)
  static/         dashboard.js and dashboard.css, served as files so the CSP can forbid inline code
  samples.py      demo log generator
  __main__.py     CLI
intel/bad_ips.txt threat-intel blocklist
lab/attack-lab.sh real attack lab (Linux, root)
datasets/lab/     real logs from the lab
tests/            unittest suite
docs/             architecture, triage playbooks, sample report
```

## License

MIT. See [LICENSE](LICENSE).
