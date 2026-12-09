# Watchtower Incident Report

Generated 2026-12-09 10:59:59 UTC. Log window: 2026-12-09 08:00:17 to 2026-12-09 10:59:20 UTC.

## Summary

- Events analysed: **1352** (firewall: 64, linux: 83, web: 934, windows: 271)
- Alerts: **17** (critical: 2, high: 8, medium: 6, low: 1)
- Most active entities: `203.0.113.45` (8), `WS07` (2), `svc_backup2` (2), `10.0.0.99` (1), `192.0.2.66` (1), `198.51.100.77` (1), `198.51.100.23` (1), `deploy` (1)

## ATT&CK coverage

| Tactic | Alerts |
|---|---|
| Initial Access | 4 |
| Credential Access | 3 |
| Privilege Escalation | 2 |
| Persistence | 2 |
| Reconnaissance | 2 |
| Command and Control | 1 |
| Defense Evasion | 1 |
| Execution | 1 |
| Discovery | 1 |

## Timeline

| Time (UTC) | Severity | Rule | ATT&CK | Entity | Status |
|---|---|---|---|---|---|
| 2026-12-09 08:30:05 | medium | Port scan | T1046 | `203.0.113.45` | new |
| 2026-12-09 08:39:59 | low | Web vulnerability scanner | T1595.002 | `203.0.113.45` | new |
| 2026-12-09 08:40:21 | medium | Web content discovery (404 flood) | T1595.003 | `203.0.113.45` | new |
| 2026-12-09 08:49:59 | high | SQL injection attempt | T1190 | `203.0.113.45` | new |
| 2026-12-09 08:51:39 | medium | Cross-site scripting attempt | T1190 | `203.0.113.45` | new |
| 2026-12-09 08:53:19 | high | Path traversal attempt | T1190 | `203.0.113.45` | new |
| 2026-12-09 09:06:56 | high | SSH brute force | T1110.001 | `203.0.113.45` | new |
| 2026-12-09 09:08:39 | critical | Successful SSH login after brute force | T1078 | `203.0.113.45` | new |
| 2026-12-09 09:09:59 | medium | Interactive root shell via sudo | T1548.003 | `deploy` | new |
| 2026-12-09 09:24:04 | high | Password spraying | T1110.003 | `198.51.100.23` | new |
| 2026-12-09 09:33:55 | high | Windows logon brute force | T1110.001 | `198.51.100.77` | new |
| 2026-12-09 09:48:19 | medium | Local user account created | T1136.001 | `svc_backup2` | new |
| 2026-12-09 09:48:49 | high | Account added to admin group | T1098 | `svc_backup2` | new |
| 2026-12-09 09:49:59 | high | Encoded or hidden PowerShell | T1059.001 | `WS07` | new |
| 2026-12-09 09:54:59 | critical | Security event log cleared | T1070.001 | `WS07` | new |
| 2026-12-09 09:56:39 | high | Traffic from known malicious IP | T1071 | `192.0.2.66` | new |
| 2026-12-09 09:59:59 | medium | Direct root SSH login | T1078.003 | `10.0.0.99` | new |

## Alert details

### #8 Successful SSH login after brute force (critical)

A source that was brute forcing SSH has now logged in: likely compromised account.

- ATT&CK: [T1078](https://attack.mitre.org/techniques/T1078/) (Initial Access)
- Entity: `203.0.113.45`, host: `web01`, matching events: 1
- Status: new

```
Dec  9 09:08:39 web01 sshd[59344]: Accepted password for deploy from 203.0.113.45 port 47529 ssh2
```

### #15 Security event log cleared (critical)

The Security log was cleared (1102): a common step to hide an intrusion.

- ATT&CK: [T1070.001](https://attack.mitre.org/techniques/T1070/001/) (Defense Evasion)
- Entity: `WS07`, host: `WS07`, matching events: 1
- Status: new

```
{"TimeCreated": "2026-12-09T09:54:59Z", "EventID": 1102, "Computer": "WS07", "SubjectUserName": "svc_backup2"}
```

### #4 SQL injection attempt (high)

SQL injection syntax in a requested URL.

- ATT&CK: [T1190](https://attack.mitre.org/techniques/T1190/) (Initial Access)
- Entity: `203.0.113.45`, host: `-`, matching events: 1
- Status: new

```
203.0.113.45 - - [09/Dec/2026:08:49:59 +0000] "GET /products?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 500 196 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
```

### #6 Path traversal attempt (high)

Directory traversal or sensitive file path in a requested URL.

- ATT&CK: [T1190](https://attack.mitre.org/techniques/T1190/) (Initial Access)
- Entity: `203.0.113.45`, host: `-`, matching events: 1
- Status: new

```
203.0.113.45 - - [09/Dec/2026:08:53:19 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 196 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
```

### #7 SSH brute force (high)

Many failed SSH passwords from one source in a short time.

- ATT&CK: [T1110.001](https://attack.mitre.org/techniques/T1110/001/) (Credential Access)
- Entity: `203.0.113.45`, host: `web01`, matching events: 8
- Status: new

```
Dec  9 09:06:46 web01 sshd[15398]: Failed password for invalid user admin from 203.0.113.45 port 50510 ssh2
Dec  9 09:06:49 web01 sshd[27311]: Failed password for deploy from 203.0.113.45 port 62141 ssh2
Dec  9 09:06:51 web01 sshd[33572]: Failed password for root from 203.0.113.45 port 57884 ssh2
Dec  9 09:06:54 web01 sshd[53484]: Failed password for invalid user admin from 203.0.113.45 port 46472 ssh2
Dec  9 09:06:56 web01 sshd[12337]: Failed password for deploy from 203.0.113.45 port 42210 ssh2
```

### #10 Password spraying (high)

One source failing logons against many different accounts.

- ATT&CK: [T1110.003](https://attack.mitre.org/techniques/T1110/003/) (Credential Access)
- Entity: `198.51.100.23`, host: `DC01`, matching events: 6
- Status: new

```
{"TimeCreated": "2026-12-09T09:23:28Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "bob", "IpAddress": "198.51.100.23", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:23:37Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "carol", "IpAddress": "198.51.100.23", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:23:46Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "dave", "IpAddress": "198.51.100.23", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:23:55Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "erin", "IpAddress": "198.51.100.23", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:24:04Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "frank", "IpAddress": "198.51.100.23", "LogonType": 3}
```

### #11 Windows logon brute force (high)

Many failed Windows logons (4625) from one source.

- ATT&CK: [T1110.001](https://attack.mitre.org/techniques/T1110/001/) (Credential Access)
- Entity: `198.51.100.77`, host: `DC01`, matching events: 10
- Status: new

```
{"TimeCreated": "2026-12-09T09:33:39Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "administrator", "IpAddress": "198.51.100.77", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:33:43Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "administrator", "IpAddress": "198.51.100.77", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:33:47Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "administrator", "IpAddress": "198.51.100.77", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:33:51Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "administrator", "IpAddress": "198.51.100.77", "LogonType": 3}
{"TimeCreated": "2026-12-09T09:33:55Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "administrator", "IpAddress": "198.51.100.77", "LogonType": 3}
```

### #13 Account added to admin group (high)

A user was added to a privileged group (4732).

- ATT&CK: [T1098](https://attack.mitre.org/techniques/T1098/) (Persistence)
- Entity: `svc_backup2`, host: `WS07`, matching events: 1
- Status: new

```
{"TimeCreated": "2026-12-09T09:48:49Z", "EventID": 4732, "Computer": "WS07", "SubjectUserName": "erin", "TargetUserName": "Administrators", "MemberName": "svc_backup2"}
```

### #14 Encoded or hidden PowerShell (high)

PowerShell started with an encoded command, hidden window or download cradle.

- ATT&CK: [T1059.001](https://attack.mitre.org/techniques/T1059/001/) (Execution)
- Entity: `WS07`, host: `WS07`, matching events: 1
- Status: new

```
{"TimeCreated": "2026-12-09T09:49:59Z", "EventID": 4688, "Computer": "WS07", "SubjectUserName": "svc_backup2", "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"}
```

### #16 Traffic from known malicious IP (high)

Source IP is on the threat-intel blocklist (intel/bad_ips.txt).

- ATT&CK: [T1071](https://attack.mitre.org/techniques/T1071/) (Command and Control)
- Entity: `192.0.2.66`, host: `-`, matching events: 1
- Status: new

```
192.0.2.66 - - [09/Dec/2026:09:56:39 +0000] "GET /static/app.js HTTP/1.1" 200 1724 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148"
```

### #1 Port scan (medium)

One source hit many different ports that the firewall blocked.

- ATT&CK: [T1046](https://attack.mitre.org/techniques/T1046/) (Discovery)
- Entity: `203.0.113.45`, host: `fw01`, matching events: 10
- Status: new

```
Dec  9 08:30:02 fw01 kernel: [57700.520] [UFW BLOCK] IN=eth0 OUT= MAC= SRC=203.0.113.45 DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID=33279 PROTO=TCP SPT=59855 DPT=80 WINDOW=1024 RES=0x00 SYN URGP=0
Dec  9 08:30:03 fw01 kernel: [38917.818] [UFW BLOCK] IN=eth0 OUT= MAC= SRC=203.0.113.45 DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID=22797 PROTO=TCP SPT=63823 DPT=110 WINDOW=1024 RES=0x00 SYN URGP=0
Dec  9 08:30:03 fw01 kernel: [49291.830] [UFW BLOCK] IN=eth0 OUT= MAC= SRC=203.0.113.45 DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID=11091 PROTO=TCP SPT=36567 DPT=135 WINDOW=1024 RES=0x00 SYN URGP=0
Dec  9 08:30:04 fw01 kernel: [67925.640] [UFW BLOCK] IN=eth0 OUT= MAC= SRC=203.0.113.45 DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID=32357 PROTO=TCP SPT=37470 DPT=139 WINDOW=1024 RES=0x00 SYN URGP=0
Dec  9 08:30:05 fw01 kernel: [49734.397] [UFW BLOCK] IN=eth0 OUT= MAC= SRC=203.0.113.45 DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID=56440 PROTO=TCP SPT=43730 DPT=143 WINDOW=1024 RES=0x00 SYN URGP=0
```

### #3 Web content discovery (404 flood) (medium)

Many 404 responses for one source: directory or file brute forcing.

- ATT&CK: [T1595.003](https://attack.mitre.org/techniques/T1595/003/) (Reconnaissance)
- Entity: `203.0.113.45`, host: `-`, matching events: 20
- Status: new

```
203.0.113.45 - - [09/Dec/2026:08:40:17 +0000] "GET /api/v1 HTTP/1.1" 404 196 "-" "gobuster/3.6"
203.0.113.45 - - [09/Dec/2026:08:40:18 +0000] "GET /cgi-bin HTTP/1.1" 404 196 "-" "gobuster/3.6"
203.0.113.45 - - [09/Dec/2026:08:40:19 +0000] "GET /administrator HTTP/1.1" 404 196 "-" "gobuster/3.6"
203.0.113.45 - - [09/Dec/2026:08:40:20 +0000] "GET /login.php HTTP/1.1" 404 196 "-" "gobuster/3.6"
203.0.113.45 - - [09/Dec/2026:08:40:21 +0000] "GET /shell.php HTTP/1.1" 404 196 "-" "gobuster/3.6"
```

### #5 Cross-site scripting attempt (medium)

Script injection payload in a requested URL.

- ATT&CK: [T1190](https://attack.mitre.org/techniques/T1190/) (Initial Access)
- Entity: `203.0.113.45`, host: `-`, matching events: 1
- Status: new

```
203.0.113.45 - - [09/Dec/2026:08:51:39 +0000] "GET /search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1" 200 4112 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
```

### #9 Interactive root shell via sudo (medium)

sudo used to spawn a shell or su, instead of a specific command.

- ATT&CK: [T1548.003](https://attack.mitre.org/techniques/T1548/003/) (Privilege Escalation)
- Entity: `deploy`, host: `web01`, matching events: 1
- Status: new

```
Dec  9 09:09:59 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
```

### #12 Local user account created (medium)

A new account was created (4720). Confirm it matches a change ticket.

- ATT&CK: [T1136.001](https://attack.mitre.org/techniques/T1136/001/) (Persistence)
- Entity: `svc_backup2`, host: `WS07`, matching events: 1
- Status: new

```
{"TimeCreated": "2026-12-09T09:48:19Z", "EventID": 4720, "Computer": "WS07", "SubjectUserName": "erin", "TargetUserName": "svc_backup2"}
```

### #17 Direct root SSH login (medium)

root logged in over SSH. Root login should be disabled; admins should use sudo.

- ATT&CK: [T1078.003](https://attack.mitre.org/techniques/T1078/003/) (Privilege Escalation)
- Entity: `10.0.0.99`, host: `web01`, matching events: 1
- Status: new

```
Dec  9 09:59:59 web01 sshd[23205]: Accepted publickey for root from 10.0.0.99 port 59768 ssh2
```

### #2 Web vulnerability scanner (low)

User-Agent of a known attack tool.

- ATT&CK: [T1595.002](https://attack.mitre.org/techniques/T1595/002/) (Reconnaissance)
- Entity: `203.0.113.45`, host: `-`, matching events: 1
- Status: new

```
203.0.113.45 - - [09/Dec/2026:08:39:59 +0000] "GET /admin HTTP/1.1" 404 196 "-" "gobuster/3.6"
```
