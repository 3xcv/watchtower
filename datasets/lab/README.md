# Attack-lab dataset (real logs)

These logs were produced by **real attack tools against a real Linux victim**, using
[`lab/attack-lab.sh`](../../lab/attack-lab.sh). Nothing in them is generated or edited, with one exception: the
host name in `auth.log` is replaced with `web01`.

| File | What it is | Lines | SHA-256 |
|---|---|---|---|
| `auth.log` | sshd, sudo and useradd messages, exported from the systemd journal in syslog format (UTC) | 166 | `c4ee8bcb63188414d7434d776320d21fd8d9f1bb6935c1eadfc54f0b87d30969` |
| `access.log` | nginx 1.18 access log, combined format (local time, +04:00) | 6,311 | `594960b9d1f1716abee76bddaea86a0d1c29eea91da6c30b117150fddbc3f7e8` |

The packet capture of the same run is in the Lantern project (`datasets/lab/attack-lab.pcap`).

## Setup

Ubuntu 20.04.6 in WSL2. The attacker is in its own network namespace with the address `203.0.113.66` (RFC 5737
documentation range). The victim `10.99.0.10` runs a dedicated OpenSSH 8.2p1 and nginx 1.18 bound to that
address. The account `webadmin` has a weak password and sudo rights. The lab removes all of it at the end.

## What happened (UTC, 2026-12-23)

| Time | Step | Tool |
|---|---|---|
| 22:28:06 | ping and SYN scan of the top 1000 ports | Nmap 7.80 |
| 22:28:20 | service and version detection on 22 and 80 | Nmap 7.80 `-sV` |
| 22:28:40 | web vulnerability scan, 60 s, about 6,200 requests | Nikto 2.1.5 |
| 22:28:47 | SQL injection, path traversal, XSS, Log4Shell and Shellshock payloads | curl |
| 22:28:48 | password spray: `Spring2026!` against 8 common account names | Hydra 9.0 |
| 22:28:57 | brute force of `webadmin` (the 24th password is right) | Hydra 9.0 |
| 22:29:12 | root password guessing (fails) | Hydra 9.0 |
| 22:30:05 | SSH in as `webadmin`, `sudo /bin/bash`, `sudo useradd sysupdate`, `sudo cat /etc/shadow` | ssh, sudo |

## What Watchtower finds

```
python -m watchtower ingest datasets/lab --year 2026
python -m watchtower incidents
```

Ten alerts, linked into **one incident**: `Reconnaissance > Initial Access > Credential Access > Privilege
Escalation > Persistence`.

| Rule | Alert | Why it fired |
|---|---|---|
| WT-009 | Web vulnerability scanner | Nikto's User-Agent |
| WT-010 | Web content discovery | Nikto: about 6,160 404 responses |
| WT-006 / 007 / 008 | SQL injection, XSS, path traversal | the curl payloads (Nikto's own probes too) |
| WT-002 | Password spraying | 6+ accounts failed from one IP within 5 minutes |
| WT-001 | SSH brute force | 8+ failed passwords from one IP within 60 s |
| WT-003 | **Successful SSH login after brute force** (critical) | `Accepted password for webadmin from 203.0.113.66` |
| WT-005 | Interactive root shell via sudo | `COMMAND=/bin/bash -c id` |
| WT-019 | Linux user account created | `new user: name=sysupdate` |

What it does **not** alert on, and why:
- The root guessing has no separate alert. It is part of the brute-force alert, which is suppressed for 5 minutes
  per source so one attack does not become 50 alerts.
- There is no direct-root-login alert (WT-004), because root never got in.
