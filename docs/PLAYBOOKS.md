# Triage playbooks

What a SOC L1 analyst does when each Watchtower alert fires. Every playbook follows the same flow:

1. **Validate**: read the evidence lines in the alert. Is it real, or a known-good cause?
2. **Scope**: what else did this entity (IP, user, host) do? Filter the alert queue and the raw logs by it.
3. **Decide**: close as `false_positive` with a note, or set `investigating` and escalate to L2 with what you found.
4. **Contain** (once L2 or the playbook approves): block, disable, isolate.

Set the status and write your findings in the dashboard's note field. The note goes into the incident report.

---

## WT-001 SSH brute force (T1110.001), high
- **Validate:** many `Failed password` lines from one IP. Are the usernames real accounts, or a dictionary (`admin`, `test`, `oracle`)?
- **Scope:** did WT-003 fire for the same IP? If so, jump to that playbook. Is the IP internal (a broken script) or external?
- **False positive:** an internal monitoring or backup host with an expired password.
- **Contain:** block the IP at the firewall. Check that `PasswordAuthentication no` and fail2ban are in place.

## WT-002 Password spraying (T1110.003), high
- **Validate:** one IP, many *different* users, few attempts each. This dodges per-account lockout.
- **Scope:** list every user it tried. Did any of them later log in from that IP (4624 / `Accepted`)?
- **Contain:** block the IP. Force a password reset for any account that logged in successfully. Check MFA coverage.

## WT-003 Successful SSH login after brute force (T1078), critical
- **Treat as a compromise until proven otherwise.** Escalate to L2 right away.
- **Scope:** what did the account do after logging in? Look for `sudo` (WT-005), new users and outbound connections.
- **Contain:** disable the account, kill its sessions, block the IP, and isolate the host if commands ran.

## WT-004 Direct root SSH login (T1078.003), medium
- **Validate:** which IP? An admin's jump host, or unknown?
- **Fix:** root login should be off (`PermitRootLogin no`). Raise a hardening ticket even if the login was legitimate.

## WT-005 Interactive root shell via sudo (T1548.003), medium
- **Validate:** was this user's `sudo bash` / `sudo su` part of planned admin work? Check the change calendar.
- **Scope:** did this user's session start with a brute-forced login (WT-003)? Then it is part of an intrusion.
- **Fix:** grant specific commands in sudoers instead of a full shell.

## WT-006 / WT-007 / WT-008 SQL injection, XSS, path traversal (T1190), high / medium / high
- **Validate:** look at the **HTTP status** in the evidence. `200` with an unusually large response size may mean the
  attack worked. `400`, `403` and `404` usually mean it failed.
- **Scope:** same IP on WT-009 / WT-010? Then it's an automated scan (common, lower urgency). Did any request return 500?
- **Contain:** block the IP or add a WAF rule. If a 200 looks successful, escalate so the developers check the
  endpoint and the database logs.

## WT-009 Web vulnerability scanner (T1595.002), low
- Usually internet noise. Check whether it was an authorised pentest or the company's own scanner. If not, block the
  IP and watch for WT-006 to WT-008 from it.

## WT-010 Web content discovery (T1595.003), medium
- A 404 flood means someone is guessing paths. Check whether any guessed path returned **200**: that is something
  exposed that shouldn't be (`/.git/`, `/backup.zip`, `/admin`).

## WT-011 Port scan (T1046), medium
- **Validate:** which ports? A sweep of 22/3389/445 is an attacker looking for a way in.
- **Scope:** the same IP on web or SSH alerts afterwards shows the attack moving forward. Is the source internal?
  An internal scan from a workstation is far more serious than one from the internet.

## WT-012 Windows logon brute force (T1110.001), high
- **Validate:** which account? `administrator` and service accounts are the usual targets. Check the 4625 failure
  reasons.
- **Scope:** any 4624 (successful logon) from the same IP afterwards?
- **Contain:** block the IP. Never expose RDP/SMB to the internet. Check the account lockout policy.

## WT-013 Local user account created (T1136.001), medium
- **Validate:** does a change ticket or IT request cover this account? Who is the `actor` that created it?
- **Scope:** was the account then added to an admin group (WT-014)? That pair is a classic persistence pattern.

## WT-014 Account added to admin group (T1098), high
- **Validate:** a ticket for the privilege change? Is the actor a real admin?
- **Contain:** if unapproved, remove the membership, disable the account and escalate. Check what the account did as
  admin.

## WT-015 Encoded or hidden PowerShell (T1059.001), high
- **Validate:** decode the `-EncodedCommand` (Base64 of UTF-16LE text, for example with CyberChef). Look for download
  cradles (`DownloadString`, `IEX`).
- **Scope:** parent process, user and host. Any network connection or new file right after?
- **Contain:** isolate the host if the decoded script downloads or runs code. Escalate.

## WT-016 Security event log cleared (T1070.001), critical
- **Almost never legitimate.** An attacker clears logs to hide what came before.
- **Scope:** everything on this host in the hour before the clear: new accounts, PowerShell, logons.
- **Contain:** isolate the host, escalate, and preserve whatever logs are left (and any forwarded copies).

## WT-017 Traffic from known malicious IP (T1071), high
- **Validate:** which feed listed the IP, and why (C2, scanner, botnet)? Check it on AbuseIPDB or VirusTotal.
- **Scope:** inbound only, or did an internal host connect *out* to it? Outbound means a possibly infected host.
- **Contain:** block it at the perimeter. Isolate any internal host that talked to it.

## WT-018 Successful Windows logon after brute force (T1078), critical
- **Treat as a compromise until proven otherwise.** Escalate to L2 right away.
- **Scope:** check the 4624 logon type (3 = network, 10 = RDP) and the target host. What did the account do next:
  new users (WT-013), group changes (WT-014), PowerShell (WT-015)?
- **Contain:** disable or reset the account, block the IP, and check which other hosts the account reached.

## WT-019 Linux user account created (T1136.001), medium
- **Validate:** is there a change ticket? Who ran `useradd`? Check the `sudo` lines just before it on the same host.
- **Scope:** did the creating session start with a brute-forced login (WT-003) or a root shell (WT-005)? Then this
  is a backdoor account. Check its shell, groups and `~/.ssh/authorized_keys`.
- **Contain:** lock the account (`usermod -L`), remove any SSH keys, and escalate if it was part of an intrusion.
