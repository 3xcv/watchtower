# Changelog

## 1.2.0 (2026-12-24)

- **Fix: Windows exports parse on Python 3.10.** PowerShell's round-trip time format has 7 fractional digits,
  which Python 3.10 rejected, so every event was skipped. Timestamps also accept `/Date(ms)/`
  (ConvertTo-Json) and a space instead of `T`. `Id` and `MachineName` work as well as `EventID` and `Computer`.
- **Fix: the first event of a file written by Windows PowerShell 5.1 is no longer lost** to its byte-order mark.
- **Fix: triage survives a new ingest.** Re-ingesting kept no status or note; now an alert keeps them when the same
  rule fires for the same entity at the same time.
- **Fix: syslog lines from December read in January** are dated last year, not 11 months in the future.
- **Ingest reports skipped lines**, so a wrong format no longer fails silently.
- **Stricter dashboard security:** the script and styles moved to files, so the Content-Security-Policy no longer
  allows inline code. Added `frame-ancestors 'none'`, `X-Frame-Options` and `Referrer-Policy`.

## 1.1.0 (2026-12-09)

- **New detection WT-018:** successful Windows logon after brute force (T1078, critical).
- **New detection WT-019:** Linux user account created via `useradd` (T1136.001). The parser now reads `useradd`
  lines from auth.log.
- **New `export` command:** alerts to CSV or JSON. CSV output is protected against formula injection.
- **CI:** GitHub Actions runs the tests on Linux and Windows with Python 3.10 to 3.13, plus an end-to-end
  pipeline run.
- **Fix:** terminal output no longer disappears when stdout is piped or redirected.
- **Docs:** architecture guide, L1 triage playbooks for every detection, sample incident report, dashboard
  screenshot.

## 1.0.0 (2026-12-09)

- First release: parsers for Linux auth, Apache/Nginx, UFW and Windows Security logs; 17 ATT&CK-mapped detections;
  SQLite storage; triage dashboard; Markdown incident report.
