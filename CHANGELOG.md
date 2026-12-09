# Changelog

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
