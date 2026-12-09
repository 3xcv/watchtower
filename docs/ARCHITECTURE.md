# Architecture

Watchtower is a pipeline with five stages. Each one lives in its own module.

```
log files ─> parsers.py ─> engine.py ─> store.py (SQLite) ─> server.py + dashboard.html
                                                         └─> __main__.py report (Markdown)
```

1. **Parse** (`parsers.py`): each line's format is auto-detected. A line starting with `{` is a Windows event as JSON.
   A line matching the combined log format is a web request. Anything else is tried as syslog (SSH, sudo, UFW). Lines
   that don't parse are skipped, so one bad line never aborts an ingest.
2. **Normalize**: every source becomes the same event dict (schema below), so a rule can match SSH and Windows
   failures with one condition.
3. **Detect** (`engine.py`): events are sorted by time and replayed through every rule, the way a streaming SIEM
   sees them. Threshold rules keep a sliding window per entity.
4. **Store** (`store.py`): events and alerts go to SQLite. Re-ingesting replaces the old data, so alerts never
   duplicate.
5. **Present**: the dashboard (`server.py`, `dashboard.html`) for triage, the terminal (`alerts`) and a Markdown
   incident report (`report`).

## Normalized event schema

Every event has these fields. A field is `None` when the source doesn't carry it.

| Field | Meaning |
|---|---|
| `ts` | Unix timestamp, UTC |
| `source` | `linux`, `web`, `firewall` or `windows` |
| `event` | event type (table below) |
| `host` | host that logged the event |
| `src_ip` | remote IP (localhost addresses are dropped) |
| `user` | account the event is about |
| `raw` | the original log line, kept as evidence |

Some event types add their own fields:

| `event` | From | Extra fields |
|---|---|---|
| `ssh_failed` / `ssh_success` | auth.log | `method` (success only) |
| `sudo` | auth.log | `target_user`, `cmd` |
| `linux_user_created` | auth.log (`useradd`) | none |
| `syslog` | any other syslog line | `prog` |
| `fw_block` / `fw_allow` | UFW kernel log | `dst_ip`, `proto`, `dst_port` |
| `http_request` | Apache / Nginx | `method`, `url` (URL-decoded), `status`, `ua` |
| `logon_success` (4624), `logon_failed` (4625), `process_create` (4688), `user_created` (4720), `group_member_added` (4732), `log_cleared` (1102) | Windows Security | `event_id`, `actor`, `cmd`, `process`, `group` (4732) |

Other Windows event IDs become `win_<id>`.

## Detection engine

A rule's type follows from the keys it has (see [Writing a rule](../README.md#writing-a-rule)):

| Type | Keys | Fires when |
|---|---|---|
| Match | `match` | one event matches |
| Threshold | `threshold.count`, `window` | `count` matching events from one `group_by` value fall within `window` seconds |
| Distinct count | `threshold.distinct` | `count` *different* values of a field (users, ports) from one `group_by` value fall within the window |
| Correlation | `after`, `join`, `within` | the event matches **and** rule `after` already fired for the same `join` value within `within` seconds |
| IOC | `ioc` | the named field's value is in `intel/bad_ips.txt` |

**Suppression:** after a rule fires for an entity, it stays quiet for that entity for `suppress` seconds (default
300). A 500-attempt brute force raises one alert, not 60.

Each alert stores its last matching raw lines as **evidence**, so the analyst can check the alert against the
original logs.

## Database

SQLite file `watchtower.db` (path set by `--db`).

- `events`: `id, ts, source, event, host, src_ip, user, raw`
- `alerts`: `id, rule_id, title, severity, mitre, tactic, description, ts, host, entity, count, evidence (JSON),
  status, note`

Alert status is one of `new`, `investigating`, `closed`, `false_positive`.

## JSON API

The dashboard uses this API, and you can call it too. It listens on `127.0.0.1:8800`.

| Method | Path | Does |
|---|---|---|
| GET | `/api/summary` | counts by source, severity, status, tactic, technique, top entities, alerts per hour |
| GET | `/api/alerts?severity=high&status=new` | alert list, newest first (both filters optional) |
| GET | `/api/alerts/<id>` | one alert with its evidence |
| POST | `/api/alerts/<id>` | set `{"status": "...", "note": "..."}`. Needs `Content-Type: application/json`. Body up to 10 KB, note up to 2,000 characters |

Example:

```bash
curl -s -X POST http://127.0.0.1:8800/api/alerts/3 -H "Content-Type: application/json" \
     -d '{"status": "investigating", "note": "Checking with the server owner"}'
```

## CLI reference

```
python -m watchtower [--db PATH] [--rules PATH] [--intel PATH] COMMAND

  demo     [--port 8800]   generate sample logs, ingest, print alerts, write report, open dashboard
  generate [--out DIR]     write the sample logs only (default sample_logs/)
  ingest   PATH [PATH...]  parse files or folders and run detections
  alerts                   print the alert queue, most severe first
  report   [--out FILE]    write the Markdown incident report (default reports/incident-report.md)
  export   FILE            write alerts to FILE.csv or FILE.json (CSV is protected against formula injection)
  serve    [--port 8800]   start the dashboard
```
