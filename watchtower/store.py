"""SQLite storage for events and alerts.

Events are append-only and deduplicated by the SHA-256 of their raw line, so the same log can be ingested again,
or followed live, without double counting. Alerts are derived data: after new events arrive, detection runs again
over every stored event and the alert table is rebuilt. An analyst's status and note carry over to the same alert.
"""
import hashlib
import json
import sqlite3
from collections import Counter

STATUSES = ('new', 'investigating', 'closed', 'false_positive')

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL, source TEXT, event TEXT,
    host TEXT, src_ip TEXT, user TEXT, raw TEXT, sha TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, rule_id TEXT, title TEXT, severity TEXT,
    mitre TEXT, tactic TEXT, description TEXT, ts REAL, host TEXT, entity TEXT, count INTEGER,
    evidence TEXT, status TEXT DEFAULT 'new', note TEXT DEFAULT '', src_ip TEXT, user TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
"""
# Columns added after 1.x: an older database is upgraded in place (its old events have no stored data and are
# skipped by detection until the logs are ingested again).
MIGRATIONS = [('events', 'sha', 'TEXT'), ('events', 'data', 'TEXT'), ('alerts', 'src_ip', 'TEXT'), ('alerts', 'user', 'TEXT')]


def connect(path):
    db = sqlite3.connect(path, check_same_thread=False, timeout=30)
    db.row_factory = sqlite3.Row
    if path != ':memory:':
        db.execute('PRAGMA journal_mode=WAL')  # the dashboard can read while follow/syslog write
    db.executescript(SCHEMA)
    for table, col, kind in MIGRATIONS:
        if col not in {r[1] for r in db.execute(f'PRAGMA table_info({table})')}:
            db.execute(f'ALTER TABLE {table} ADD COLUMN {col} {kind}')
    db.execute('CREATE UNIQUE INDEX IF NOT EXISTS events_sha ON events(sha)')
    return db


def sha(raw):
    return hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()


def add_events(db, events):
    """Store new events; lines already stored are ignored. Returns how many were new."""
    with db:
        before = db.total_changes
        db.executemany('INSERT OR IGNORE INTO events (ts, source, event, host, src_ip, user, raw, sha, data) '
                       'VALUES (?,?,?,?,?,?,?,?,?)',
                       [(e['ts'], e['source'], e['event'], e.get('host'), e.get('src_ip'), e.get('user'), e['raw'],
                         sha(e['raw']), json.dumps(e)) for e in events])
        return db.total_changes - before


def all_events(db):
    return [json.loads(r[0]) for r in db.execute('SELECT data FROM events WHERE data IS NOT NULL ORDER BY ts, id')]


def clear(db):
    with db:
        db.execute('DELETE FROM events')
        db.execute('DELETE FROM alerts')


def save_alerts(db, alerts):
    """Replace the alert table with a fresh detection run. Returns how many alerts kept their triage."""
    triage = {(r['rule_id'], r['entity'], r['ts']): (r['status'], r['note'])
              for r in db.execute("SELECT rule_id, entity, ts, status, note FROM alerts WHERE status != 'new' OR note != ''")}
    with db:
        db.execute('DELETE FROM alerts')
        db.executemany('INSERT INTO alerts (rule_id, title, severity, mitre, tactic, description, ts, host, entity, '
                       'count, evidence, src_ip, user) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       [(a['rule_id'], a['title'], a['severity'], a['mitre'], a['tactic'], a['description'], a['ts'],
                         a['host'], a['entity'], a['count'], json.dumps(a['evidence']), a.get('src_ip'), a.get('user'))
                        for a in alerts])
        kept = 0
        for (rule_id, entity, ts), (status, note) in triage.items():
            kept += db.execute('UPDATE alerts SET status = ?, note = ? WHERE rule_id = ? AND entity IS ? AND ts = ?',
                               (status, note, rule_id, entity, ts)).rowcount
    return kept


def save(db, events, alerts):
    """Replace everything with one ingest (the 1.x behaviour, kept for scripts and tests)."""
    with db:
        db.execute('DELETE FROM events')
    add_events(db, events)
    return save_alerts(db, alerts)  # alerts are untouched until here, so their triage carries over


def _alert(row):
    a = dict(row)
    a['evidence'] = json.loads(a['evidence'])
    return a


def alerts(db, severity=None, status=None):
    sql, args = 'SELECT * FROM alerts WHERE 1=1', []
    if severity:
        sql += ' AND severity = ?'
        args.append(severity)
    if status:
        sql += ' AND status = ?'
        args.append(status)
    return [_alert(r) for r in db.execute(sql + ' ORDER BY ts DESC', args)]


def get_alert(db, alert_id):
    row = db.execute('SELECT * FROM alerts WHERE id = ?', (alert_id,)).fetchone()
    return _alert(row) if row else None


def update_alert(db, alert_id, status=None, note=None):
    if status is not None and status not in STATUSES:
        raise ValueError(f'status must be one of {STATUSES}')
    with db:
        if status is not None:
            db.execute('UPDATE alerts SET status = ? WHERE id = ?', (status, alert_id))
        if note is not None:
            db.execute('UPDATE alerts SET note = ? WHERE id = ?', (str(note)[:2000], alert_id))
    return get_alert(db, alert_id)


def summary(db):
    al = alerts(db)
    ev = db.execute('SELECT source, COUNT(*) n, MIN(ts) lo, MAX(ts) hi FROM events GROUP BY source').fetchall()
    hours = Counter(int(a['ts'] // 3600 * 3600) for a in al)
    return {
        'events': sum(r['n'] for r in ev),
        'events_by_source': {r['source']: r['n'] for r in ev},
        'range': [min((r['lo'] for r in ev), default=None), max((r['hi'] for r in ev), default=None)],
        'alerts': len(al),
        'by_severity': Counter(a['severity'] for a in al),
        'by_status': Counter(a['status'] for a in al),
        'by_tactic': Counter(a['tactic'] for a in al).most_common(),
        'by_technique': Counter(f"{a['mitre']} {a['title']}" for a in al).most_common(),
        'top_entities': Counter(a['entity'] for a in al if a['entity']).most_common(8),
        'timeline': sorted(hours.items()),
    }
