"""SQLite storage for events and alerts."""
import json
import sqlite3
from collections import Counter

STATUSES = ('new', 'investigating', 'closed', 'false_positive')

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL, source TEXT, event TEXT,
    host TEXT, src_ip TEXT, user TEXT, raw TEXT);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, rule_id TEXT, title TEXT, severity TEXT,
    mitre TEXT, tactic TEXT, description TEXT, ts REAL, host TEXT, entity TEXT, count INTEGER,
    evidence TEXT, status TEXT DEFAULT 'new', note TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
"""


def connect(path):
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def save(db, events, alerts):
    """Replace stored data with a fresh ingest (re-running ingest must not duplicate alerts).
    An analyst's status and note carry over to the same alert (same rule, entity and time). Returns how many."""
    triage = {(r['rule_id'], r['entity'], r['ts']): (r['status'], r['note'])
              for r in db.execute("SELECT rule_id, entity, ts, status, note FROM alerts WHERE status != 'new' OR note != ''")}
    with db:
        db.execute('DELETE FROM events')
        db.execute('DELETE FROM alerts')
        db.executemany('INSERT INTO events (ts, source, event, host, src_ip, user, raw) VALUES (?,?,?,?,?,?,?)',
                       [(e['ts'], e['source'], e['event'], e.get('host'), e.get('src_ip'), e.get('user'), e['raw'])
                        for e in events])
        db.executemany('INSERT INTO alerts (rule_id, title, severity, mitre, tactic, description, ts, host, entity, '
                       'count, evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                       [(a['rule_id'], a['title'], a['severity'], a['mitre'], a['tactic'], a['description'], a['ts'],
                         a['host'], a['entity'], a['count'], json.dumps(a['evidence'])) for a in alerts])
        kept = 0
        for (rule_id, entity, ts), (status, note) in triage.items():
            kept += db.execute('UPDATE alerts SET status = ?, note = ? WHERE rule_id = ? AND entity IS ? AND ts = ?',
                               (status, note, rule_id, entity, ts)).rowcount
    return kept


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
