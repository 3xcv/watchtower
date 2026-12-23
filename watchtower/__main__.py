"""Watchtower CLI.

  python -m watchtower demo                 generate sample logs, ingest them, open the dashboard
  python -m watchtower ingest LOG [LOG...]  parse logs, run detections, store results
  python -m watchtower alerts               print alerts in the terminal
  python -m watchtower report               write a Markdown incident report
  python -m watchtower export FILE          export alerts to .csv or .json (ticketing / spreadsheet handoff)
  python -m watchtower serve                start the dashboard
"""
import argparse
import csv
import json
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

from . import engine, parsers, samples, server, store

ROOT = Path(__file__).resolve().parent.parent
SEV_ORDER = {s: i for i, s in enumerate(engine.SEVERITIES)}


def fmt_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def ingest(db, paths, rules_path, intel_path):
    files = [f for p in map(Path, paths) for f in (sorted(p.iterdir()) if p.is_dir() else [p]) if f.is_file()]
    if not files:
        sys.exit('no log files found')
    stats = {}
    events = [ev for f in files for ev in parsers.parse_file(f, stats=stats)]
    alerts = engine.Engine(engine.load_rules(rules_path), engine.load_iocs(intel_path)).run(events)
    kept = store.save(db, events, alerts)
    print(f'{len(files)} files, {len(events)} events, {len(alerts)} alerts'
          + (f', triage kept on {kept}' if kept else ''))
    if stats['skipped']:
        print(f"{stats['skipped']} of {stats['lines']} lines were not in a format Watchtower reads; they were skipped")
    return alerts


def print_alerts(db):
    rows = sorted(store.alerts(db), key=lambda a: (SEV_ORDER[a['severity']], a['ts']))
    for a in rows:
        print(f"#{a['id']:<4} {a['severity'].upper():<9} {fmt_ts(a['ts'])}  {a['rule_id']}  {a['mitre']:<10} "
              f"{a['title']:<40} {a['entity'] or ''}  [{a['status']}]")


def report(db, path):
    s = store.summary(db)
    sev = s['by_severity']
    al = sorted(store.alerts(db), key=lambda a: a['ts'])
    lines = [
        '# Watchtower Incident Report', '',
        f"Generated {fmt_ts(datetime.now(timezone.utc).timestamp())} UTC. "
        f"Log window: {fmt_ts(s['range'][0]) if s['range'][0] else '-'} to {fmt_ts(s['range'][1]) if s['range'][1] else '-'} UTC.", '',
        '## Summary', '',
        f"- Events analysed: **{s['events']}** ({', '.join(f'{k}: {v}' for k, v in s['events_by_source'].items())})",
        f"- Alerts: **{s['alerts']}** ({', '.join(f'{k}: {sev.get(k, 0)}' for k in engine.SEVERITIES)})",
        f"- Most active entities: {', '.join(f'`{e}` ({n})' for e, n in s['top_entities'])}", '',
        '## ATT&CK coverage', '', '| Tactic | Alerts |', '|---|---|',
        *[f'| {t} | {n} |' for t, n in s['by_tactic']], '',
        '## Timeline', '', '| Time (UTC) | Severity | Rule | ATT&CK | Entity | Status |', '|---|---|---|---|---|---|',
        *[f"| {fmt_ts(a['ts'])} | {a['severity']} | {a['title']} | {a['mitre']} | `{a['entity']}` | {a['status']} |" for a in al], '',
        '## Alert details', '',
    ]
    for a in sorted(al, key=lambda a: (SEV_ORDER[a['severity']], a['ts'])):
        lines += [f"### #{a['id']} {a['title']} ({a['severity']})", '',
                  f"{a['description']}", '',
                  f"- ATT&CK: [{a['mitre']}](https://attack.mitre.org/techniques/{a['mitre'].replace('.', '/')}/) ({a['tactic']})",
                  f"- Entity: `{a['entity']}`, host: `{a['host'] or '-'}`, matching events: {a['count']}",
                  f"- Status: {a['status']}" + (f" - analyst note: {a['note']}" if a['note'] else ''), '',
                  '```', *a['evidence'][-5:], '```', '']
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text('\n'.join(lines), encoding='utf-8')
    print(f'report written to {path}')


EXPORT_FIELDS = ['id', 'time_utc', 'severity', 'rule_id', 'title', 'mitre', 'tactic', 'entity', 'host', 'count', 'status', 'note']


def export(db, path):
    rows = [{**a, 'time_utc': fmt_ts(a['ts'])} for a in sorted(store.alerts(db), key=lambda a: a['ts'])]
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() == '.json':
        path.write_text(json.dumps([{k: r[k] for k in EXPORT_FIELDS + ['description', 'evidence']} for r in rows], indent=2),
                        encoding='utf-8')
    elif path.suffix.lower() == '.csv':
        with path.open('w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, EXPORT_FIELDS, extrasaction='ignore')
            w.writeheader()
            # a cell starting with = + - @ runs as a formula in Excel; log data is attacker-controlled
            w.writerows({k: "'" + v if isinstance(v, str) and v[:1] in '=+-@' else v for k, v in r.items()} for r in rows)
    else:
        sys.exit('export file must end in .csv or .json')
    print(f'{len(rows)} alerts exported to {path}')


def main(argv=None):
    p = argparse.ArgumentParser(prog='watchtower', description='Lightweight SIEM for log-based threat detection.')
    p.add_argument('--db', default=str(ROOT / 'watchtower.db'), help='SQLite database path')
    p.add_argument('--rules', default=str(Path(__file__).with_name('rules.json')))
    p.add_argument('--intel', default=str(ROOT / 'intel' / 'bad_ips.txt'), help='IOC list, one IP per line')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('demo', help='generate sample logs, ingest, report and serve').add_argument('--port', type=int, default=8800)
    sub.add_parser('generate', help='write sample logs').add_argument('--out', default=str(ROOT / 'sample_logs'))
    sub.add_parser('ingest', help='parse logs and run detections').add_argument('paths', nargs='+')
    sub.add_parser('alerts', help='list alerts')
    sub.add_parser('report', help='write a Markdown incident report').add_argument('--out', default=str(ROOT / 'reports' / 'incident-report.md'))
    sub.add_parser('export', help='export alerts to .csv or .json').add_argument('out')
    sub.add_parser('serve', help='start the dashboard').add_argument('--port', type=int, default=8800)
    a = p.parse_args(argv)
    # output piped to a file or CI log is block-buffered: without this the demo looks silent until it exits
    sys.stdout.reconfigure(line_buffering=True)

    db = store.connect(a.db)
    if a.cmd == 'generate':
        for f in samples.generate(a.out):
            print(f'wrote {f}')
    elif a.cmd == 'ingest':
        ingest(db, a.paths, a.rules, a.intel)
    elif a.cmd == 'alerts':
        print_alerts(db)
    elif a.cmd == 'report':
        report(db, a.out)
    elif a.cmd == 'export':
        export(db, a.out)
    elif a.cmd == 'serve':
        server.serve(db, port=a.port)
    elif a.cmd == 'demo':
        out = ROOT / 'sample_logs'
        samples.generate(out)
        ingest(db, [out], a.rules, a.intel)
        print_alerts(db)
        report(db, ROOT / 'reports' / 'incident-report.md')
        webbrowser.open(f'http://127.0.0.1:{a.port}')
        server.serve(db, port=a.port)


if __name__ == '__main__':
    main()
