"""Watchtower CLI.

  python -m watchtower demo                 generate sample logs, ingest them, open the dashboard
  python -m watchtower lab                  ingest the real attack-lab logs (datasets/lab) and open the dashboard
  python -m watchtower ingest LOG [LOG...]  parse logs, add new events, run detections
  python -m watchtower follow LOG [LOG...]  watch log files and alert in real time (--serve for the dashboard)
  python -m watchtower syslog               receive syslog over UDP and alert in real time
  python -m watchtower incidents            alerts grouped into attack stories
  python -m watchtower alerts               print alerts in the terminal
  python -m watchtower report               write a Markdown incident report
  python -m watchtower export FILE          export alerts to .csv or .json (ticketing / spreadsheet handoff)
  python -m watchtower serve                start the dashboard
"""
import argparse
import csv
import json
import os
import socket
import sys
import threading
import time
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

from . import engine, incidents, parsers, samples, server, store

ROOT = Path(__file__).resolve().parent.parent
SEV_ORDER = {s: i for i, s in enumerate(engine.SEVERITIES)}


def fmt_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def detect(db, rules_path, intel_path):
    """Run every rule over every stored event and rebuild the alert table. Returns (alerts, triage kept)."""
    alerts = engine.Engine(engine.load_rules(rules_path), engine.load_iocs(intel_path)).run(store.all_events(db))
    return alerts, store.save_alerts(db, alerts)


def ingest(db, paths, rules_path, intel_path, year=None, replace=False):
    files = [f for p in map(Path, paths) for f in (sorted(p.iterdir()) if p.is_dir() else [p])
             if f.is_file() and not (p.is_dir() and f.suffix.lower() == '.md')]  # a dataset folder's README is not a log
    if not files:
        sys.exit('no log files found')
    stats = {}
    events = [ev for f in files for ev in parsers.parse_file(f, year, stats=stats)]
    if replace:
        store.clear(db)
    new = store.add_events(db, events)
    alerts, kept = detect(db, rules_path, intel_path)
    print(f'{len(files)} files, {len(events)} events ({new} new), {len(alerts)} alerts'
          + (f', triage kept on {kept}' if kept else ''))
    if stats['skipped']:
        print(f"{stats['skipped']} of {stats['lines']} lines were not in a format Watchtower reads; they were skipped")
    return alerts


def _key(a):
    return a['rule_id'], a['entity'], a['ts']


def _announce(alerts, seen):
    for a in sorted((a for a in alerts if _key(a) not in seen), key=lambda a: a['ts']):
        print(f"ALERT {a['severity'].upper():<8} {fmt_ts(a['ts'])}  {a['rule_id']}  {a['title']}  [{a['entity']}]")
        seen.add(_key(a))


class Tail:
    """Follow one file like tail -F: survives truncation and rotation (a new file under the same name)."""

    def __init__(self, path):
        self.path, self.ino, self.pos, self.partial = Path(path), None, 0, ''

    def read(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if st.st_ino != self.ino or st.st_size < self.pos:
            self.ino, self.pos, self.partial = st.st_ino, 0, ''
        if st.st_size == self.pos:
            return []
        with open(self.path, 'rb') as f:
            f.seek(self.pos)
            data = f.read()
        self.pos += len(data)
        text = self.partial + data.decode('utf-8-sig' if self.pos == len(data) else 'utf-8', 'replace')
        lines = text.split('\n')
        self.partial = lines.pop()  # an unfinished last line waits for its newline
        return [ln.rstrip('\r') for ln in lines]  # CRLF logs written on Windows


def _start_dashboard(db_path, port):
    httpd = server.HTTPServer(('127.0.0.1', port), server.make_handler(store.connect(db_path)))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    print(f'Watchtower dashboard: http://127.0.0.1:{port}')
    return httpd


def live(db, a, source):
    """Shared loop of follow and syslog: every interval, store what arrived, re-run detection, print new alerts."""
    seen = {_key(x) for x in store.alerts(db)}
    if a.serve:
        _start_dashboard(a.db, a.port)
    try:
        while True:
            lines = source()
            events = [ev for ln in lines if (ev := parsers.parse_line(ln, a.year)) is not None]
            if events and store.add_events(db, events):
                alerts, _ = detect(db, a.rules, a.intel)
                _announce(alerts, seen)
            if a.once:
                return
            time.sleep(a.interval)
    except KeyboardInterrupt:
        pass


def follow(db, a):
    tails = [Tail(p) for p in a.paths]
    print(f"following {', '.join(a.paths)} (Ctrl+C to stop)")
    live(db, a, lambda: [ln for t in tails for ln in t.read()])


def syslog(db, a):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((a.host, a.listen))
    sock.setblocking(False)
    print(f'syslog receiver on udp://{a.host}:{sock.getsockname()[1]} (Ctrl+C to stop)')

    def receive():
        lines = []
        while True:
            try:
                data, _ = sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                return lines
            except ConnectionResetError:  # Windows reports an earlier ICMP unreachable here: not fatal
                continue
            lines += data.decode('utf-8', 'replace').splitlines()
    try:
        live(db, a, receive)
    finally:
        sock.close()


def print_incidents(db):
    for inc in incidents.build(store.alerts(db)):
        print(f"\nINCIDENT #{inc['id']}  {inc['severity'].upper()}  score {inc['score']}  "
              f"{fmt_ts(inc['first'])} to {fmt_ts(inc['last'])[11:]}  {inc['open']} open")
        print(f"  {inc['title']}")
        print(f"  kill chain: {' > '.join(inc['tactics'])}")
        print(f"  attacker IPs: {', '.join(inc['src_ips']) or '-'}   accounts: {', '.join(inc['users']) or '-'}   "
              f"hosts: {', '.join(inc['hosts']) or '-'}")
        for x in inc['alerts']:
            print(f"    {fmt_ts(x['ts'])[11:]}  #{x['id']:<4} {x['severity']:<8} {x['tactic']:<21} {x['title']}")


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
        '## Incidents', '',
        *[line for inc in incidents.build(al) for line in (
            f"### Incident #{inc['id']}: {inc['title']} ({inc['severity']})", '',
            f"- Kill chain: {' > '.join(inc['tactics'])}",
            f"- {fmt_ts(inc['first'])} to {fmt_ts(inc['last'])} UTC; attacker IPs: {', '.join(f'`{x}`' for x in inc['src_ips']) or '-'}; "
            f"accounts: {', '.join(f'`{x}`' for x in inc['users']) or '-'}; hosts: {', '.join(inc['hosts']) or '-'}",
            f"- Alerts: {', '.join('#' + str(x['id']) for x in inc['alerts'])}", '')],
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
    sp = sub.add_parser('ingest', help='parse logs, add new events and run detections')
    sp.add_argument('paths', nargs='+')
    sp.add_argument('--replace', action='store_true', help='forget stored events first')
    sp.add_argument('--year', type=int, help='year for syslog lines, which carry none (default: the most recent past date)')
    for name, text in (('follow', 'watch log files and alert in real time'), ('syslog', 'receive syslog over UDP')):
        sp = sub.add_parser(name, help=text)
        if name == 'follow':
            sp.add_argument('paths', nargs='+')
        else:
            sp.add_argument('--host', default='127.0.0.1', help='address to listen on (0.0.0.0 for the network)')
            sp.add_argument('--listen', type=int, default=5514, help='UDP port (514 needs admin rights)')
        sp.add_argument('--interval', type=float, default=2.0, help='seconds between detection runs')
        sp.add_argument('--year', type=int)
        sp.add_argument('--serve', action='store_true', help='also run the dashboard')
        sp.add_argument('--port', type=int, default=8800, help='dashboard port')
        sp.add_argument('--once', action='store_true', help=argparse.SUPPRESS)  # one pass, for tests
    sub.add_parser('lab', help='ingest the real attack-lab logs and serve').add_argument('--port', type=int, default=8800)
    sub.add_parser('incidents', help='alerts grouped into attack stories')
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
        ingest(db, a.paths, a.rules, a.intel, a.year, a.replace)
    elif a.cmd == 'follow':
        follow(db, a)
    elif a.cmd == 'syslog':
        syslog(db, a)
    elif a.cmd == 'incidents':
        print_incidents(db)
    elif a.cmd == 'lab':
        ingest(db, [ROOT / 'datasets' / 'lab'], a.rules, a.intel, year=2026, replace=True)
        print_incidents(db)
        webbrowser.open(f'http://127.0.0.1:{a.port}')
        server.serve(db, port=a.port)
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
        ingest(db, [out], a.rules, a.intel, replace=True)
        print_alerts(db)
        report(db, ROOT / 'reports' / 'incident-report.md')
        webbrowser.open(f'http://127.0.0.1:{a.port}')
        server.serve(db, port=a.port)


if __name__ == '__main__':
    main()
