import argparse
import contextlib
import io
import json
import socket
import tempfile
import time
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path
from unittest import mock

from watchtower import __main__ as cli, engine, incidents, parsers, samples, server, store

ROOT = Path(__file__).resolve().parent.parent
RULES = engine.load_rules()
IOCS = engine.load_iocs(ROOT / 'intel' / 'bad_ips.txt')


def run_detection(attacks):
    with tempfile.TemporaryDirectory() as d:
        files = samples.generate(d, attacks=attacks)
        events = [ev for f in files for ev in parsers.parse_file(f)]
    return events, engine.Engine(RULES, IOCS).run(events)


class ParserTests(unittest.TestCase):
    def test_ssh_failed(self):
        ev = parsers.parse_line('Dec  9 10:00:01 web01 sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 5555 ssh2', 2026)
        self.assertEqual((ev['event'], ev['user'], ev['src_ip'], ev['host']), ('ssh_failed', 'admin', '203.0.113.5', 'web01'))

    def test_access_log_url_is_decoded(self):
        ev = parsers.parse_line('1.2.3.4 - - [09/Dec/2026:10:00:01 +0000] "GET /p?id=1%27%20OR%201%3D1 HTTP/1.1" 200 10 "-" "curl/8"')
        self.assertEqual((ev['url'], ev['status'], ev['ua']), ("/p?id=1' OR 1=1", 200, 'curl/8'))

    def test_windows_group_add(self):
        ev = parsers.parse_line(json.dumps({'TimeCreated': '2026-12-09T10:00:00Z', 'EventID': 4732, 'Computer': 'WS1',
                                            'TargetUserName': 'Administrators', 'MemberName': 'eve'}))
        self.assertEqual((ev['event'], ev['group'], ev['user']), ('group_member_added', 'Administrators', 'eve'))

    def test_windows_export_formats(self):
        # .NET 'o' format has 7 fractional digits (Python 3.10's fromisoformat rejects it); ConvertTo-Json writes /Date(ms)/
        for stamp in ('2026-12-23T21:36:22.4765249Z', '/Date(1798061782476)/', '2026-12-23 21:36:22.476'):
            ev = parsers.parse_line(json.dumps({'TimeCreated': stamp, 'Id': 4625, 'MachineName': 'WS1', 'IpAddress': '10.0.0.9'}))
            self.assertAlmostEqual(ev['ts'], 1798061782.476, places=2, msg=stamp)
            self.assertEqual((ev['event'], ev['host'], ev['src_ip']), ('logon_failed', 'WS1', '10.0.0.9'))

    def test_byte_order_mark_does_not_hide_the_first_event(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'win.jsonl'
            line = json.dumps({'TimeCreated': '2026-12-09T10:00:00Z', 'EventID': 1102, 'Computer': 'DC1'})
            path.write_bytes(b'\xef\xbb\xbf' + (line + '\n' + line + '\nnot a log line\n').encode())
            stats = {}
            self.assertEqual([e['event'] for e in parsers.parse_file(path, stats=stats)], ['log_cleared', 'log_cleared'])
            self.assertEqual(stats, {'lines': 3, 'skipped': 1})

    def test_syslog_without_year_is_never_in_the_future(self):
        from datetime import datetime, timedelta, timezone
        soon = datetime.now(timezone.utc) + timedelta(days=5)
        ev = parsers.parse_line(f"{soon:%b} {soon.day:2d} {soon:%H:%M:%S} web01 sshd[1]: Failed password for x from 1.2.3.4 port 1 ssh2")
        self.assertLess(ev['ts'], datetime.now(timezone.utc).timestamp() + 2 * 86400)

    def test_ufw(self):
        ev = parsers.parse_line('Dec  9 10:00:01 fw01 kernel: [1.2] [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=10.0.0.5 LEN=44 PROTO=TCP SPT=5 DPT=3389 WINDOW=1', 2026)
        self.assertEqual((ev['event'], ev['src_ip'], ev['dst_port']), ('fw_block', '1.2.3.4', 3389))

    def test_useradd(self):
        ev = parsers.parse_line('Dec  9 10:00:01 web01 useradd[42]: new user: name=sysupdate, UID=1002, GID=1002, home=/home/sysupdate', 2026)
        self.assertEqual((ev['event'], ev['user'], ev['host']), ('linux_user_created', 'sysupdate', 'web01'))

    def test_garbage_is_skipped(self):
        for line in ['', 'not a log line', '{"broken json', '{"EventID": "x"}']:
            self.assertIsNone(parsers.parse_line(line))


class DetectionTests(unittest.TestCase):
    def test_every_rule_fires_once_on_attack_story(self):
        _, alerts = run_detection(attacks=True)
        self.assertEqual(sorted(a['rule_id'] for a in alerts), sorted(r['id'] for r in RULES))

    def test_no_false_positives_on_normal_activity(self):
        events, alerts = run_detection(attacks=False)
        self.assertGreater(len(events), 1000)
        self.assertEqual([a['title'] for a in alerts], [])

    def test_sequence_needs_prior_brute_force(self):
        ok = parsers.parse_line('Dec  9 10:00:01 web01 sshd[1]: Accepted password for bob from 9.9.9.9 port 1 ssh2', 2026)
        self.assertEqual([a['rule_id'] for a in engine.Engine(RULES).run([ok])], [])

    def test_windows_logon_needs_prior_brute_force(self):
        ok = parsers.parse_line(json.dumps({'TimeCreated': '2026-12-09T10:00:00Z', 'EventID': 4624, 'Computer': 'DC01',
                                            'TargetUserName': 'administrator', 'IpAddress': '9.9.9.9'}))
        self.assertEqual([a['rule_id'] for a in engine.Engine(RULES).run([ok])], [])

    def test_threshold_window_expires(self):
        lines = [f'Dec  9 10:{m:02d}:00 web01 sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2' for m in range(20)]
        alerts = engine.Engine(RULES).run([parsers.parse_line(l, 2026) for l in lines])  # 1/min, never 8 in 60s
        self.assertEqual(alerts, [])


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = store.connect(':memory:')
        events, alerts = run_detection(attacks=True)
        store.save(cls.db, events, alerts)
        cls.httpd = HTTPServer(('127.0.0.1', 0), server.make_handler(cls.db))
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.httpd.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def call(self, path, body=None, ctype='application/json'):
        req = urllib.request.Request(self.base + path, data=body and json.dumps(body).encode(), headers={'Content-Type': ctype})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_summary_and_filter(self):
        _, s = self.call('/api/summary')
        self.assertEqual(s['alerts'], len(RULES))
        _, crit = self.call('/api/alerts?severity=critical')
        self.assertTrue(crit and all(a['severity'] == 'critical' for a in crit))

    def test_triage_update(self):
        code, a = self.call('/api/alerts/1', {'status': 'investigating', 'note': 'checking with owner'})
        self.assertEqual((code, a['status'], a['note']), (200, 'investigating', 'checking with owner'))

    def test_strict_csp_and_static_files(self):
        with urllib.request.urlopen(f'{self.base}/') as r:
            csp = r.headers['Content-Security-Policy']
            page = r.read().decode()
        self.assertNotIn('unsafe-inline', csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn('<script>', page)
        with urllib.request.urlopen(f'{self.base}/static/dashboard.js') as r:
            self.assertIn('textContent', r.read().decode())
        self.assertEqual(self.call('/static/../store.py')[0], 404)

    def test_rejects_bad_status_and_non_json(self):
        self.assertEqual(self.call('/api/alerts/1', {'status': 'pwned'})[0], 400)
        self.assertEqual(self.call('/api/alerts/1', {'status': 'closed'}, 'text/plain')[0], 415)
        self.assertEqual(self.call('/api/alerts/9999')[0], 404)


class TriageTests(unittest.TestCase):
    def test_status_and_note_survive_a_new_ingest(self):
        db = store.connect(':memory:')
        events, alerts = run_detection(attacks=True)
        store.save(db, events, alerts)
        store.update_alert(db, 1, 'investigating', 'called the user')
        before = store.get_alert(db, 1)
        self.assertEqual(store.save(db, events, alerts), 1)
        after = [a for a in store.alerts(db) if (a['rule_id'], a['entity'], a['ts']) == (before['rule_id'], before['entity'], before['ts'])]
        self.assertEqual([(a['status'], a['note']) for a in after], [('investigating', 'called the user')])
        self.assertEqual(len(store.alerts(db)), len(alerts))


LAB = ROOT / 'datasets' / 'lab'


class LabDatasetTests(unittest.TestCase):
    """Real logs from lab/attack-lab.sh: nmap, nikto, curl, hydra and a real sudo/useradd session."""

    @classmethod
    def setUpClass(cls):
        cls.db = store.connect(':memory:')
        with contextlib.redirect_stdout(io.StringIO()):
            cli.ingest(cls.db, [LAB], None, ROOT / 'intel' / 'bad_ips.txt', year=2026)

    def test_every_stage_of_the_real_attack_is_detected(self):
        fired = sorted(a['rule_id'] for a in store.alerts(self.db))
        self.assertEqual(fired, ['WT-001', 'WT-002', 'WT-003', 'WT-005', 'WT-006', 'WT-007', 'WT-008', 'WT-009',
                                 'WT-010', 'WT-019'])

    def test_one_incident_with_the_kill_chain_in_order(self):
        incs = incidents.build(store.alerts(self.db))
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]['tactics'], ['Reconnaissance', 'Initial Access', 'Credential Access',
                                              'Privilege Escalation', 'Persistence'])
        self.assertEqual((incs[0]['src_ips'], incs[0]['users'], incs[0]['severity']),
                         (['203.0.113.66'], ['sysupdate', 'webadmin'], 'critical'))

    def test_ingesting_again_adds_nothing(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.ingest(self.db, [LAB], None, ROOT / 'intel' / 'bad_ips.txt', year=2026)
        self.assertIn('(0 new), 10 alerts', out.getvalue())


class IncidentTests(unittest.TestCase):
    def alert(self, i, ts, **kw):
        return {'id': i, 'ts': ts, 'severity': 'high', 'tactic': 'Credential Access', 'rule_id': 'X', 'title': 't',
                'mitre': 'T1', 'entity': None, 'status': 'new', **kw}

    def test_linking_rules(self):
        al = [self.alert(1, 0, src_ip='203.0.113.9'), self.alert(2, 10, src_ip='203.0.113.9', user='bob', host='h1'),
              self.alert(3, 20, user='bob'), self.alert(4, 100, host='h1'),         # same account, same host soon after
              self.alert(5, 5000, host='h1'),                                       # same host, but much later
              self.alert(6, 30, user='root'), self.alert(7, 40, user='root')]       # root is shared, never a link
        groups = sorted(sorted(x['id'] for x in inc['alerts']) for inc in incidents.build(al))
        self.assertEqual(groups, [[1, 2, 3, 4], [5], [6], [7]])


class LiveTests(unittest.TestCase):
    def args(self, db_path, **kw):
        return argparse.Namespace(db=db_path, rules=None, intel=None, year=2026, serve=False, port=0, once=True,
                                  interval=0, **kw)

    def test_follow_reads_appends_truncation_and_partial_lines(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / 'auth.log'
            line = 'Dec 23 22:00:{:02d} web01 sshd[1]: Failed password for root from 203.0.113.7 port {} ssh2\n'
            log.write_text(''.join(line.format(i, i) for i in range(5)))
            t = cli.Tail(log)
            self.assertEqual(len(t.read()), 5)
            with log.open('a') as f:
                f.write(line.format(5, 5) + 'Dec 23 22:00:06 web01 sshd[1]: Failed pass')  # a line still being written
            self.assertEqual(len(t.read()), 1)
            with log.open('a') as f:
                f.write('word for root from 203.0.113.7 port 6 ssh2\n')
            self.assertEqual(t.read()[0][-30:], 'for root from 203.0.113.7 port 6 ssh2'[-30:])
            log.write_text(line.format(9, 9))  # rotated or truncated: start again from the top
            self.assertEqual(len(t.read()), 1)

    def test_follow_raises_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            log, dbp = Path(d) / 'auth.log', str(Path(d) / 'w.db')
            log.write_text(''.join(f'Dec 23 22:00:{i:02d} web01 sshd[1]: Failed password for root from 203.0.113.7 port {i} ssh2\n'
                                   for i in range(12)))
            db = store.connect(dbp)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.follow(db, self.args(dbp, paths=[str(log)]))
            self.assertIn('ALERT HIGH', out.getvalue())
            self.assertIn('WT-001', out.getvalue())
            db.close()

    def test_syslog_receiver_rfc3164_and_5424(self):
        with tempfile.TemporaryDirectory() as d:
            dbp = str(Path(d) / 'w.db')
            db = store.connect(dbp)
            port = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            port.bind(('127.0.0.1', 0))
            num = port.getsockname()[1]
            port.close()
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            orig_bind = socket.socket.bind

            def bind_then_send(sock, addr):
                orig_bind(sock, addr)
                for i in range(6):
                    sender.sendto(f'<38>Dec 23 22:00:{i:02d} web01 sshd[1]: Failed password for root from 203.0.113.8 port {i} ssh2'.encode(), addr)
                for i in range(6):
                    sender.sendto(f'<38>1 2026-12-23T22:00:{10 + i:02d}Z web01 sshd 1 - - Failed password for root from 203.0.113.8 port {10 + i} ssh2'.encode(), addr)
                time.sleep(0.2)
            with mock.patch.object(socket.socket, 'bind', bind_then_send), contextlib.redirect_stdout(io.StringIO()) as out:
                cli.syslog(db, self.args(dbp, host='127.0.0.1', listen=num))
            sender.close()
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], 12)
            self.assertIn('WT-001', out.getvalue())
            db.close()


class MigrationTests(unittest.TestCase):
    def test_a_1x_database_is_upgraded_in_place(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / 'old.db')
            old = sqlite3.connect(path)
            old.executescript("""CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL, source TEXT, event TEXT, host TEXT,
                                 src_ip TEXT, user TEXT, raw TEXT);
                                 CREATE TABLE alerts (id INTEGER PRIMARY KEY, rule_id TEXT, title TEXT, severity TEXT,
                                 mitre TEXT, tactic TEXT, description TEXT, ts REAL, host TEXT, entity TEXT, count INTEGER,
                                 evidence TEXT, status TEXT DEFAULT 'new', note TEXT DEFAULT '');""")
            old.close()
            db = store.connect(path)
            events, alerts = run_detection(attacks=True)
            self.assertEqual(store.add_events(db, events), len(events))
            store.save_alerts(db, alerts)
            self.assertEqual(len(store.alerts(db)), len(alerts))
            db.close()


class ExportTests(unittest.TestCase):
    def test_csv_and_json_export(self):
        db = store.connect(':memory:')
        events, alerts = run_detection(attacks=True)
        store.save(db, events, alerts)
        db.execute("UPDATE alerts SET note = '=HYPERLINK(\"http://evil\")' WHERE id = 1")
        with tempfile.TemporaryDirectory() as d:
            cli.export(db, Path(d) / 'a.csv')
            cli.export(db, Path(d) / 'a.json')
            csv_text = (Path(d) / 'a.csv').read_text(encoding='utf-8')
            data = json.loads((Path(d) / 'a.json').read_text(encoding='utf-8'))
        self.assertEqual(len(data), len(RULES))
        self.assertEqual(len(csv_text.strip().splitlines()), len(RULES) + 1)
        self.assertIn("'=HYPERLINK", csv_text)  # formula injection neutralized
        self.assertTrue(all(a['evidence'] for a in data))


if __name__ == '__main__':
    unittest.main()
