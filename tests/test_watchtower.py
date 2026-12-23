import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path

from watchtower import __main__ as cli, engine, parsers, samples, server, store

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
