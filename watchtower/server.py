"""Dashboard web server: static page plus a small JSON API. Binds to localhost only."""
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import store

DASHBOARD = Path(__file__).with_name('dashboard.html')
ALERT_PATH = re.compile(r'^/api/alerts/(\d+)$')


def make_handler(db):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body, ctype='application/json'):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            if url.path == '/':
                return self._send(200, DASHBOARD.read_bytes(), 'text/html; charset=utf-8')
            if url.path == '/api/summary':
                return self._send(200, store.summary(db))
            if url.path == '/api/alerts':
                return self._send(200, store.alerts(db, q.get('severity'), q.get('status')))
            if m := ALERT_PATH.match(url.path):
                a = store.get_alert(db, int(m[1]))
                return self._send(200, a) if a else self._send(404, {'error': 'not found'})
            self._send(404, {'error': 'not found'})

        def do_POST(self):
            m = ALERT_PATH.match(urlparse(self.path).path)
            if not m:
                return self._send(404, {'error': 'not found'})
            # block cross-site form posts from other pages open in the analyst's browser
            if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                return self._send(415, {'error': 'expected application/json'})
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > 10_000:
                    return self._send(413, {'error': 'body too large'})
                body = json.loads(self.rfile.read(length) or b'{}')
                a = store.update_alert(db, int(m[1]), body.get('status'), body.get('note'))
            except (ValueError, AttributeError) as e:
                return self._send(400, {'error': str(e)})
            return self._send(200, a) if a else self._send(404, {'error': 'not found'})

        def log_message(self, *args):
            pass  # keep the terminal quiet

    return Handler


def serve(db, host='127.0.0.1', port=8800):
    # single-threaded on purpose: one shared SQLite connection, one local analyst
    httpd = HTTPServer((host, port), make_handler(db))
    print(f'Watchtower dashboard: http://{host}:{port}  (Ctrl+C to stop)')
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
