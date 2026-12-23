"""Detection engine: runs JSON rules over a time-ordered stream of normalized events.

Rule kinds (decided by which keys a rule has):
  match only          -> fire on every matching event
  + threshold         -> fire when `count` matching events (or `distinct` values) share `group_by` within `window` s
  + after/join/within -> fire when the event follows an alert of rule `after` for the same `join` value
  + ioc               -> fire when field `ioc` is in the threat-intel list
Every rule is suppressed for `suppress` seconds (default 300) per entity, so one attack is one alert.
"""
import json
import re
from collections import defaultdict, deque
from pathlib import Path

SEVERITIES = ['critical', 'high', 'medium', 'low']


def load_rules(path=None):
    rules = json.loads(Path(path or Path(__file__).with_name('rules.json')).read_text(encoding='utf-8'))
    ids = [r['id'] for r in rules]
    assert len(ids) == len(set(ids)), 'duplicate rule ids'
    for r in rules:
        assert r['severity'] in SEVERITIES, f"{r['id']}: bad severity"
        for k, v in r.get('match', {}).items():
            if k.endswith('~'):
                re.compile(v)  # fail at load time, not mid-ingest
    return rules


def load_iocs(path):
    if not path or not Path(path).exists():
        return set()
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    return {ln.split('#')[0].strip() for ln in lines if ln.split('#')[0].strip()}


def matches(ev, cond):
    for key, want in cond.items():
        if key.endswith('~'):
            if not re.search(want, str(ev.get(key[:-1]) or ''), re.I):
                return False
        elif isinstance(want, list):
            if ev.get(key) not in want:
                return False
        elif ev.get(key) != want:
            return False
    return True


class Engine:
    def __init__(self, rules, iocs=()):
        self.rules = rules
        self.iocs = set(iocs)
        self.windows = defaultdict(deque)     # (rule id, group value) -> deque of events
        self.last_fired = defaultdict(dict)   # rule id -> entity -> ts

    def process(self, ev):
        return [a for r in self.rules if (a := self._check(r, ev))]

    def run(self, events):
        alerts = []
        for ev in sorted(events, key=lambda e: e['ts']):
            alerts.extend(self.process(ev))
        return alerts

    def _check(self, r, ev):
        if not matches(ev, r.get('match', {})):
            return None
        evidence = [ev]
        entity = ev.get(r.get('group_by') or r.get('join') or r.get('entity') or 'src_ip') \
            or ev.get('src_ip') or ev.get('user') or ev.get('host')

        if 'ioc' in r and ev.get(r['ioc']) not in self.iocs:
            return None
        if 'after' in r:
            prev = self.last_fired[r['after']].get(ev.get(r['join']))
            if prev is None or ev['ts'] - prev > r['within']:
                return None
        if 'threshold' in r:
            t = r['threshold']
            if entity is None:
                return None
            dq = self.windows[(r['id'], entity)]
            dq.append(ev)
            while ev['ts'] - dq[0]['ts'] > t['window']:
                dq.popleft()
            n = len({e.get(t['distinct']) for e in dq}) if 'distinct' in t else len(dq)
            if n < t['count']:
                return None
            evidence = list(dq)
            dq.clear()

        last = self.last_fired[r['id']].get(entity)
        if last is not None and ev['ts'] - last < r.get('suppress', 300):
            return None
        self.last_fired[r['id']][entity] = ev['ts']
        return {
            'rule_id': r['id'], 'title': r['title'], 'severity': r['severity'], 'mitre': r['mitre'],
            'tactic': r['tactic'], 'description': r.get('description', ''), 'ts': ev['ts'],
            'host': ev.get('host'), 'entity': entity, 'count': len(evidence),
            # a threshold alert names an account only if every event in it is about that account
            'src_ip': ev.get('src_ip'), 'user': users.pop() if len(users := {e.get('user') for e in evidence}) == 1 else None,
            'evidence': [e['raw'] for e in evidence[-10:]],
        }
