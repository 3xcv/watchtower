"""Group alerts into incidents: one attack is many alerts, but one story for the analyst.

Two alerts belong to the same incident when they share
  - a source IP (the same attacker),
  - an account (other than root, which every admin shares), or
  - a host, within HOST_WINDOW seconds of each other (what happened next on the machine).
Groups are the connected components of that relation, so a chain like
  scan from 203.0.113.66 -> brute force -> login as webadmin -> sudo by webadmin -> new account on web01
becomes one incident even though no single field is shared by every step.
"""
from collections import defaultdict

HOST_WINDOW = 1800
SEVERITY_WEIGHT = {'critical': 40, 'high': 15, 'medium': 5, 'low': 1}
SHARED_ACCOUNTS = {'root', 'administrator', 'system', '-', ''}


def build(alerts, host_window=HOST_WINDOW):
    """alerts: dicts as stored (id, ts, severity, tactic, src_ip, user, host, entity). Returns incidents, worst first."""
    alerts = sorted(alerts, key=lambda a: a['ts'])
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        parent[find(i)] = find(j)

    first_with = {}
    last_on_host = {}
    for i, a in enumerate(alerts):
        keys = []
        if a.get('src_ip'):
            keys.append(('ip', a['src_ip']))
        if a.get('user') and a['user'].lower() not in SHARED_ACCOUNTS:
            keys.append(('user', a['user'].lower()))
        for k in keys:
            if k in first_with:
                union(i, first_with[k])
            else:
                first_with[k] = i
        if a.get('host'):
            prev = last_on_host.get(a['host'])
            if prev is not None and a['ts'] - alerts[prev]['ts'] <= host_window:
                union(i, prev)
            last_on_host[a['host']] = i

    groups = defaultdict(list)
    for i, a in enumerate(alerts):
        groups[find(i)].append(a)

    out = []
    for members in groups.values():
        tactics = list(dict.fromkeys(a['tactic'] for a in members))  # in the order the attack reached them
        sev = min((a['severity'] for a in members), key=['critical', 'high', 'medium', 'low'].index)
        ips = sorted({a['src_ip'] for a in members if a.get('src_ip')})
        users = sorted({a['user'] for a in members if a.get('user')})
        hosts = sorted({a['host'] for a in members if a.get('host')})
        lead = ips[0] if ips else users[0] if users else hosts[0] if hosts else members[0]['entity']
        out.append({
            'first': members[0]['ts'], 'last': members[-1]['ts'], 'severity': sev,
            'score': sum(SEVERITY_WEIGHT[a['severity']] for a in members) + 10 * (len(tactics) - 1),
            'title': f"{lead}: {tactics[0]}" + (f" to {tactics[-1]}" if len(tactics) > 1 else '') + f" ({len(members)} alerts)",
            'tactics': tactics, 'src_ips': ips, 'users': users, 'hosts': hosts,
            'alerts': [{k: a.get(k) for k in ('id', 'ts', 'severity', 'rule_id', 'title', 'mitre', 'tactic', 'entity',
                                              'status')} for a in members],
            'open': sum(a.get('status', 'new') in ('new', 'investigating') for a in members),
        })
    out.sort(key=lambda x: (-x['score'], x['first']))
    for n, inc in enumerate(sorted(out, key=lambda x: x['first']), 1):
        inc['id'] = n  # numbered in time order, listed worst first
    return out
