"""Turn raw log lines from several sources into one normalized event dict."""
import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

SYSLOG = re.compile(r'^(?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) (?P<host>\S+) (?P<prog>[\w\-/.]+)(?:\[\d+\])?: (?P<msg>.*)$')
SSH_FAIL = re.compile(r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)')
SSH_OK = re.compile(r'Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)')
SUDO = re.compile(r'^\s*(?P<user>\S+) : .*USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$')
USERADD = re.compile(r'new user: name=(?P<user>[^,\s]+)')
UFW = re.compile(r'\[UFW (?P<action>\w+)\].*?SRC=(?P<src>\S+) DST=(?P<dst>\S+).*?PROTO=(?P<proto>\w+)(?:.*?SPT=(?P<spt>\d+) DPT=(?P<dpt>\d+))?')
ACCESS = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+)[^"]*" '
                    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')

WIN_EVENTS = {4624: 'logon_success', 4625: 'logon_failed', 4688: 'process_create',
              4720: 'user_created', 4732: 'group_member_added', 1102: 'log_cleared'}


def _event(ts, source, event, raw, **fields):
    ev = {'ts': ts, 'source': source, 'event': event, 'host': None, 'src_ip': None, 'user': None, 'raw': raw}
    ev.update({k: v for k, v in fields.items() if v is not None})
    return ev


def parse_syslog(line, year):
    m = SYSLOG.match(line)
    if not m:
        return None
    # shortcut: syslog has no year or zone; we assume the given year and UTC. Use RFC 5424 logs if this matters.
    ts = datetime.strptime(f"{year} {m['ts']}", '%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
    host, prog, msg = m['host'], m['prog'], m['msg']
    if prog == 'sshd':
        if s := SSH_FAIL.search(msg):
            return _event(ts, 'linux', 'ssh_failed', line, host=host, src_ip=s['ip'], user=s['user'])
        if s := SSH_OK.search(msg):
            return _event(ts, 'linux', 'ssh_success', line, host=host, src_ip=s['ip'], user=s['user'], method=s['method'])
    elif prog == 'sudo':
        if s := SUDO.match(msg):
            return _event(ts, 'linux', 'sudo', line, host=host, user=s['user'], target_user=s['target'], cmd=s['cmd'].strip())
    elif prog == 'useradd':
        if s := USERADD.search(msg):
            return _event(ts, 'linux', 'linux_user_created', line, host=host, user=s['user'])
    elif prog == 'kernel':
        if s := UFW.search(msg):
            return _event(ts, 'firewall', 'fw_' + s['action'].lower(), line, host=host, src_ip=s['src'], dst_ip=s['dst'],
                          proto=s['proto'], dst_port=int(s['dpt']) if s['dpt'] else None)
    return _event(ts, 'linux', 'syslog', line, host=host, prog=prog)


def parse_access(line):
    m = ACCESS.match(line)
    if not m:
        return None
    ts = datetime.strptime(m['ts'], '%d/%b/%Y:%H:%M:%S %z').timestamp()
    user = None if m['user'] == '-' else m['user']
    # decode so detections see "' OR 1=1" rather than "%27%20OR%201%3D1"
    return _event(ts, 'web', 'http_request', line, src_ip=m['ip'], user=user, method=m['method'],
                  url=unquote_plus(m['url']), status=int(m['status']), ua=m['ua'] or '')


def parse_windows(line):
    """Windows Security events exported as JSON lines (e.g. Get-WinEvent | ConvertTo-Json -Compress)."""
    d = json.loads(line)
    eid = int(d['EventID'])
    ts = datetime.fromisoformat(d['TimeCreated'].replace('Z', '+00:00')).timestamp()
    ip = d.get('IpAddress')
    ev = _event(ts, 'windows', WIN_EVENTS.get(eid, f'win_{eid}'), line, host=d.get('Computer'),
                src_ip=None if ip in (None, '-', '::1', '127.0.0.1') else ip,
                user=d.get('TargetUserName') or d.get('SubjectUserName'), event_id=eid,
                actor=d.get('SubjectUserName'), cmd=d.get('CommandLine'), process=d.get('NewProcessName'))
    if eid == 4732:  # in 4732 TargetUserName is the group, MemberName the account added
        ev['group'], ev['user'] = d.get('TargetUserName'), d.get('MemberName')
    return ev


def parse_line(line, year=None):
    """Detect the format of one line and parse it. Returns None for lines we do not understand."""
    line = line.rstrip('\r\n')
    if not line.strip():
        return None
    try:
        if line.lstrip().startswith('{'):
            return parse_windows(line)
        return parse_access(line) or parse_syslog(line, year or datetime.now(timezone.utc).year)
    except (ValueError, KeyError, TypeError):
        return None  # malformed line: skip it instead of aborting the whole ingest


def parse_file(path, year=None):
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if (ev := parse_line(line, year)) is not None:
                yield ev
