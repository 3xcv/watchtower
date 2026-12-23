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


PRI = re.compile(r'^<\d{1,3}>')
SYSLOG5424 = re.compile(r'^1 (?P<ts>\S+) (?P<host>\S+) (?P<prog>\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(?P<msg>.*)$')


def parse_syslog5424(line):
    """RFC 5424 (rsyslog's RSYSLOG_SyslogProtocol23Format, most network devices): full timestamp with zone."""
    m = SYSLOG5424.match(line)
    if not m:
        return None
    host = None if m['host'] == '-' else m['host']
    return _syslog_body(win_time(m['ts']), host, m['prog'], m['msg'].lstrip('\ufeff'), line)


def parse_syslog(line, year=None):
    m = SYSLOG.match(line)
    if not m:
        return None
    # shortcut: syslog has no year or zone; we assume UTC. Use RFC 5424 logs if the zone matters.
    stamp = m['ts']
    if year is None:
        now = datetime.now(timezone.utc)
        ts = datetime.strptime(f"{now.year} {stamp}", '%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
        if ts > now.timestamp() + 2 * 86400:   # a December line read in January belongs to last year
            ts = datetime.strptime(f"{now.year - 1} {stamp}", '%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
    else:
        ts = datetime.strptime(f"{year} {stamp}", '%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
    return _syslog_body(ts, m['host'], m['prog'], m['msg'], line)


def _syslog_body(ts, host, prog, msg, line):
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


WIN_TIME = re.compile(r'(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?$')
NET_DATE = re.compile(r'/Date\((-?\d+)\)/')


def win_time(value):
    """Windows export timestamps: ISO 8601 with up to 7 fractional digits (.NET 'o' format, which Python 3.10's
    fromisoformat rejects), a space instead of T, no zone (taken as UTC), or ConvertTo-Json's /Date(ms)/."""
    if m := NET_DATE.search(str(value)):
        return int(m[1]) / 1000
    m = WIN_TIME.match(str(value).strip())
    if not m:
        raise ValueError(f'unrecognised time {value!r}')
    zone = '+0000' if m[4] in (None, 'Z') else m[4].replace(':', '')
    base = datetime.strptime(f'{m[1]} {m[2]} {zone}', '%Y-%m-%d %H:%M:%S %z').timestamp()
    return base + (float('0.' + m[3]) if m[3] else 0)


def parse_windows(line):
    """Windows Security events as JSON lines, one object per event with the EventData fields at the top level
    (see the export command in the README). EventID or Id, Computer or MachineName are both accepted."""
    d = json.loads(line)
    eid = int(d['EventID'] if 'EventID' in d else d['Id'])
    ts = win_time(d['TimeCreated'])
    d.setdefault('Computer', d.get('MachineName'))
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
    line = PRI.sub('', line)  # syslog received from the network starts with <priority>
    try:
        if line.lstrip().startswith('{'):
            return parse_windows(line)
        if line.startswith('1 '):
            return parse_syslog5424(line)
        return parse_access(line) or parse_syslog(line, year)
    except (ValueError, KeyError, TypeError):
        return None  # malformed line: skip it instead of aborting the whole ingest


def parse_file(path, year=None, stats=None):
    """Yield events from a log file. Pass a dict as stats to get {'lines': n, 'skipped': n} back."""
    stats = stats if stats is not None else {}
    stats.setdefault('lines', 0)
    stats.setdefault('skipped', 0)
    # utf-8-sig: Windows PowerShell 5.1 writes a byte-order mark, which would hide the first event
    with open(path, encoding='utf-8-sig', errors='replace') as f:
        for line in f:
            if not line.strip():
                continue
            stats['lines'] += 1
            if (ev := parse_line(line, year)) is not None:
                yield ev
            else:
                stats['skipped'] += 1
