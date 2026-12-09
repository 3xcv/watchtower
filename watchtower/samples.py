"""Generate realistic demo logs: 3 hours of normal activity with an attack story mixed in.

Attack story (all IPs are from documentation ranges, RFC 5737):
  203.0.113.45  port scan -> web dir brute force -> SQLi/XSS/traversal -> SSH brute force -> login -> sudo bash -> backdoor user
  198.51.100.23 password spray against the domain controller
  198.51.100.77 Windows logon brute force against "administrator" that succeeds
  WS07          insider: new account, added to Administrators, encoded PowerShell, Security log cleared
  192.0.2.66    known-bad IP (in intel/bad_ips.txt) browsing the site
  10.0.0.99     direct root SSH login
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ATTACKER, SPRAYER, WIN_BRUTE, BAD_IP = '203.0.113.45', '198.51.100.23', '198.51.100.77', '192.0.2.66'
USERS = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank']
PAGES = ['/', '/index.html', '/about', '/products', '/products/42', '/contact', '/static/app.css',
         '/static/app.js', '/login', '/api/items?page=2', '/search?q=laptop+bag']
UAS = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
       'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15',
       'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148']


def _syslog_ts(t):
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S}"


def generate(outdir, attacks=True, seed=7, start=None):
    rnd = random.Random(seed)
    start = start or (datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=3))
    out = {'auth.log': [], 'access.log': [], 'windows_security.jsonl': [], 'ufw.log': []}

    def at(sec):
        return start + timedelta(seconds=sec)

    def ssh(t, ok, user, ip, host='web01'):
        pid = rnd.randint(1000, 60000)
        msg = (f"Accepted {'password' if ip.startswith(('203.', '198.')) else 'publickey'} for {user} from {ip} port {rnd.randint(40000, 65000)} ssh2"
               if ok else f"Failed password for {'' if user in USERS + ['root', 'deploy'] else 'invalid user '}{user} from {ip} port {rnd.randint(40000, 65000)} ssh2")
        out['auth.log'].append((t, f"{_syslog_ts(t)} {host} sshd[{pid}]: {msg}"))

    def sudo(t, user, cmd, host='web01'):
        out['auth.log'].append((t, f"{_syslog_ts(t)} {host} sudo:   {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"))

    def web(t, ip, path, status=200, ua=None):
        size = rnd.randint(300, 9000) if status == 200 else 196
        out['access.log'].append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S +0000}] "GET {path} HTTP/1.1" {status} {size} "-" "{ua or rnd.choice(UAS)}"'))

    def fw(t, src, dport):
        out['ufw.log'].append((t, f"{_syslog_ts(t)} fw01 kernel: [{rnd.randint(1000, 99999)}.{rnd.randint(100, 999)}] [UFW BLOCK] IN=eth0 OUT= "
                                  f"MAC= SRC={src} DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID={rnd.randint(1, 65535)} "
                                  f"PROTO=TCP SPT={rnd.randint(30000, 65000)} DPT={dport} WINDOW=1024 RES=0x00 SYN URGP=0"))

    def win(t, eid, computer, **fields):
        rec = {'TimeCreated': t.isoformat().replace('+00:00', 'Z'), 'EventID': eid, 'Computer': computer, **fields}
        out['windows_security.jsonl'].append((t, json.dumps(rec)))

    # ---- normal activity -------------------------------------------------------------------------
    visitors = [f"{rnd.choice([5, 31, 37, 81, 94, 176, 185, 213])}.{rnd.randint(1, 254)}.{rnd.randint(1, 254)}.{rnd.randint(1, 254)}"
                for _ in range(60)]
    for _ in range(900):
        web(at(rnd.uniform(0, 10800)), rnd.choice(visitors), rnd.choice(PAGES), 404 if rnd.random() < 0.03 else 200)
    for _ in range(40):
        user = rnd.choice(USERS)
        t = at(rnd.uniform(0, 10700))
        ip = f"10.0.0.{USERS.index(user) + 10}"
        if rnd.random() < 0.2:  # a typo, then the right password
            ssh(t, False, user, ip)
            t += timedelta(seconds=6)
        ssh(t, True, user, ip)
    for cmd in ['/usr/bin/systemctl restart nginx', '/usr/bin/apt update', '/usr/bin/tail -n 50 /var/log/nginx/error.log',
                '/usr/bin/journalctl -u nginx', '/usr/bin/systemctl status ssh']:
        sudo(at(rnd.uniform(0, 10800)), rnd.choice(USERS[:3]), cmd)
    for _ in range(25):  # internet background noise hitting the firewall
        src = f"{rnd.choice([45, 80, 89, 103, 141, 167])}.{rnd.randint(1, 254)}.{rnd.randint(1, 254)}.{rnd.randint(1, 254)}"
        for port in rnd.sample([22, 23, 445, 3389, 8080, 5900], rnd.randint(1, 3)):
            fw(at(rnd.uniform(0, 10800)), src, port)
    for _ in range(120):
        user = rnd.choice(USERS)
        host = f"WS{USERS.index(user) + 1:02d}"
        t = at(rnd.uniform(0, 10800))
        if rnd.random() < 0.05:
            win(t, 4625, 'DC01', TargetUserName=user, IpAddress=f"10.0.1.{USERS.index(user) + 20}", LogonType=3)
        win(t + timedelta(seconds=3), 4624, 'DC01', TargetUserName=user, IpAddress=f"10.0.1.{USERS.index(user) + 20}", LogonType=3)
        proc, cmd = rnd.choice([('chrome.exe', '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"'),
                                ('OUTLOOK.EXE', '"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"'),
                                ('powershell.exe', 'powershell.exe -NoProfile -Command Get-Service Spooler'),
                                ('notepad.exe', 'notepad.exe C:\\Users\\Public\\todo.txt')])
        win(t + timedelta(seconds=20), 4688, host, SubjectUserName=user, NewProcessName=f"C:\\Windows\\System32\\{proc}", CommandLine=cmd)

    if attacks:
        # recon: port scan then content discovery with gobuster
        for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 6379, 8080]):
            fw(at(1800 + i * 0.7), ATTACKER, port)
        for i, p in enumerate(['admin', 'backup', 'backup.zip', '.git/config', '.env', 'wp-admin', 'phpmyadmin', 'old', 'test',
                               'dev', 'config.php.bak', 'uploads', 'private', 'db.sql', 'server-status', 'api/v1', 'cgi-bin',
                               'administrator', 'login.php', 'shell.php', 'console', 'debug', 'secret', 'tmp', 'logs']):
            web(at(2400 + i * 1.2), ATTACKER, '/' + p, 404, 'gobuster/3.6')
        # exploitation attempts against the web app
        for i, payload in enumerate(["/products?id=1%27%20OR%20%271%27%3D%271", "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
                                     "/products?id=1%20AND%20sleep(5)", "/products?id=1;%20DROP%20TABLE%20users"]):
            web(at(3000 + i * 4), ATTACKER, payload, 500, 'sqlmap/1.8.11#stable (https://sqlmap.org)')
        web(at(3100), ATTACKER, '/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E', 200, UAS[0])
        web(at(3200), ATTACKER, '/download?file=../../../../etc/passwd', 403, UAS[0])
        # SSH brute force that succeeds, then privilege escalation
        for i in range(30):
            ssh(at(4000 + i * 2.5), False, rnd.choice(['root', 'admin', 'deploy']), ATTACKER)
        ssh(at(4120), True, 'deploy', ATTACKER)
        sudo(at(4200), 'deploy', '/bin/bash')
        out['auth.log'].append((at(4260), f"{_syslog_ts(at(4260))} web01 useradd[{rnd.randint(1000, 60000)}]: new user: name=sysupdate, "
                                           "UID=1002, GID=1002, home=/home/sysupdate, shell=/bin/bash, from=/dev/pts/0"))  # backdoor account
        # password spray against the domain controller, then a brute force on administrator
        for i, user in enumerate(USERS + ['svc_sql', 'helpdesk']):
            win(at(5000 + i * 9), 4625, 'DC01', TargetUserName=user, IpAddress=SPRAYER, LogonType=3)
        for i in range(15):
            win(at(5600 + i * 4), 4625, 'DC01', TargetUserName='administrator', IpAddress=WIN_BRUTE, LogonType=3)
        win(at(5680), 4624, 'DC01', TargetUserName='administrator', IpAddress=WIN_BRUTE, LogonType=3)  # guessed it
        # insider on WS07: persistence and covering tracks
        win(at(6500), 4720, 'WS07', SubjectUserName='erin', TargetUserName='svc_backup2')
        win(at(6530), 4732, 'WS07', SubjectUserName='erin', TargetUserName='Administrators', MemberName='svc_backup2')
        win(at(6600), 4688, 'WS07', SubjectUserName='svc_backup2', NewProcessName='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
            CommandLine='powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA')
        win(at(6900), 1102, 'WS07', SubjectUserName='svc_backup2')
        # known-bad IP browsing, and a direct root login
        for i in range(3):
            web(at(7000 + i * 5), BAD_IP, rnd.choice(PAGES))
        ssh(at(7200), True, 'root', '10.0.0.99')

    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for name, rows in out.items():
        rows.sort(key=lambda r: r[0])
        (outdir / name).write_text(''.join(line + '\n' for _, line in rows), encoding='utf-8')
    return [outdir / n for n in out]
