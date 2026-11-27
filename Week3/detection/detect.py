#!/usr/bin/env python3
"""Week 3 detection logic over Zeek TSV logs (beaconing/polling, non-standard-port TLS, exfiltration).
Usage:
  python3 detect.py beacon --conn conn.log [--ssl ssl.log] [--allow allow.txt]
  python3 detect.py exfil  --ftp ftp.log --smtp smtp.log --conn conn.log [--mail-servers ips.txt] [--allow allow.txt]
Allow files: one IP or IP:port per line (# comments allowed). Output is TSV on stdout."""
import argparse, collections, ipaddress, statistics, sys

STD_TLS_PORTS = {'443', '8443'}

def zeek(path):
    f = None
    with open(path, encoding='utf-8', errors='replace') as fh:
        for l in fh:
            l = l.rstrip('\n')
            if l.startswith('#fields'): f = l.split('\t')[1:]; continue
            if l.startswith('#') or not f: continue
            yield dict(zip(f, l.split('\t')))

def is_ext(ip):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return False
    return not (a.is_private or a.is_multicast or a.is_loopback or a.is_link_local or a.is_reserved)

def num(x):
    try: return float(x)
    except (TypeError, ValueError): return 0.0

def load_list(path):
    s = set()
    if path:
        for l in open(path):
            l = l.split('#')[0].strip()
            if l: s.add(l)
    return s

def allowed(allow, ip, port): return ip in allow or f'{ip}:{port}' in allow

def beacon(a):
    allow = load_list(a.allow)
    ts = collections.defaultdict(list)
    for r in zeek(a.conn):
        if r.get('proto') != 'tcp' or not is_ext(r['id.resp_h']): continue
        if allowed(allow, r['id.resp_h'], r['id.resp_p']): continue
        ts[(r['id.orig_h'], r['id.resp_h'], r['id.resp_p'])].append(num(r['ts']))
    print('rule\tsrc\tdst\tport\tconns\tspan_s\tmedian_s\tcv\tnote')
    hits = 0
    for (src, dst, port), v in sorted(ts.items(), key=lambda x: -len(x[1])):
        v.sort(); n = len(v)
        if n < 2: continue
        iv = [b - x for x, b in zip(v, v[1:])]
        mean = statistics.mean(iv); med = statistics.median(iv)
        cv = statistics.pstdev(iv) / mean if mean else 0.0
        span = v[-1] - v[0]
        rules = []
        if n >= a.min_poll and med <= a.poll_median and span >= a.min_span:
            rules.append('B1-high-frequency-polling')
        if n >= a.min_regular and med >= 1 and cv <= a.max_cv:
            rules.append('B2-regular-interval')
        for rl in rules:
            hits += 1
            print(f'{rl}\t{src}\t{dst}\t{port}\t{n}\t{span:.0f}\t{med:.2f}\t{cv:.2f}\texternal destination not in allow list')
    if a.ssl:
        seen = collections.defaultdict(lambda: [0, 0])
        for r in zeek(a.ssl):
            dst, port = r['id.resp_h'], r['id.resp_p']
            if not is_ext(dst) or port in STD_TLS_PORTS or allowed(allow, dst, port): continue
            k = (r['id.orig_h'], dst, port)
            seen[k][0] += 1
            if r.get('server_name', '-') in ('-', '', '(empty)'): seen[k][1] += 1
        for (src, dst, port), (tot, nosni) in sorted(seen.items()):
            if tot and tot == nosni:
                hits += 1
                print(f'B3-nonstandard-port-tls-no-sni\t{src}\t{dst}\t{port}\t{tot}\t\t\t\tTLS on a non-standard port with no SNI')
    print(f'# {hits} finding(s)', file=sys.stderr)

def ext_of(name):
    return '.' + name.rsplit('.', 1)[1] if '.' in name else ''

def exfil(a):
    allow = load_list(a.allow); mail = load_list(a.mail_servers)
    print('rule\tts\tsrc\tdst\tport\tdetail')
    hits = 0
    if a.ftp:
        for r in zeek(a.ftp):
            if r.get('command') in ('STOR', 'STOU', 'APPE') and is_ext(r['id.resp_h']) and not allowed(allow, r['id.resp_h'], r['id.resp_p']):
                hits += 1
                arg = r.get('arg', '-')
                shown = arg if a.show_names else f'<name redacted>{ext_of(arg)}'
                print(f"E1-ftp-upload-to-external\t{r['ts']}\t{r['id.orig_h']}\t{r['id.resp_h']}\t{r['id.resp_p']}\t{r['command']} {shown}; reply {r.get('reply_code','-')}")
    if a.smtp:
        done = set()
        for r in zeek(a.smtp):
            if r['uid'] in done: continue
            if r['id.resp_p'] in ('25', '587') and is_ext(r['id.resp_h']) and r['id.orig_h'] not in mail and not allowed(allow, r['id.resp_h'], r['id.resp_p']):
                done.add(r['uid']); hits += 1
                print(f"E2-smtp-from-workstation-to-external\t{r['ts']}\t{r['id.orig_h']}\t{r['id.resp_h']}\t{r['id.resp_p']}\thelo {r.get('helo','-')}; tls {r.get('tls','-')}; reply {r.get('last_reply','-')}")
    if a.conn:
        for r in zeek(a.conn):
            ob, rb = num(r.get('orig_bytes')), num(r.get('resp_bytes'))
            if r.get('proto') == 'tcp' and is_ext(r['id.resp_h']) and not allowed(allow, r['id.resp_h'], r['id.resp_p']) \
               and ob >= a.min_upload and ob >= a.ratio * max(rb, 1):
                hits += 1
                print(f"E3-large-upload-low-confidence\t{r['ts']}\t{r['id.orig_h']}\t{r['id.resp_h']}\t{r['id.resp_p']}\tout {ob:.0f} B / in {rb:.0f} B")
    print(f'# {hits} finding(s)', file=sys.stderr)

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
s = p.add_subparsers(dest='mode', required=True)
b = s.add_parser('beacon')
b.add_argument('--conn', required=True); b.add_argument('--ssl'); b.add_argument('--allow')
b.add_argument('--min-poll', type=int, default=30); b.add_argument('--poll-median', type=float, default=10.0)
b.add_argument('--min-span', type=float, default=60.0)
b.add_argument('--min-regular', type=int, default=8); b.add_argument('--max-cv', type=float, default=0.3)
e = s.add_parser('exfil')
e.add_argument('--ftp'); e.add_argument('--smtp'); e.add_argument('--conn')
e.add_argument('--mail-servers'); e.add_argument('--allow')
e.add_argument('--min-upload', type=float, default=1_000_000); e.add_argument('--ratio', type=float, default=5.0)
e.add_argument('--show-names', action='store_true')
a = p.parse_args()
beacon(a) if a.mode == 'beacon' else exfil(a)
