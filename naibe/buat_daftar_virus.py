#!/usr/bin/env python3
"""Builds NAIBE's list of known malware and checks it before it is published.

virusdb.bin : first 8 bytes of the SHA-256 of known malware, sorted.
              Source: github.com/romainmarcoux/malicious-hash (MIT), which collects
              abuse.ch (MalwareBazaar, URLhaus) and AlienVault, plus samples.csv of
              github.com/AssoEchap/stalkerware-indicators (CC BY 4.0).
spydb.txt   : package names and signing certificates of known spy apps
              (stalkerware-indicators, CC BY 4.0).
virus.json  : what the app reads first: date, number, size and SHA-256 of both.

usage: buat_daftar_virus.py <output folder>
"""
import csv, datetime, hashlib, io, json, os, re, struct, sys, urllib.error, urllib.request
import yaml

OUT = sys.argv[1]
HASHES = 'https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-a%s.txt'
SPY = 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/%s'
SHA = re.compile(r'[0-9a-f]{64}')


def get(url):
    with urllib.request.urlopen(url, timeout=180) as r:
        return r.read().decode('utf-8', 'replace')


def stop(why):
    print('BERHENTI:', why)
    sys.exit(1)


h = set()
parts = 0
for letter in 'abcdefghijklmnopqrstuvwxyz':
    try:
        text = get(HASHES % letter)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            break
        raise
    parts += 1
    h.update(x for x in (line.strip().lower() for line in text.splitlines()) if SHA.fullmatch(x))
known = len(h)
for row in csv.DictReader(io.StringIO(get(SPY % 'samples.csv'))):
    s = (row.get('SHA256') or '').strip().lower()
    if SHA.fullmatch(s):
        h.add(s)

# Files that are harmless wherever they turn up.
for benign in (b'', b'\n', b'\r\n', b'\0', b' ', b'0', b'1', b'ok', b'OK', b'Not Found', b'404: Not Found', b'<html></html>', b'{}', b'[]',
               b'PK\x05\x06' + b'\0' * 18):
    h.discard(hashlib.sha256(benign).hexdigest())
keys = sorted({x[:16] for x in h})

spy = yaml.safe_load(get(SPY % 'ioc.yaml'))
lines = ['# github.com/AssoEchap/stalkerware-indicators, CC BY 4.0']
for a in spy:
    if a.get('type') != 'stalkerware':
        continue
    name = str(a['name']).replace('|', ' ')
    for p in a.get('packages') or []:
        lines.append('P|%s|%s' % (p.strip(), name))
    for c in a.get('certificates') or []:
        lines.append('C|%s|%s' % (c.strip().replace(':', '').upper(), name))

# A source that is half gone must not make the app forget what it knows.
old = {}
index = os.path.join(OUT, 'virus.json')
if os.path.exists(index):
    old = json.load(open(index))
if not 100_000 <= len(keys) <= 1_500_000:
    stop('jumlah sidik tidak wajar: %d' % len(keys))
if old and len(keys) < old['count'] * 0.6:
    stop('daftar menyusut dari %d ke %d' % (old['count'], len(keys)))
if len(lines) < 200:
    stop('daftar aplikasi penyadap terlalu pendek: %d' % len(lines))

spydb = ('\n'.join(lines) + '\n').encode()
body = b''.join(bytes.fromhex(k) for k in keys)
if old and old.get('body') == hashlib.sha256(body).hexdigest() and old['spy']['sha256'] == hashlib.sha256(spydb).hexdigest():
    print('Tidak ada yang baru.')
    sys.exit(0)

now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9)))  # Papua
day, rev = int(now.strftime('%Y%m%d')), int(now.strftime('%H%M'))
virusdb = b'NVDB' + struct.pack('>III', rev, day, len(keys)) + body


def about(name, data):
    open(os.path.join(OUT, name), 'wb').write(data)
    return {'name': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


made = {'format': 1, 'day': day, 'rev': rev, 'count': len(keys), 'bin': about('virusdb.bin', virusdb), 'spy': about('spydb.txt', spydb),
        'body': hashlib.sha256(body).hexdigest(),
        'sources': 'abuse.ch, AlienVault (romainmarcoux/malicious-hash, MIT); Echap stalkerware-indicators (CC BY 4.0)'}
json.dump(made, open(index, 'w'), indent=1)
print('bagian', parts, 'sidik', known, 'jumlah', len(keys), 'penyadap', len(lines) - 1, 'versi', day, rev)
