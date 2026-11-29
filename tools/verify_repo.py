#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_repo.py —— 按 apt 的方式校验一个已生成的源是否自洽"""
import hashlib, os, sys, re, gzip, bz2

D = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs')

ALG = {'MD5Sum': hashlib.md5, 'SHA1': hashlib.sha1,
       'SHA256': hashlib.sha256, 'SHA512': hashlib.sha512}

release = open(os.path.join(D, 'Release'), encoding='utf-8').read()
print('== Release 哈希段')
sec, ok_all, hashes = None, True, {}
for line in release.splitlines():
    if line.endswith(':') and line[:-1] in ALG:
        sec = line[:-1]
        continue
    m = re.match(r'^ ([0-9a-f]+)\s+(\d+)\s+(\S+)$', line)
    if not m or sec is None:
        continue
    h, size, fn = m.group(1), int(m.group(2)), m.group(3)
    data = open(os.path.join(D, fn), 'rb').read()
    good = ALG[sec](data).hexdigest() == h and len(data) == size
    ok_all &= good
    hashes.setdefault(fn, {})[sec] = h
    print(f'  {sec:7} {fn:15} {"OK" if good else "FAIL"}')
print(f'  -> Release 自洽: {ok_all}')

print('\n== Packages / Packages.gz / Packages.bz2 内容一致')
raw = open(os.path.join(D, 'Packages'), 'rb').read()
gz = gzip.decompress(open(os.path.join(D, 'Packages.gz'), 'rb').read())
bz = bz2.decompress(open(os.path.join(D, 'Packages.bz2'), 'rb').read())
print('  Packages == gunzip(Packages.gz) :', raw == gz)
print('  Packages == bunzip2(Packages.bz2):', raw == bz)

print('\n== 每个 deb 存在且 Size/哈希自洽')
txt = raw.decode('utf-8')
recs = [r for r in re.split(r'\n\n', txt) if r.strip()]
allok = True
for r in recs:
    f = dict()
    key = None
    for ln in r.splitlines():
        if ln[:1] in ' \t':
            continue
        if ':' in ln:
            k, v = ln.split(':', 1)
            f[k.strip()] = v.strip()
    p = os.path.join(D, f.get('Filename', ''))
    if not os.path.exists(p):
        print(f'  MISSING {f.get("Package")} -> {f.get("Filename")}')
        allok = False
        continue
    data = open(p, 'rb').read()
    checks = [
        ('Size', len(data), int(f.get('Size', -1))),
        ('MD5sum', hashlib.md5(data).hexdigest(), f.get('MD5sum')),
        ('SHA1', hashlib.sha1(data).hexdigest(), f.get('SHA1')),
        ('SHA256', hashlib.sha256(data).hexdigest(), f.get('SHA256')),
        ('SHA512', hashlib.sha512(data).hexdigest(), f.get('SHA512')),
    ]
    bad = [c[0] for c in checks if c[1] != c[2]]
    allok &= not bad
    print(f'  {f.get("Package"):32} {f.get("Architecture"):15} {len(data):>9,} '
          f'{"OK" if not bad else "FAIL:" + ",".join(bad)}')

print(f'\n== 全部自洽: {allok and ok_all}')
sys.exit(0 if (allok and ok_all) else 1)
