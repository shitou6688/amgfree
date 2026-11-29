#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_repo.py —— 把 debs/ 里的包生成一个完整可用的 APT 软件源

产出：
  docs/Packages          RFC822 索引（含 Size/MD5/SHA1/SHA256/SHA512）
  docs/Packages.gz
  docs/Packages.bz2
  docs/Release           带各哈希段
  docs/index.html        人看的列表页
  docs/pool/<arch>/<pkg>.deb

用法：
  python build_repo.py [--debs debs] [--out docs] [--origin "AMGFree"]
                       [--label "AMGFree"] [--base-url ""]
"""
import os, sys, io, gzip, bz2, hashlib, struct, re, shutil, datetime, json

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


# ------------------------------------------------------------------ deb 解析
def ar_members(data):
    if data[:8] != b'!<arch>\n':
        return None
    off, out = 8, []
    while off + 60 <= len(data):
        hdr = data[off:off+60]
        name = hdr[0:16].decode('ascii', 'replace').strip().rstrip('/')
        try:
            size = int(hdr[48:58].decode('ascii').strip())
        except ValueError:
            break
        out.append((name, data[off+60:off+60+size]))
        off += 60 + size + (size % 2)
    return out


def read_control(data):
    mem = ar_members(data)
    if not mem:
        return None
    ctl = None
    for name, body in mem:
        if name.startswith('control.tar'):
            ctl = body
            break
    if ctl is None:
        return None
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(ctl), mode='r:*') as tf:
        for m in tf.getmembers():
            base = os.path.basename(m.name)
            if base == 'control':
                txt = tf.extractfile(m).read().decode('utf-8', 'replace')
                return parse_control(txt)
    return None


def parse_control(txt):
    rec, key = {}, None
    for line in txt.splitlines():
        if line[:1] in (' ', '\t') and key:
            rec[key] += '\n' + line.strip()
            continue
        if ':' in line:
            k, v = line.split(':', 1)
            key = k.strip()
            rec[key] = v.strip()
    return rec


# ------------------------------------------------------------------ 索引
def hash_file(path):
    h_md5, h1, h256, h512 = (hashlib.md5(), hashlib.sha1(),
                             hashlib.sha256(), hashlib.sha512())
    size = 0
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            size += len(b)
            for h in (h_md5, h1, h256, h512):
                h.update(b)
    return size, h_md5.hexdigest(), h1.hexdigest(), h256.hexdigest(), h512.hexdigest()


ORDER = ['Package', 'Name', 'Version', 'Architecture', 'Section', 'Priority',
         'Maintainer', 'Author', 'Installed-Size', 'Depends', 'Pre-Depends',
         'Recommends', 'Suggests', 'Conflicts', 'Breaks', 'Replaces',
         'Provides', 'Homepage', 'Icon', 'Depiction', 'Filename', 'Size',
         'MD5sum', 'SHA1', 'SHA256', 'SHA512', 'Description']


def build(debs_dir, out_dir, origin, label, base_url):
    os.makedirs(out_dir, exist_ok=True)
    pool = os.path.join(out_dir, 'pool')
    os.makedirs(pool, exist_ok=True)

    entries = []
    for fn in sorted(os.listdir(debs_dir)):
        if not fn.endswith('.deb'):
            continue
        src = os.path.join(debs_dir, fn)
        data = open(src, 'rb').read()
        ctl = read_control(data)
        if not ctl:
            print(f'  SKIP {fn}：不是有效 deb')
            continue
        arch = ctl.get('Architecture', 'iphoneos-arm64')
        subdir = os.path.join(pool, arch)
        os.makedirs(subdir, exist_ok=True)
        dst_rel = f'pool/{arch}/{fn}'
        shutil.copyfile(src, os.path.join(out_dir, dst_rel))

        size, md5, sha1, sha256, sha512 = hash_file(os.path.join(out_dir, dst_rel))
        rec = dict(ctl)
        rec['Filename'] = dst_rel
        rec['Size'] = str(size)
        rec['MD5sum'] = md5
        rec['SHA1'] = sha1
        rec['SHA256'] = sha256
        rec['SHA512'] = sha512
        entries.append(rec)
        print(f'  + {ctl.get("Package"):40} {ctl.get("Version"):12} {arch:16} {size:>10,}')

    # Packages
    lines = []
    for rec in entries:
        for k in ORDER:
            if k in rec and rec[k] != '':
                lines.append(f'{k}: {rec[k]}')
        for k, v in rec.items():
            if k not in ORDER and v:
                lines.append(f'{k}: {v}')
        lines.append('')
    pkg_txt = '\n'.join(lines).encode('utf-8')
    open(os.path.join(out_dir, 'Packages'), 'wb').write(pkg_txt)
    open(os.path.join(out_dir, 'Packages.gz'), 'wb').write(gzip.compress(pkg_txt, 9))
    open(os.path.join(out_dir, 'Packages.bz2'), 'wb').write(bz2.compress(pkg_txt, 9))

    # Release
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%a, %d %b %Y %H:%M:%S UTC')
    rel = [
        f'Origin: {origin}',
        f'Label: {label}',
        'Suite: stable',
        'Version: 1.0',
        'Codename: ios',
        'Architectures: iphoneos-arm iphoneos-arm64 iphoneos-arm64e',
        'Components: main',
        f'Description: {label} — self-hosted jailbreak repo',
        f'Date: {now}',
    ]
    for algo, mk in (('MD5Sum', hashlib.md5), ('SHA1', hashlib.sha1),
                     ('SHA256', hashlib.sha256), ('SHA512', hashlib.sha512)):
        rel.append(f'{algo}:')
        for fn in ('Packages', 'Packages.gz', 'Packages.bz2'):
            p = os.path.join(out_dir, fn)
            h = mk(open(p, 'rb').read()).hexdigest()
            size = os.path.getsize(p)
            rel.append(f' {h} {size:>16} {fn}')
    open(os.path.join(out_dir, 'Release'), 'w', encoding='utf-8').write('\n'.join(rel) + '\n')

    # index.html
    rows = []
    for rec in sorted(entries, key=lambda r: (r.get('Section', ''), r.get('Name', ''))):
        rows.append(
            f'<tr><td>{rec.get("Name","")}</td>'
            f'<td><code>{rec.get("Package","")}</code></td>'
            f'<td>{rec.get("Version","")}</td>'
            f'<td>{rec.get("Architecture","")}</td>'
            f'<td>{int(rec.get("Size","0")):,}</td>'
            f'<td><a href="{rec.get("Filename","")}">deb</a></td></tr>')
    html = f'''<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{label}</title>
<style>
:root{{color-scheme:dark}}
body{{font:14px/1.6 -apple-system,system-ui,"Segoe UI",sans-serif;background:#0f1113;color:#e6e6e6;margin:0;padding:32px}}
.wrap{{max-width:960px;margin:0 auto}}
h1{{font-size:22px;margin:0 0 4px}}
.sub{{color:#8b949e;margin-bottom:24px}}
code{{background:#1c2128;padding:2px 6px;border-radius:4px;font-size:12px}}
pre{{background:#1c2128;padding:14px;border-radius:8px;overflow:auto;font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #21262d}}
th{{color:#8b949e;font-weight:600}}
a{{color:#58a6ff;text-decoration:none}}
tr:hover{{background:#161b22}}
</style></head><body><div class="wrap">
<h1>{label}</h1>
<div class="sub">{len(entries)} 个包 · 构建于 {now}</div>
<p>添加到 Sileo / Cydia / Zebra：</p>
<pre>{base_url or "https://&lt;your-user&gt;.github.io/&lt;repo&gt;/"}</pre>
<table><thead><tr><th>名称</th><th>包名</th><th>版本</th><th>架构</th><th>大小</th><th></th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</div></body></html>'''
    open(os.path.join(out_dir, 'index.html'), 'w', encoding='utf-8').write(html)

    print(f'\n>>> {len(entries)} 个包 -> {out_dir}')
    print(f'    Packages {os.path.getsize(os.path.join(out_dir,"Packages")):,} bytes')
    return entries


if __name__ == '__main__':
    a = sys.argv[1:]
    debs = os.path.join(ROOT, 'debs')
    out = os.path.join(ROOT, 'docs')
    origin = label = 'AMGFree'
    base_url = ''
    i = 0
    while i < len(a):
        if a[i] == '--debs':
            debs = a[i+1]; i += 2
        elif a[i] == '--out':
            out = a[i+1]; i += 2
        elif a[i] == '--origin':
            origin = a[i+1]; i += 2
        elif a[i] == '--label':
            label = a[i+1]; i += 2
        elif a[i] == '--base-url':
            base_url = a[i+1]; i += 2
        else:
            i += 1
    build(debs, out, origin, label, base_url)
