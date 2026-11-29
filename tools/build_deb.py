#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_deb.py —— 把解包目录重新打成可安装的 .deb（ar + tar.gz），
               并自动注入安装时 ldid 重签的 postinst 片段。

用法:
  python build_deb.py <解包根目录> <输出.deb> [--arch iphoneos-arm64e]
                                                [--resign-path Applications/AMG.app/AMG]
                                                [--preinst-extra file]

<解包根目录> 里应包含：
  _control/control, _control/postinst, _control/postrm ...
  以及 data 部分的文件树（Applications/... 或 var/jb/...）
"""
import os, sys, io, tarfile, time, stat

def norm(ti):
    ti.uid = 0
    ti.gid = 0
    ti.uname = 'root'
    ti.gname = 'wheel'
    ti.mtime = int(time.time())
    return ti

def add_tree(tf, root, prefix='', skip=()):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames = [f for f in filenames if f not in skip]
        for d in dirnames:
            full = os.path.join(dirpath, d)
            arc = os.path.join(prefix, os.path.relpath(full, root)).replace('\\', '/')
            ti = tarfile.TarInfo(arc)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            tf.addfile(norm(ti))
        for f in sorted(filenames):
            full = os.path.join(dirpath, f)
            arc = os.path.join(prefix, os.path.relpath(full, root)).replace('\\', '/')
            ti = tarfile.TarInfo(arc)
            st = os.lstat(full)
            ti.size = st.st_size
            if os.path.islink(full):
                ti.type = tarfile.SYMTYPE
                ti.linkname = os.readlink(full)
                ti.size = 0
                ti.mode = 0o777
                tf.addfile(norm(ti))
                continue
            ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
            with open(full, 'rb') as fh:
                tf.addfile(norm(ti), fh)

def ar_write(path, members):
    """members: [(name, bytes)]，写成标准 ar 归档"""
    with open(path, 'wb') as fh:
        fh.write(b'!<arch>\n')
        for name, body in members:
            hdr = '{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n'.format(
                name, '0', '0', '0', '100644', len(body)).encode('ascii')
            assert len(hdr) == 60, len(hdr)
            fh.write(hdr)
            fh.write(body)
            if len(body) % 2:
                fh.write(b'\n')

def main():
    root = sys.argv[1]
    out = sys.argv[2]
    arch = 'iphoneos-arm64e'
    resign = []
    i = 3
    while i < len(sys.argv):
        if sys.argv[i] == '--arch':
            arch = sys.argv[i+1]; i += 2
        elif sys.argv[i] == '--resign-path':
            resign.append(sys.argv[i+1]); i += 2
        else:
            i += 1

    ctl_dir = os.path.join(root, '_control')
    ctl_txt = open(os.path.join(ctl_dir, 'control'), encoding='utf-8', errors='replace').read()
    # 架构替换
    lines = []
    for ln in ctl_txt.splitlines():
        if ln.lower().startswith('architecture:'):
            ln = 'Architecture: ' + arch
        lines.append(ln)
    ctl_txt = '\n'.join(lines).rstrip() + '\n'

    # 注入重签 postinst
    post = ''
    p = os.path.join(ctl_dir, 'postinst')
    if os.path.exists(p):
        post = open(p, encoding='utf-8', errors='replace').read()
    if resign:
        # 去掉尾部 exit 0，才能把重签逻辑插到脚本末尾
        body = post.rstrip()
        while body.endswith('exit 0'):
            body = body[:-len('exit 0')].rstrip()
        snippet = ['\n# ---- injected by build_deb: 安装时重签（ldid）+ 修权限 ----']
        for rel in resign:
            snippet.append(f'''for base in / /var/jb /private/var/jb /.jbroot /rootfs /rootfs/var/jb; do
  [ -f "$base/{rel}" ] || continue
  if command -v ldid >/dev/null 2>&1; then ldid -S "$base/{rel}" 2>/dev/null || true; fi
  if [ -f "$base/Applications/Make.app/TrollFools/ldid" ]; then
     "$base/Applications/Make.app/TrollFools/ldid" -S "$base/{rel}" 2>/dev/null || true
  fi
  if [ -x "$base/usr/bin/ldid" ]; then "$base/usr/bin/ldid" -S "$base/{rel}" 2>/dev/null || true; fi
  if [ -x "$base/basebin/jbctl" ] && [ -x "$base/usr/bin/jbroot" ]; then
     tp=$("$base/usr/bin/jbroot" "$base/{rel}" 2>/dev/null | head -1)
     case "$tp" in /*) "$base/basebin/jbctl" trustcache add "$tp" 2>/dev/null || true ;; esac
  fi
done''')
        snippet.append('uicache -a >/dev/null 2>&1 || true')
        snippet.append('exit 0\n')
        post = body + '\n' + '\n'.join(snippet)

    # control.tar.gz
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.GNU_FORMAT) as tf:
        add_tree(tf, ctl_dir, './', skip=('control', 'postinst'))
        for name, content, mode in (('control', ctl_txt, 0o644),
                                    ('postinst', post, 0o755)):
            ti = tarfile.TarInfo('./' + name)
            b = content.encode('utf-8')
            ti.size = len(b); ti.mode = mode
            tf.addfile(norm(ti), io.BytesIO(b))
    ctl_tar = buf.getvalue()

    # data.tar.gz（跳过 _control）
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.GNU_FORMAT) as tf:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d != '_control')
            if '_control' in dirpath:
                continue
            for d in dirnames:
                full = os.path.join(dirpath, d)
                arc = './' + os.path.relpath(full, root).replace('\\', '/')
                ti = tarfile.TarInfo(arc); ti.type = tarfile.DIRTYPE; ti.mode = 0o755
                tf.addfile(norm(ti))
            for f in sorted(filenames):
                full = os.path.join(dirpath, f)
                arc = './' + os.path.relpath(full, root).replace('\\', '/')
                ti = tarfile.TarInfo(arc)
                st = os.lstat(full)
                ti.size = st.st_size
                ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                with open(full, 'rb') as fh:
                    tf.addfile(norm(ti), fh)
    data_tar = buf.getvalue()

    debian_binary = b'2.0\n'
    ar_write(out, [
        ('debian-binary', debian_binary),
        ('control.tar.gz', ctl_tar),
        ('data.tar.gz', data_tar),
    ])
    print(f'wrote {out}  ({os.path.getsize(out):,} bytes)')
    print(f'  arch={arch}  resign={resign}')

if __name__ == '__main__':
    main()
