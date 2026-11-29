#!/usr/bin/env bash
# make_deb.sh —— 从一个 recipe 完整构建一个 deb
#
# 用法：
#   bash tools/make_deb.sh recipes/amg33-roothide.json
#   bash tools/make_deb.sh recipes/amg33-roothide.json --skip-download   # 已有解包目录
#
# 依赖：python3 + capstone + curl + dpkg-deb（没有 dpkg-deb 就用内置 build_deb.py）

set -euo pipefail

RECIPE="${1:?需要 recipe.json 路径}"
SKIP_DL=0
[[ "${2:-}" == "--skip-download" ]] && SKIP_DL=1

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
WORK="$ROOT/.work"
mkdir -p "$WORK"

PY="${PYTHON:-python3}"

# ---- 读 recipe ----
field() { "$PY" -c "import json,sys;d=json.load(open(sys.argv[1]));print(eval('d'+sys.argv[2]))" "$RECIPE" "$1"; }

PKG=$(field "['package']")
ARCH=$(field "['arch']")
BIN=$(field "['binary']")
NAME=$(field "['display']")

echo "==> $NAME ($PKG, $ARCH)"
echo "    binary: $BIN"

# ---- 1. 拉上游 deb 并解包 ----
SRC_DIR="$WORK/src-$PKG"
if [[ $SKIP_DL -eq 0 ]]; then
  rm -rf "$SRC_DIR"; mkdir -p "$SRC_DIR"
  i=0
  for url in $("$PY" -c "import json,sys;print(' '.join(json.load(open(sys.argv[1]))['upstream']['debs']))" "$RECIPE"); do
    i=$((i+1))
    echo "    download $url"
    curl -fsSL --retry 3 -o "$WORK/src-$PKG-$i.deb" "$url"
    # 用 python 的 ar 解析解包（不依赖 dpkg-deb / ar）
    "$PY" - "$WORK/src-$PKG-$i.deb" "$SRC_DIR" <<'PYEOF'
import sys, os, io, tarfile
deb, dst = sys.argv[1], sys.argv[2]
d = open(deb,'rb').read()
assert d[:8] == b'!<arch>\n'
off = 8
while off + 60 <= len(d):
    h = d[off:off+60]
    name = h[0:16].decode().strip().rstrip('/')
    size = int(h[48:58].decode().strip())
    body = d[off+60:off+60+size]
    if name.startswith('data.tar'):
        with tarfile.open(fileobj=io.BytesIO(body), mode='r:*') as tf:
            try: tf.extractall(dst, filter='data')
            except TypeError: tf.extractall(dst)
    elif name.startswith('control.tar'):
        c = os.path.join(dst, '_control'); os.makedirs(c, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(body), mode='r:*') as tf:
            try: tf.extractall(c, filter='data')
            except TypeError: tf.extractall(c)
    off += 60 + size + (size % 2)
print('    extracted ->', dst)
PYEOF
  done
fi

# ---- 2. 定位二进制 ----
TARGET="$SRC_DIR/$BIN"
[[ -f "$TARGET" ]] || { echo "!! 找不到 $BIN"; exit 1; }

# ---- 3. 应用 VA patch + 常量 patch ----
OUT_BIN="$WORK/$(basename "$TARGET").patched"
cp "$TARGET" "$OUT_BIN"

CONSTS=$("$PY" -c "import json,sys;print(','.join(c['value'] for c in json.load(open(sys.argv[1]))['consts']))" "$RECIPE")
echo "==> 常量 patch: $CONSTS"
"$PY" "$HERE/tscan.py" apply "$OUT_BIN" "$OUT_BIN.t" --consts "$CONSTS" | tail -5

# ---- 4. VA 定点 patch ----
"$PY" - "$RECIPE" "$OUT_BIN.t" "$OUT_BIN.p" <<'PYEOF'
import json, sys, struct
recipe, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
r = json.load(open(recipe))
d = bytearray(open(src,'rb').read())

def va2off(d, va):
    base = 0
    if struct.unpack('<I', d[0:4])[0] != 0xFEEDFACF:
        return None
    n = struct.unpack('<I', d[base+16:base+20])[0]
    o = base + 32
    for _ in range(n):
        cmd, sz = struct.unpack('<II', d[o:o+8])
        if sz == 0: break
        if cmd == 0x19:
            seg = d[o:o+sz]
            vmaddr, vmsize = struct.unpack('<QQ', seg[24:40])
            fileoff, filesize = struct.unpack('<QQ', seg[40:56])
            if vmaddr <= va < vmaddr+vmsize:
                return fileoff + (va - vmaddr)
        o += sz
    return None

done = 0
for p in r.get('va_patches', []):
    try:
        va = int(p['va'], 16)
        blob = bytes.fromhex(p['to'])
    except Exception as e:
        print('  skip', p.get('va'), e); continue
    off = va2off(d, va)
    if off is None:
        print('  MISS VA', hex(va)); continue
    d[off:off+len(blob)] = blob
    done += 1
    print(f"  VA {hex(va)} -> file {hex(off)} len={len(blob)}  {p.get('asm','')}")

open(dst,'wb').write(d)
print(f'  {done} 处 VA patch')
PYEOF

# ---- 5. 弱依赖 ----
for dyl in $("$PY" -c "import json,sys;print(' '.join(json.load(open(sys.argv[1])).get('weak_dylibs',[])))" "$RECIPE"); do
  echo "==> weak-link $dyl"
  "$PY" "$HERE/patch_tools.py" deldylib "$OUT_BIN.p" "$dyl" "$OUT_BIN.w"
  mv "$OUT_BIN.w" "$OUT_BIN.p"
done

# ---- 6. 清签名 ----
echo "==> strip signature"
"$PY" "$HERE/macho_sign.py" strip "$OUT_BIN.p" "$OUT_BIN.final" | tail -3

# ---- 7. 覆盖回去 + 重打包 ----
cp "$OUT_BIN.final" "$TARGET"
OUTDEB="$ROOT/debs/$(basename "$PKG")_$(field "['verified_on']")_${ARCH}.deb"
mkdir -p "$ROOT/debs"
echo "==> build deb"
"$PY" "$HERE/build_deb.py" "$SRC_DIR" "$OUTDEB" --arch "$ARCH" --resign-path "$BIN" | tail -4

echo
echo "==> 完成: $OUTDEB"
echo "    下一步: python tools/build_repo.py"
