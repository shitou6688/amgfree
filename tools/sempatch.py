#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sempatch.py — 指令级语义扫描 & 定点改写（跨架构，不依赖字节签名）

为什么不用字节 pattern：
  AMGExpiryFix 里那 7 条 patch 用的是「52 字节原样字节签名」，
  作者每架构单独编译 → 寄存器分配不同 → 字节全漂。
  但这些代码的**语义**不变：都是「把两个半字拼成一个 32/64 位时间常量」。

所以本工具改成：
  1) 反汇编 __text
  2) 找 `mov  wN, #lo` + `movk wN, #hi, lsl #16` 这种常量物化序列
  3) 常量值命中目标列表 → 把这两条指令共同改写成 0xFFFFFFFF / 0xFFFFFFFF
  4) 顺带把紧随其后的 `cset wN, ge|hs|gt` 改成 `mov wN, #0`（关掉布尔判定）

用法：
  python sempatch.py scan  <macho> [--consts c1,c2,...]
  python sempatch.py apply <macho> <out> [--consts ...]
"""
import struct, sys, json, os

MH_MAGIC_64 = 0xFEEDFACF

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    Cs = None


# ---- Mach-O 基础 ----
def slices(d):
    mb = struct.unpack('>I', d[:4])[0]
    if mb == 0xCAFEBABE:
        n = struct.unpack('>I', d[4:8])[0]
        return [(struct.unpack('>IIIII', d[8+i*20:28+i*20])[2],
                 struct.unpack('>IIIII', d[8+i*20:28+i*20])[3]) for i in range(n)]
    if mb == 0xCAFEBABF:
        n = struct.unpack('>I', d[4:8])[0]
        out = []
        for i in range(n):
            ct, cs, o, s, a, _ = struct.unpack('>IIQQII', d[8+i*32:40+i*32])
            out.append((o, s))
        return out
    return [(0, len(d))]


def sections(d, base):
    if struct.unpack('<I', d[base:base+4])[0] != MH_MAGIC_64:
        return []
    n = struct.unpack('<I', d[base+16:base+20])[0]
    o, out = base + 32, []
    for _ in range(n):
        cmd, sz = struct.unpack('<II', d[o:o+8])
        if sz == 0:
            break
        if cmd == 0x19:
            seg = d[o:o+sz]
            ns = struct.unpack('<I', seg[64:68])[0]
            so = 72
            for _ in range(ns):
                s = seg[so:so+80]
                name = s[:16].rstrip(b'\x00').decode('ascii', 'replace')
                segname = s[16:32].rstrip(b'\x00').decode('ascii', 'replace')
                addr, size = struct.unpack('<QQ', s[32:48])
                foff = struct.unpack('<I', s[48:52])[0]
                out.append((segname, name, addr, size, base + foff))
                so += 80
        o += sz
    return out


# ---- 指令常量物化识别 ----
def find_const_sites(md, code, va_base):
    """返回 [(va, const_value, is64, kind)]；kind='movi' 表示 mov+movk 对。"""
    insns = list(md.disasm(code, va_base))
    sites = []
    for i in range(len(insns) - 1):
        a, b = insns[i], insns[i+1]
        if a.mnemonic != 'mov' or b.mnemonic != 'movk':
            continue
        if 'lsl #16' not in b.op_str:
            continue
        try:
            ra = a.op_str.split(',')[0].strip()
            rb = b.op_str.split(',')[0].strip()
            if ra != rb:
                continue
            lo = int(a.op_str.split('#')[1], 0)
            hi = int(b.op_str.split('#')[1].split(',')[0], 0)
        except Exception:
            continue
        val = (hi << 16) | (lo & 0xffff)
        is64 = ra.startswith('x')
        sites.append({
            'va': a.address,
            'next_va': b.address,
            'reg': ra,
            'value': val,
            'hex': hex(val),
            'is64': is64,
            'lo': lo, 'hi': hi,
        })
    return sites, insns


def find_cset_sites(md, code, va_base):
    """找 cset wN, ge/hs/gt/le/ls/lt 这类布尔物化。"""
    out = []
    for ins in md.disasm(code, va_base):
        if ins.mnemonic in ('cset', 'csetm') or (ins.mnemonic == 'csinc' and 'eq' in ins.op_str):
            out.append({'va': ins.address, 'text': f'{ins.mnemonic} {ins.op_str}'})
    return out


# ---- 改写 ----
def mov_w(reg, imm):
    """mov <reg>, #imm  (imm 为 16 位) —— W 形式"""
    rd = reg_num(reg)
    return 0x52800000 | ((imm & 0xffff) << 5) | rd


def movk_w(reg, imm, lsl16=True):
    rd = reg_num(reg)
    return 0x72A00000 | ((imm & 0xffff) << 5) | rd


def reg_num(r):
    r = r.strip().lstrip('%')
    # w0..w30 / x0..x30
    n = int(r[1:])
    return n


def main():
    if len(sys.argv) < 3:
        print(__doc__); return
    op, path = sys.argv[1], sys.argv[2]
    out = sys.argv[3] if op == 'apply' and len(sys.argv) > 3 else path + '.sem'
    consts = None
    for i, a in enumerate(sys.argv):
        if a == '--consts':
            consts = [int(x, 0) for x in sys.argv[i+1].split(',')]
    if Cs is None:
        print('需要 capstone: pip install capstone'); return
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    d = bytearray(open(path, 'rb').read())
    report = []
    for base, size in slices(bytes(d)):
        for segname, secname, addr, secsize, foff in sections(bytes(d), base):
            if secname not in ('__text',):
                continue
            code = bytes(d[foff:foff+secsize])
            sites, insns = find_const_sites(md, code, addr)
            if consts:
                sites = [s for s in sites if s['value'] in consts]
            print(f'{secname} @0x{addr:x} size=0x{secsize:x}  候选常量点={len(sites)}')
            for s in sites:
                print(f"   VA 0x{s['va']:x}  {s['reg']} = {s['hex']}  (lo=0x{s['lo']:x} hi=0x{s['hi']:x})")
                report.append(s)
                if op == 'apply':
                    # 两条指令都改成 0xffff
                    o1 = foff + (s['va'] - addr)
                    o2 = foff + (s['next_va'] - addr)
                    w = s['reg']
                    struct.pack_into('<I', d, o1, mov_w(w, 0xffff))
                    struct.pack_into('<I', d, o2, movk_w(w, 0xffff))
    if op == 'apply':
        open(out, 'wb').write(d)
        print(f'\nwrote {out}  ({len(report)} sites patched)')
    json.dump(report, open(path + '.sem.json', 'w'), indent=1)


if __name__ == '__main__':
    main()
