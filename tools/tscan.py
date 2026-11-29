#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tscan.py — 定向「到期时间戳」扫描器

思路
----
不猜形状，只认常量值。到期判定的本质是「拿现在的时间和一个固定 epoch 比」，
那个 epoch 就是编译时写死的日期。它一定以 mov+movk 的形式出现在 __text 里。

所以：
  1) 反汇编 __text，收集所有 mov+movk 拼出的常量
  2) 只要值落在指定候选集合里（或落在时间窗口内）→ 就是候选靶点
  3) 若同一常量在多个寄存器上重复出现（作者对每个调用点内联一遍），全打

这样既不会误伤随机常量（候选集合是人给的），又能跨架构
（寄存器不同没关系，常量值不变）。

用法
----
  python tscan.py scan  <macho>                          # 列出窗口内的常量
  python tscan.py scan  <macho> --consts 0x6ae61080,...  # 指定精确常量
  python tscan.py apply <macho> <out> --consts ...        # 推满 + 关 cset
  python tscan.py apply <macho> <out> --auto              # 用扫到的全部窗口内常量
"""
import struct, sys, json, datetime

MH_MAGIC_64 = 0xFEEDFACF
try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    print('需要 capstone: pip install capstone'); raise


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


def enc_mov_w(rd, imm16):
    return 0x52800000 | ((imm16 & 0xffff) << 5) | (rd & 0x1f)


def enc_movk_w(rd, imm16):
    return 0x72A00000 | ((imm16 & 0xffff) << 5) | (rd & 0x1f)


def utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M')


COND_NEG = {'ge', 'hs', 'gt', 'hi', 'cs'}


def collect(code, va):
    """返回 (consts, insns)。consts = [{va, va2, reg, value, i}]"""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(code, va))
    consts = []
    for i in range(len(insns) - 1):
        a, b = insns[i], insns[i+1]
        if a.mnemonic != 'mov' or b.mnemonic != 'movk':
            continue
        if 'lsl #16' not in b.op_str:
            continue
        pa, pb = a.op_str.split(','), b.op_str.split(',')
        if len(pa) < 2 or len(pb) < 2:
            continue
        ra, rb = pa[0].strip(), pb[0].strip()
        if ra != rb or ra[:1] not in ('w', 'x'):
            continue
        try:
            v_lo = int(pa[1].strip().lstrip('#'), 0)
            v_hi = int(pb[1].strip().lstrip('#'), 0)
        except ValueError:
            continue
        val = ((v_hi & 0xffff) << 16) | (v_lo & 0xffff)
        consts.append({'i': i, 'va': a.address, 'va2': b.address,
                       'reg': ra, 'value': val})
    return consts, insns


def run(macho, out=None, want=None, lo_year=None, hi_year=None, mark_cset=True):
    d = bytearray(open(macho, 'rb').read())
    lo = int(datetime.datetime(lo_year, 1, 1, tzinfo=datetime.timezone.utc).timestamp()) if lo_year else 0
    hi = int(datetime.datetime(hi_year, 1, 1, tzinfo=datetime.timezone.utc).timestamp()) if hi_year else 0xFFFFFFFF

    report = {'macho': macho, 'mode': 'consts' if want else 'window',
              'consts': [hex(x) for x in want] if want else None,
              'window': [lo_year, hi_year], 'slices': [], 'patched': 0}
    n_patch = 0

    for base, size in slices(bytes(d)):
        for segname, secname, addr, secsize, foff in sections(bytes(d), base):
            if secname != '__text' or secsize == 0:
                continue
            consts, insns = collect(bytes(d[foff:foff+secsize]), addr)

            hits = []
            for c in consts:
                ok = (c['value'] in want) if want else (lo <= c['value'] <= hi)
                if ok:
                    hits.append(c)

            # 统计每个常量出现次数（作者通常内联多份）
            summary = {}
            for c in hits:
                summary.setdefault(c['value'], []).append(c['va'])

            print(f'\n=== {secname} VA 0x{addr:x} size 0x{secsize:x}')
            print(f'    常量物化总数 {len(consts)}，命中 {len(hits)}')
            for val, vas in sorted(summary.items(), key=lambda kv: -len(kv[1])):
                ts = utc(val) if 0 < val < 4102444800 else '-'
                print(f'    0x{val:08x}  {ts} UTC   ×{len(vas)}')
                for v in vas:
                    print(f'        @0x{v:x}')

            report['slices'].append({
                'slice_off': hex(base), 'text_va': hex(addr),
                'const_total': len(consts), 'hit_total': len(hits),
                'by_value': {hex(k): [hex(x) for x in v] for k, v in summary.items()},
            })

            if out:
                by_va = {c['va']: c for c in hits}
                for i, ins in enumerate(insns):
                    # 改写常量
                    if ins.address in by_va:
                        c = by_va[ins.address]
                        rd = int(c['reg'][1:])
                        struct.pack_into('<I', d, foff + (c['va'] - addr), enc_mov_w(rd, 0xffff))
                        struct.pack_into('<I', d, foff + (c['va2'] - addr), enc_movk_w(rd, 0xffff))
                        n_patch += 2
                    # 关掉紧随其后的 cset ge/hs/gt
                    if mark_cset and ins.mnemonic == 'cset' and ins.op_str.split(',')[-1].strip() in COND_NEG:
                        # 只在其前 12 条内出现过命中常量时才动，避免误伤
                        recent = [insns[k] for k in range(max(0, i-12), i)]
                        if any(x.address in by_va for x in recent):
                            word = struct.unpack('<I', d[foff + (ins.address - addr):][:4])[0]
                            rc = word & 0x1f
                            struct.pack_into('<I', d, foff + (ins.address - addr), enc_mov_w(rc, 0))
                            n_patch += 1

    if out:
        open(out, 'wb').write(d)
        print(f'\n>>> 改写 {n_patch} 条指令 -> {out}')
        report['patched'] = n_patch

    js = (out or macho) + '.tscan.json'
    json.dump(report, open(js, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    print(f'>>> 报告 {js}')
    return report


if __name__ == '__main__':
    a = sys.argv[1:]
    if len(a) < 2:
        print(__doc__); sys.exit(0)
    op, macho = a[0], a[1]
    out = None
    if op == 'apply':
        out = a[2] if len(a) > 2 and not a[2].startswith('--') else macho + '.patched'
    want = None
    lo_year = hi_year = None
    i = 0
    while i < len(a):
        if a[i] == '--consts':
            want = [int(x, 0) for x in a[i+1].split(',')]; i += 2
        elif a[i] == '--window':
            lo_year, hi_year = int(a[i+1]), int(a[i+2]); i += 3
        elif a[i] == '--auto':
            lo_year, hi_year = 2023, 2035; i += 1
        else:
            i += 1
    if not want and lo_year is None:
        lo_year, hi_year = 2023, 2035
    run(macho, out, want, lo_year, hi_year)
