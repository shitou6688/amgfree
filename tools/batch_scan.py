#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""batch_scan.py —— 对所有包的主二进制扫时间常量，输出候选靶点表"""
import os, sys, json, struct, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tscan import collect, slices, sections, utc

EX = r"C:\Users\石头\Documents\deepseek-harness\default-workspace\jbrepos\extracted"

TARGETS = {
    'AMG 33.3 arm':       r"repo_amg456_com__com.amg456.rootful__33.3__iphoneos-arm\Applications\AMG.app\AMG",
    'AMG 33.3 arm64':     r"repo_amg456_com__com.amg456.rootless__33.3__iphoneos-arm64\var\jb\Applications\AMG.app\AMG",
    'AMG 33.3 arm64e':    r"repo_amg456_com__com.amg456.roothide__33.3__iphoneos-arm64e\Applications\AMG.app\AMG",
    'VBox 6.5 arm':       r"repo_amg456_com__com.amg456.VBox__6.5__iphoneos-arm\Applications\VBox.app\VBox",
    'VBox 6.5 arm64':     r"repo_amg456_com__com.amg456.VBox1__6.5__iphoneos-arm64\var\jb\Applications\VBox.app\VBox",
    'VBox 6.5 arm64e':    r"repo_amg456_com__com.amg456.VBox2__6.5__iphoneos-arm64e\Applications\VBox.app\VBox",
    'Thor 20.9 arm':      r"repo_amg456_com__com.superdev.thor-rootful__20.9-1__iphoneos-arm\Applications\Thor.app\Thor",
    'Thor 20.9 arm64':    r"repo_amg456_com__com.superdev.thor.rootless39__20.9-1__iphoneos-arm64\var\jb\Applications\Thor.app\Thor",
    'Thor 20.9 arm64e':   r"repo_amg456_com__com.superdev.thor.roothide39__20.9-1__iphoneos-arm64e\Applications\Thor.app\Thor",
    'RST arm':            r"repo_amg456_com__com.amg456.rst2423.rootful__2.8.9-2__iphoneos-arm\Applications\RST.app\RST",
    'RST arm64':          r"repo_amg456_com__com.amg456.rst2423.rootless__2.8.9-2__iphoneos-arm64\var\jb\Applications\RST.app\RST",
    'RST arm64e':         r"repo_amg456_com__com.amg456.rst2423.roothide__2.8.9-2__iphoneos-arm64e\Applications\RST.app\RST",
    'Razer arm':          r"repo_amg456_com__app.Razer854.rootful260__2.6.0__iphoneos-arm\Applications\razer.app\Razer",
    'Razer arm64':        r"repo_amg456_com__app.Razer854.rootless260__2.6.0__iphoneos-arm64\var\jb\Applications\razer.app\Razer",
    'Razer arm64e':       r"repo_amg456_com__app.Razer854.roothide260__2.6.0__iphoneos-arm64e\Applications\razer.app\Razer",
    'Zorro arm':          r"repo_amg456_com__app.zorrom4854.rootful__18.1.1__iphoneos-arm\Applications\zorro.app\zorro",
    'Zorro arm64':        r"repo_amg456_com__app.zorrom4854.rootless__18.1.1__iphoneos-arm64\var\jb\Applications\zorro.app\zorro",
    'AWZ arm':            r"repo_amg456_com__app.awz4854.rootful__15.0.1__iphoneos-arm\Applications\AWZ.app\AWZ",
    'Make arm':           r"make_amg456_com__com.amg456.make__3.3.5__iphoneos-arm\Applications\Make.app\Make",
    'Make arm64':         r"make_amg456_com__com.amg456.make__3.3.5__iphoneos-arm64\var\jb\Applications\Make.app\Make",
    'YKPro arm64':        r"remotepro_cn__com.sky.ykpro__3.9.6__iphoneos-arm64\var\jb\Applications\YKApp.app\YKApp",
}

LO = 1767225600   # 2026-01-01
HI = 1893456000   # 2030-01-01

def scan(rel):
    p = os.path.join(EX, rel)
    if not os.path.exists(p):
        return None
    d = open(p, 'rb').read()
    rows = []
    for base, size in slices(d):
        for segname, secname, addr, secsize, foff in sections(d, base):
            if secname != '__text' or secsize == 0:
                continue
            consts, insns = collect(d[foff:foff+secsize], addr)
            seen = {}
            for c in consts:
                if LO <= c['value'] <= HI:
                    seen.setdefault(c['value'], []).append(c['va'])
            for val, vas in seen.items():
                rows.append({'value': val, 'hex': hex(val), 'utc': utc(val), 'vas': vas, 'count': len(vas)})
    return rows

out = {}
for label, rel in TARGETS.items():
    r = scan(rel)
    if r is None:
        print(f'{label:20} MISSING'); continue
    out[label] = r
    print(f'\n===== {label}   命中 {len(r)} 个不同常量')
    for x in sorted(r, key=lambda y: -y['count']):
        print(f"   0x{x['value']:08x}  {x['utc']} UTC  ×{x['count']}  {[hex(v) for v in x['vas'][:4]]}")

json.dump(out, open(r"C:\Users\石头\Documents\deepseek-harness\default-workspace\amgfree\recipes\_scan_all.json", 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print('\n>>> recipes/_scan_all.json')
