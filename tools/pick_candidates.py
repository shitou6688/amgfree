#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pick_candidates.py —— 从 _scan_all.json 里挑真靶点

判据（按可靠度排序）：
  1) 同一常量在**同一二进制内重复出现 ≥2 次**  → 作者内联了多份，几乎肯定是闸门
  2) 同一常量在**多个架构**都出现              → 跨架构一致，更可信
  3) 同一常量在**多个产品**（AMG/VBox）都出现  → 同源代码，肯定是它
  4) 只出现 1 次的时间常量                    → 大概率是随机数/哈希，不采信
"""
import json, os, collections

J = r"C:\Users\石头\Documents\deepseek-harness\default-workspace\amgfree"
data = json.load(open(os.path.join(J, 'recipes', '_scan_all.json'), encoding='utf-8'))

# 统计每个常量在所有二进制中的总出现次数 + 覆盖的产品/架构数
stat = collections.defaultdict(lambda: {'count': 0, 'bins': [], 'products': set(), 'archs': set()})
for label, rows in data.items():
    prod = label.split()[0]
    arch = label.split()[-1]
    for r in rows:
        key = r['value']
        s = stat[key]
        s['count'] += r['count']
        s['bins'].append(label)
        s['products'].add(prod)
        s['archs'].add(arch)

print('常量          总次数  产品数  架构数   日期(UTC)        出现于')
print('-' * 100)
ranked = sorted(stat.items(), key=lambda kv: (-len(kv[1]['products']), -kv[1]['count']))
for val, s in ranked[:40]:
    if s['count'] < 2:
        continue
    utc = next((r['utc'] for rows in data.values() for r in rows if r['value'] == val), '-')
    prods = ','.join(sorted(s['products']))
    print(f"0x{val:08x}  {s['count']:>5}   {len(s['products']):>4}    {len(s['archs']):>3}    {utc}  {prods}")

print('\n\n===== 按产品分组（每个产品只列 重复≥2 或 跨架构≥2 的）')
for label, rows in data.items():
    keep = [r for r in rows if r['count'] >= 2]
    if not keep:
        continue
    print(f'\n--- {label}  共 {len(rows)} 常量，重复≥2 的 {len(keep)} 个')
    for r in sorted(keep, key=lambda x: -x['count'])[:12]:
        print(f"   0x{r['value']:08x}  {r['utc']} UTC  ×{r['count']}  {[hex(v) for v in r['vas'][:6]]}")
