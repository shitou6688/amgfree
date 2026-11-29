#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
macho_sign.py —— 处理 iOS Mach-O 的代码签名槽，方便重签：

  strip   <macho> [out]   把 LC_CODE_SIGNATURE 指向的 blob 清零并把 datasize 置 0
                          （ldid -S 之前先清掉旧签名，避免"SHA1 mismatch"）
  info    <macho>         打印 LC_CODE_SIGNATURE / LC_ENCRYPTION_INFO / CPU 类型

清签名只改 __LINKEDIT 里那段 blob 的内容和 LC 的 datasize，
不动文件长度、不动 __TEXT，所以 struct 偏移全部保持不变。
"""
import struct, sys, os, shutil

MH_MAGIC_64 = 0xFEEDFACF
FAT32 = 0xCAFEBABE
FAT64 = 0xCAFEBABF
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C

CPU = {
    12: 'arm', 16777228: 'arm64', 16777228 | 0x01000000: 'arm64e',
}


def slices(d):
    mb = struct.unpack('>I', d[:4])[0]
    out = []
    kind = 'thin'
    if mb == FAT32:
        kind = 'fat32'
        n = struct.unpack('>I', d[4:8])[0]
        for i in range(n):
            b = 8 + i * 20
            cputype, cpusub, off, size, align = struct.unpack('>IIIII', d[b:b+20])
            out.append((off, size, cputype, cpusub))
    elif mb == FAT64:
        kind = 'fat64'
        n = struct.unpack('>I', d[4:8])[0]
        for i in range(n):
            b = 8 + i * 32
            cputype, cpusub, off, size, align, res = struct.unpack('>IIQQII', d[b:b+32])
            out.append((off, size, cputype, cpusub))
    else:
        out.append((0, len(d), 0, 0))
    return kind, out


def info(path):
    d = open(path, 'rb').read()
    kind, sl = slices(d)
    print(f'{path}\n  container={kind} slices={len(sl)} size={len(d)}')
    for base, size, cputype, cpusub in sl:
        if struct.unpack('<I', d[base:base+4])[0] != MH_MAGIC_64:
            print(f'  slice@0x{base:x} 不是 arm64 Mach-O')
            continue
        n = struct.unpack('<I', d[base+16:base+20])[0]
        o = base + 32
        cs = None
        enc = None
        for _ in range(n):
            cmd, sz = struct.unpack('<II', d[o:o+8])
            if sz == 0:
                break
            if cmd == LC_CODE_SIGNATURE:
                cs = struct.unpack('<II', d[o+8:o+16])
            if cmd == LC_ENCRYPTION_INFO_64:
                enc = struct.unpack('<III', d[o+8:o+20])
            o += sz
        print(f'  slice@0x{base:x} cputype=0x{cputype:x}')
        print(f'    LC_CODE_SIGNATURE dataoff={hex(cs[0]) if cs else None} datasize={cs[1] if cs else None}')
        print(f'    LC_ENCRYPTION_INFO_64 cryptoff={hex(enc[0])} cryptsize={enc[1]} cryptid={enc[2]}' if enc else '    无加密段')


def strip(path, out):
    d = bytearray(open(path, 'rb').read())
    kind, sl = slices(bytes(d))
    hit = 0
    for base, size, cputype, cpusub in sl:
        if struct.unpack('<I', d[base:base+4])[0] != MH_MAGIC_64:
            continue
        n = struct.unpack('<I', d[base+16:base+20])[0]
        o = base + 32
        for _ in range(n):
            cmd, sz = struct.unpack('<II', d[o:o+8])
            if sz == 0:
                break
            if cmd == LC_CODE_SIGNATURE:
                dataoff, datasize = struct.unpack('<II', d[o+8:o+16])
                if datasize and base + dataoff + datasize <= len(d):
                    d[base+dataoff:base+dataoff+datasize] = b'\x00' * datasize
                    hit += 1
                    print(f'  清零签名 blob @0x{base+dataoff:x} ({datasize} bytes)')
                struct.pack_into('<I', d, o + 12, 0)   # datasize = 0
                print(f'  LC_CODE_SIGNATURE datasize -> 0 @cmd 0x{o:x}')
            o += sz
    open(out, 'wb').write(d)
    print(f'  wrote {out}  ({hit} 个签名槽）')


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(0)
    op = sys.argv[1]
    if op == 'info':
        info(sys.argv[2])
    elif op == 'strip':
        out = sys.argv[3] if len(sys.argv) > 3 else sys.argv[2] + '.nosig'
        strip(sys.argv[2], out)
    else:
        print(__doc__)
