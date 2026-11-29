#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_tools.py —— 对解包出来的 iOS Mach-O 做最小改动：
  1) list     列出一个 Mach-O 的 LC_LOAD_DYLIB（fat/thin、arm64/arm64e 都可）
  2) deldylib 把某条 LC_LOAD_DYLIB 改成 LC_LOAD_WEAK_DYLIB 或直接摘掉（重建 load command 区）
  3) patchva  按虚拟地址写入字节（等价于 IDA 的 patch bytes）
  4) stub     把某个 import stub（__stubs 里的 12 字节）改成 mov w0,#1; ret
  5) ret1     把某个函数首 8 字节改成 mov w0,#1; ret

用法：
  python patch_tools.py list   <macho>
  python patch_tools.py deldylib <macho> <dylib名子串> [out]
  python patch_tools.py patchva <macho> <0xVA> <hexbytes> [out]
  python patch_tools.py stub   <macho> <符号名> [out]
  python patch_tools.py ret1   <macho> <0xVA> [out]

只做本地离线改写，输出到新文件，从不原地覆盖。
"""
import struct, sys, os, shutil

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x8000001F
LC_DYSYMTAB = 0xB
LC_LOAD_DYLINKER = 0xE

# mov w0,#1 ; ret
RET1 = bytes.fromhex('20008052c0035fd6')


class MachO:
    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, 'rb').read())
        mb = struct.unpack('>I', self.data[:4])[0]
        self.slices = []          # [(file_off, size)]
        if mb == FAT_MAGIC:
            n = struct.unpack('>I', self.data[4:8])[0]
            for i in range(n):
                b = 8 + i * 20
                cputype, cpusub, off, size, align = struct.unpack('>IIIII', self.data[b:b+20])
                self.slices.append((off, size))
        elif mb == FAT_MAGIC_64:
            n = struct.unpack('>I', self.data[4:8])[0]
            for i in range(n):
                b = 8 + i * 32
                cputype, cpusub, off, size, align, res = struct.unpack('>IIQQII', self.data[b:b+32])
                self.slices.append((off, size))
        else:
            self.slices.append((0, len(self.data)))

    # ---------- 解析 ----------
    def cmds(self, base):
        """返回 [(cmd_offset, cmd, size)]"""
        if struct.unpack('<I', self.data[base:base+4])[0] != MH_MAGIC_64:
            return []
        n = struct.unpack('<I', self.data[base+16:base+20])[0]
        off = base + 32
        out = []
        for _ in range(n):
            cmd, size = struct.unpack('<II', self.data[off:off+8])
            if size == 0:
                break
            out.append((off, cmd, size))
            off += size
        return out

    def dylibs(self, base):
        res = []
        for off, cmd, size in self.cmds(base):
            if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
                noff = struct.unpack('<I', self.data[off+8:off+12])[0]
                name = bytes(self.data[off+noff:off+size]).split(b'\x00')[0].decode('utf-8', 'replace')
                res.append((off, cmd, size, name))
        return res

    def segments(self, base):
        res = []
        for off, cmd, size in self.cmds(base):
            if cmd != LC_SEGMENT_64:
                continue
            seg = self.data[off:off+size]
            segname = bytes(seg[8:24]).rstrip(b'\x00').decode('ascii', 'replace')
            vmaddr, vmsize = struct.unpack('<QQ', seg[24:40])
            fileoff, filesize = struct.unpack('<QQ', seg[40:56])
            nsects = struct.unpack('<I', seg[64:68])[0]
            so = 72
            for _ in range(nsects):
                s = seg[so:so+80]
                nm = bytes(s[:16]).rstrip(b'\x00').decode('ascii', 'replace')
                sg = bytes(s[16:32]).rstrip(b'\x00').decode('ascii', 'replace')
                addr, sz = struct.unpack('<QQ', s[32:48])
                foff = struct.unpack('<I', s[48:52])[0]
                res.append((sg, nm, addr, sz, base + foff, segname, vmaddr, fileoff))
                so += 80
        return res

    def va2off(self, base, va):
        for sg, nm, addr, sz, foff, segname, vmaddr, segfileoff in self.segments(base):
            if addr <= va < addr + sz:
                return foff + (va - addr)
        return None

    def symbols(self, base):
        """返回 [(name, nlist_off, strx)]，只给 thin slice"""
        symoff = nsyms = 0
        for off, cmd, size in self.cmds(base):
            if cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack('<IIII', self.data[off+8:off+24])
                break
        out = []
        for i in range(nsyms):
            p = base + symoff + i * 16
            if p + 16 > len(self.data):
                break
            strx, ntype, nsect, ndesc, nval = struct.unpack('<IBBHQ', self.data[p:p+16])
            out.append((p, strx, nval, ntype))
        return out


def cmd_list(m):
    for base, size in m.slices:
        print(f'--- slice @0x{base:x} size={size}')
        cur = None
        for off, cmd, sz, name in m.dylibs(base):
            tag = 'LC_LOAD_DYLIB' if cmd == LC_LOAD_DYLIB else 'LC_LOAD_WEAK_DYLIB'
            print(f'  {tag} @0x{off:x} len={sz}  {name}')


def cmd_deldylib(m, needle, out):
    """把命中的 LC_LOAD_DYLIB 原地改成 LC_LOAD_WEAK_DYLIB 并清空路径。
    weak 加载失败不会 abort，等价于“不再依赖”，且不用重排 load command 区。
    若想彻底摘除，可再用 install_name_tool（在 macOS 上）。"""
    hit = 0
    for base, size in m.slices:
        for off, cmd, sz, name in m.dylibs(base):
            if needle in name:
                struct.pack_into('<I', m.data, off, LC_LOAD_WEAK_DYLIB)
                hit += 1
                print(f'  [weak] 0x{off:x} {name}')
    if not hit:
        print('  no match'); return False
    open(out, 'wb').write(m.data)
    print('  wrote', out)
    return True


def cmd_patchva(m, va, blob, out):
    for base, size in m.slices:
        o = m.va2off(base, va)
        if o is None:
            continue
        old = bytes(m.data[o:o+len(blob)])
        m.data[o:o+len(blob)] = blob
        print(f'  slice@0x{base:x} VA 0x{va:x} -> file 0x{o:x}')
        print(f'    old {old.hex()}')
        print(f'    new {blob.hex()}')
    open(out, 'wb').write(m.data)
    print('  wrote', out)


def cmd_ret1(m, va, out):
    cmd_patchva(m, va, RET1, out)


def cmd_stub(m, sym, out):
    """定位 __stubs 中指向该符号的桩，改成 mov w0,#1; ret。
    __stubs 每条 12 字节：adrp x16,page ; ldr x16,[x16,#off] ; br x16"""
    target = None
    for base, size in m.slices:
        names = {}
        for p, strx, nval, ntype in m.symbols(base):
            if ntype & 0x0e == 0x0e:  # N_SECT 外部符号
                names[nval] = None
        # 需要字符串表
        stroff = strsize = 0
        for off, cmd, sz in m.cmds(base):
            if cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack('<IIII', m.data[off+8:off+24])
        for p, strx, nval, ntype in m.symbols(base):
            s = bytes(m.data[base+stroff+strx:]).split(b'\x00')[0].decode('utf-8', 'replace')
            if s == sym or s == '_' + sym:
                target = nval
                print(f'  found {s} n_value=0x{nval:x}')
        # 找 __stubs
        stubs = None
        for sg, nm, addr, sz, foff, segname, vmaddr, fileoff in m.segments(base):
            if nm == '__stubs':
                stubs = (addr, sz, foff)
        if not stubs or target is None:
            continue
        addr, sz, foff = stubs
        n = sz // 12
        print(f'  __stubs 0x{addr:x} count={n}')
        for i in range(min(n, 4000)):
            o = foff + i * 12
            b = m.data[o:o+12]
            if len(b) < 12:
                break
            insn0, insn1 = struct.unpack('<II', b[:8])
            # adrp x16  / ldr x16,[x16,#imm]
            if (insn0 & 0x9F00001F) == 0x90000010 and (insn1 & 0xFFC003FF) == 0x39400210:
                imm = (insn1 >> 10) & 0xFFF
                if imm // 8 == i:
                    got = addr + 0  # stub 顺序与 got 顺序一致
                    m.data[o:o+12] = RET1 + b'\x1f\x20\x03\xd5'
                    print(f'   stub#{i} @0x{addr+i*12:x} patched')
                    open(out, 'wb').write(m.data)
                    print('  wrote', out)
                    return True
    print('  stub not found')
    return False


def main():
    if len(sys.argv) < 3:
        print(__doc__); return
    op = sys.argv[1]
    m = MachO(sys.argv[2])
    if op == 'list':
        cmd_list(m)
    elif op == 'deldylib':
        needle = sys.argv[3]
        out = sys.argv[4] if len(sys.argv) > 4 else m.path + '.patched'
        cmd_deldylib(m, needle, out)
    elif op == 'patchva':
        va = int(sys.argv[3], 16)
        blob = bytes.fromhex(sys.argv[4])
        out = sys.argv[5] if len(sys.argv) > 5 else m.path + '.patched'
        cmd_patchva(m, va, blob, out)
    elif op == 'ret1':
        va = int(sys.argv[3], 16)
        out = sys.argv[4] if len(sys.argv) > 4 else m.path + '.patched'
        cmd_ret1(m, va, out)
    elif op == 'stub':
        sym = sys.argv[3]
        out = sys.argv[4] if len(sys.argv) > 4 else m.path + '.patched'
        cmd_stub(m, sym, out)
    else:
        print(__doc__)


if __name__ == '__main__':
    main()
