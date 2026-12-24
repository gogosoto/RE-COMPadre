"""Builds the known console program: an ELF, a main game file (.dol) made from it, and code modules (.rel) made from objects.

The .dol and .rel writers here are test code. They are written from the public descriptions of the formats, apart from the readers in src/."""
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ZIG = [sys.executable, "-m", "ziglang"]
CC = [*ZIG, "cc", "-target", "powerpc-freestanding-eabihf", "-mcpu=750", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic", "-c"]


def sections(d, o=">"):
    """[(name, type, flags, address, offset, size, link, info, entry size)] of an ELF32 file (o: its byte order)"""
    shoff, = struct.unpack_from(o + "I", d, 32)
    es, n, sx = struct.unpack_from(o + "HHH", d, 46)
    rows = [struct.unpack_from(o + "10I", d, shoff + es * i) for i in range(n)]
    names = rows[sx][4]
    return [(d[names + r[0]:d.index(b"\0", names + r[0])].decode(), r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[9]) for r in rows]


def symbols(d, o=">"):
    """{name: (value, section index)}"""
    out, ss = {}, sections(d, o)
    for name, ty, _, _, off, size, link, _, _ in ss:
        if ty == 2:
            st = ss[link][4]
            for i in range(size // 16):
                n, v, _, info, _, shndx = struct.unpack_from(o + "IIIBBH", d, off + 16 * i)
                nm = d[st + n:d.index(b"\0", st + n)].decode()
                if nm and info & 15 != 4:
                    out[nm] = (v, shndx)
    return out


def elf(out, sources=("wii.c",), text=0x80004000, flags=()):
    """a linked program. The linker keeps its own records of every reference (--emit-relocs): the referee reads those"""
    objs = []
    for s in sources:
        objs.append(f"{out}.{len(objs)}.o")
        subprocess.run([*CC, *flags, "-o", objs[-1], s if os.path.isabs(s) else os.path.join(HERE, s)], check=True)
    subprocess.run([*ZIG, "ld.lld", "--emit-relocs", "--image-base=0x80000000", "-z", "max-page-size=4096", f"-Ttext={text:#x}", "-e", "_start", "-o", out, *objs], check=True)
    return out


def dol(out, src):
    """a main game file from a linked ELF: up to 7 code and 11 data sections, one zero-filled range"""
    d = open(src, "rb").read()
    text, data, bss = [], [], []
    for name, ty, fl, va, off, size, *_ in sections(d):
        if fl & 2 and size:
            (bss if ty == 8 else text if fl & 4 else data).append((va, d[off:off + size]) if ty != 8 else (va, va + size))
    offs, addrs, sizes, body, p = [0] * 18, [0] * 18, [0] * 18, b"", 0x100
    for k, (va, b) in [*enumerate(text), *enumerate(data, 7)]:
        offs[k], addrs[k], sizes[k] = p, va, len(b)
        b += bytes(-len(b) % 32)
        body, p = body + b, p + len(b)
    lo, hi = (min(a for a, _ in bss), max(b for _, b in bss)) if bss else (0, 0)
    h = struct.pack(">18I18I18I3I", *offs, *addrs, *sizes, lo, hi - lo, struct.unpack_from(">I", d, 24)[0])
    with open(out, "wb") as f:
        f.write(h + bytes(0x100 - len(h)) + body)
    return out


def rel(out, source, module, main, others=()):
    """a code module from one object file. others: [(module id, object file)] it may refer to"""
    obj = out + ".o"
    subprocess.run([*CC, "-o", obj, os.path.join(HERE, source)], check=True)
    d = open(obj, "rb").read()
    ss, sy = sections(d), symbols(d)
    outside = {0: {n: v for n, (v, x) in symbols(open(main, "rb").read()).items() if x}}
    for mid, o in others:
        outside[mid] = {n: (x, v) for n, (v, x) in symbols(open(o, "rb").read()).items() if x}
    keep = [i for i, s in enumerate(ss) if s[2] & 2 and s[5]]
    table, body, p = [], b"", 0x4C + 8 * len(ss)
    for i, (name, ty, fl, _, off, size, *_) in enumerate(ss):
        if i not in keep:
            table.append((0, 0))
        elif ty == 8:
            table.append((0, size))
        else:
            pad = -p % 8
            body, p = body + bytes(pad), p + pad
            table.append((p | (1 if fl & 4 else 0), size))
            body, p = body + d[off:off + size], p + size
    rows = {}                                                    # {target module: [(section, offset, type, target section, addend)]}
    for name, ty, _, _, off, size, link, info, _ in ss:
        if ty == 4 and info in keep:
            sym = ss[link]
            for i in range(size // 12):
                r_off, r_info, add = struct.unpack_from(">IIi", d, off + 12 * i)
                n, v, _, _, _, shndx = struct.unpack_from(">IIIBBH", d, sym[4] + 16 * (r_info >> 8))
                nm = d[ss[sym[6]][4] + n:d.index(b"\0", ss[sym[6]][4] + n)].decode()
                if shndx:
                    rows.setdefault(module, []).append((info, r_off, r_info & 255, shndx, v + add))
                else:
                    mid = next(m for m, t in outside.items() if nm in t)
                    t = outside[mid][nm]
                    rows.setdefault(mid, []).append((info, r_off, r_info & 255, 0, t + add) if mid == 0 else (info, r_off, r_info & 255, t[0], t[1] + add))
    imp, lists, at = b"", b"", p + (-p % 4)
    body += bytes(at - p)
    at += 8 * len(rows)
    for mid in sorted(rows):
        imp += struct.pack(">II", mid, at + len(lists))
        sec = None
        for s, o, t, ts, add in sorted(rows[mid]):
            if s != sec:
                lists, sec, last = lists + struct.pack(">HBBI", 0, 202, s, 0), s, 0
            while o - last > 0xFFFF:
                lists, last = lists + struct.pack(">HBBI", 0xFFFF, 201, 0, 0), last + 0xFFFF
            lists, last = lists + struct.pack(">HBBI", o - last, t, ts, add), o
        lists += struct.pack(">HBBI", 0, 203, 0, 0)
    bss = next((i for i in keep if ss[i][1] == 8), 0)
    spot = lambda n: sy.get(n, (0, 0))                                               # noqa: E731
    head = struct.pack(">12I4B5I", module, 0, 0, len(ss), 0x4C, 0, 0, 3, ss[bss][5] if bss else 0, at, p + (-p % 4), 8 * len(rows),
                       spot("_prolog")[1], spot("_epilog")[1], spot("_unresolved")[1], bss, spot("_prolog")[0], spot("_epilog")[0], spot("_unresolved")[0], 8, 8)
    head += struct.pack(">I", at)
    with open(out, "wb") as f:
        f.write(head + b"".join(struct.pack(">II", *t) for t in table) + body + imp + lists)
    return out


def game(folder):
    """{name: path} of the whole known game: wii.elf, main.dol, mod1.rel, mod2.rel"""
    os.makedirs(folder, exist_ok=True)
    p = lambda n: os.path.join(folder, n)                                           # noqa: E731
    e = elf(p("wii.elf"))
    dol(p("main.dol"), e)
    rel(p("mod1.rel"), "wiimod.c", 1, e)
    rel(p("mod2.rel"), "wiimod2.c", 2, e, [(1, p("mod1.rel.o"))])
    return {n: p(n) for n in ("wii.elf", "main.dol", "mod1.rel", "mod2.rel")}


if __name__ == "__main__":
    print(game(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "wii")))
