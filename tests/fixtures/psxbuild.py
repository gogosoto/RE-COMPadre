"""Builds the known PlayStation 1 program: an ELF, and a main program (PS-X EXE) made from it.

The PS-X EXE writer here is test code, written from the public description of the format, apart from the reader in src/."""
import os
import struct
import subprocess
import sys

from wiibuild import HERE, ZIG, sections, symbols  # noqa: F401

CC = [*ZIG, "cc", "-target", "mipsel-freestanding-eabi", "-mcpu=mips1", "-msoft-float", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic",
      "-fno-asynchronous-unwind-tables", "-w", "-c"]
BASE = 0x80010000


def elf(out):
    """a linked program. The linker keeps its own records of every reference (--emit-relocs): the referee reads those"""
    objs = []
    for s in ("psx.s", "psx.c"):
        objs.append(f"{out}.{len(objs)}.o")
        subprocess.run([*CC, "-o", objs[-1], os.path.join(HERE, s)], check=True)
    subprocess.run([*ZIG, "ld.lld", "--emit-relocs", "-T", os.path.join(HERE, "psx.ld"), "-e", "_start", "-o", out, *objs], check=True)
    return out


def exe(out, src):
    """a main program from a linked ELF: an 0x800-byte header, then everything from the load address on as one block"""
    d = open(src, "rb").read()
    load = [(va, d[off:off + size]) for _, ty, fl, va, off, size, *_ in sections(d, "<") if fl & 2 and size and ty != 8]
    body = bytearray(max(a + len(b) for a, b in load) - BASE)
    for a, b in load:
        body[a - BASE:a - BASE + len(b)] = b
    body += bytes(-len(body) % 0x800)
    h = bytearray(0x800)
    h[:8] = b"PS-X EXE"
    struct.pack_into("<4I", h, 0x10, struct.unpack_from("<I", d, 24)[0], 0, BASE, len(body))
    struct.pack_into("<I", h, 0x30, 0x801FFFF0)
    with open(out, "wb") as f:
        f.write(h + body)
    return out


def game(folder):
    """{name: path} of the known game: psx.elf and SLUS_000.01"""
    os.makedirs(folder, exist_ok=True)
    p = lambda n: os.path.join(folder, n)                                           # noqa: E731
    e = elf(p("psx.elf"))
    exe(p("SLUS_000.01"), e)
    return {n: p(n) for n in ("psx.elf", "SLUS_000.01")}


if __name__ == "__main__":
    print(game(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "psx")))
