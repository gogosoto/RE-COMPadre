"""Reads 64-bit Linux programs and libraries (ELF, x86-64). Same questions and answers as pe.Image."""
import os
import struct

from .pe import EXEC, WRITABLE, Image as Base, Section
from .util import Fail, clean

RELRO = (".data.rel.ro", ".init_array", ".fini_array", ".ctors", ".dtors")        # read-only once the program has started


class Image(Base):
    kind = "Linux"
    survives = frozenset(("rbx", "rbp", "r12", "r13", "r14", "r15"))
    vector_saved = frozenset()

    def _headers(self):
        d = self.d
        if d[:4] != b"\x7fELF":
            raise Fail(f"{self.name} is not a Linux program")
        if d[4] != 2 or d[5] != 1 or struct.unpack_from("<H", d, 18)[0] != 62:
            raise Fail(f"{self.name}: only 64-bit x86 Linux programs get the full treatment. For this one use: recompadre z decompile {self.name} NAME --text")
        etype = struct.unpack_from("<H", d, 16)[0]
        if etype not in (2, 3):
            raise Fail(f"{self.name} is an object file or a core dump, not a finished program or library")
        entry, ph, sh = struct.unpack_from("<QQQ", d, 24)
        pes, pn, ses, sn, sx = struct.unpack_from("<HHHHH", d, 54)
        load = []
        self.dyn = None
        for i in range(pn):
            t, fl, off, va, _, fs, ms, _ = struct.unpack_from("<IIQQQQQQ", d, ph + pes * i)
            if t == 1:
                load.append((va, ms, off, min(fs, max(0, len(d) - off)), fl))
            elif t == 2:
                self.dyn = (off, fs)
        if not load:
            raise Fail(f"{self.name} has nothing to load")
        self.base = min(x[0] for x in load) & ~0xFFF
        self.size = max(x[0] + x[1] for x in load) - self.base
        if self.size > 0xFFFFFFFF:
            raise Fail(f"{self.name} spans more than 4 GB")
        self.entry = entry - self.base if entry else 0
        self.sections = []
        raw = [struct.unpack_from("<IIQQQQIIQQ", d, sh + ses * i) for i in range(sn)] if sh and sh + ses * sn <= len(d) else []
        names = raw[sx][4] if sx < len(raw) else 0
        self.shdr = []
        for n, ty, fl, va, off, sz, link, info, al, es in raw:
            e = d.find(b"\0", names + n, names + n + 200)
            nm = clean(d[names + n:e].decode("latin1")) if names and e > 0 else ""
            self.shdr.append((nm, ty, va, off, sz, link, es))
            if fl & 2 and sz and not (ty == 8 and fl & 0x400):                      # allocated; not the TLS template's zero part
                ro = nm.startswith(RELRO) or nm == ".got"             # filled in by the loader before the program runs
                self.sections.append(Section(nm, va - self.base, sz, off, 0 if ty == 8 else min(sz, max(0, len(d) - off)),
                                             (EXEC if fl & 4 else 0) | (WRITABLE if fl & 1 and not ro else 0)))
        if not self.sections:                                                       # section table removed: use the segments
            self.sections = [Section(f"segment{i}", va - self.base, ms, off, fs, (EXEC if fl & 1 else 0) | (WRITABLE if fl & 2 else 0))
                             for i, (va, ms, off, fs, fl) in enumerate(load)]
        self.sections.sort(key=lambda s: s.rva)
        self._syms = self._rela = None

    # ---------------------------------------------------------------- symbols and relocations
    def _tables(self):
        """[(symbols offset, count, strings offset)]"""
        t = []
        for nm, ty, va, off, sz, link, es in self.shdr:
            if ty in (2, 11) and link < len(self.shdr):
                t.append((off, sz // 24, self.shdr[link][3], ty == 11))
        if not any(x[3] for x in t) and self.dyn:
            v = self._dynamic()
            if 6 in v and 5 in v:
                a, s = self.off(v[6] - self.base), self.off(v[5] - self.base)
                if a and s:
                    t.append((a, max(0, s - a) // 24 if s > a else 0, s, True))
        return t

    def _dynamic(self):
        v = {}
        off, sz = self.dyn
        for i in range(min(sz, len(self.d) - off) // 16):
            t, x = struct.unpack_from("<QQ", self.d, off + 16 * i)
            if not t:
                break
            v.setdefault(t, x)
        return v

    def symbols(self):
        """[(name, RVA or None, size, type, dynamic index or None)]"""
        if self._syms is None:
            self._syms = []
            for off, n, st, dyn in self._tables():
                for i in range(min(n, (len(self.d) - off) // 24)):
                    nm, info, _, shn, val, sz = struct.unpack_from("<IBBHQQ", self.d, off + 24 * i)
                    e = self.d.find(b"\0", st + nm, st + nm + 4096)
                    self._syms.append((clean(self.d[st + nm:e].decode("latin1")) if nm and e > 0 else "", val - self.base if shn and shn < 0xFF00 and val >= self.base else None,
                                       sz, info & 15, i if dyn else None))
        return self._syms

    def relocations(self):
        """[(site RVA, type, symbol index, addend)]"""
        if self._rela is None:
            self._rela = []
            seen = set()
            v = self._dynamic() if self.dyn else {}
            for tab, size in ((7, 8), (23, 2)):
                if tab in v and size in v:
                    o = self.off(v[tab] - self.base)
                    for i in range(min(v[size], len(self.d) - o) // 24 if o is not None else 0):
                        at, info, add = struct.unpack_from("<QQq", self.d, o + 24 * i)
                        if at not in seen:
                            seen.add(at)
                            self._rela.append((at - self.base, info & 0xFFFFFFFF, info >> 32, add))
            if 36 in v and 35 in v:                                                 # RELR: packed relative relocations
                o, at = self.off(v[36] - self.base), 0
                for i in range(v[35] // 8 if o is not None else 0):
                    x = struct.unpack_from("<Q", self.d, o + 8 * i)[0]
                    hits = [x] if not x & 1 else [at + 8 * k for k in range(63) if x >> (k + 1) & 1]
                    at = x + 8 if not x & 1 else at + 63 * 8
                    for h in hits:
                        b = self.read(h - self.base, 8)
                        if b and len(b) == 8:
                            self._rela.append((h - self.base, 8, 0, struct.unpack("<q", b)[0]))
        return self._rela

    def _dynsym(self):
        return {i: (n, r) for n, r, _, _, i in self.symbols() if i is not None}

    def imports(self):
        try:
            sy = self._dynsym()
            res = {}
            for at, ty, s, add in self.relocations():
                if ty in (6, 7) or ty == 1 and not add:                             # GLOB_DAT, JUMP_SLOT, a pointer to an outside symbol
                    n, r = sy.get(s, ("", None))
                    if n and r is None:
                        res[at] = ("shared", n)
            return res
        except (struct.error, TypeError):
            return {}

    def exports(self):
        try:
            res = {}
            for n, r, sz, ty, _ in self.symbols():
                if n and r is not None and ty in (0, 1, 2, 10) and not n.startswith(("$", ".L")) and 0 <= r < self.size and self.sec(r):
                    res.setdefault(r, n)
            return res
        except struct.error:
            return {}

    def pointers(self):
        try:
            sy = self._dynsym()
            for at, ty, s, add in self.relocations():
                t = None
                if ty in (8, 37):                                                   # RELATIVE, IRELATIVE
                    t = add - self.base
                elif ty in (1, 6, 7):
                    r = sy.get(s, ("", None))[1]
                    t = r + (add if ty == 1 else 0) if r is not None else None
                if t is not None and 0 <= t < self.size and self.sec(at):
                    yield at, t
        except struct.error:
            return

    # ---------------------------------------------------------------- functions
    def unwind(self):
        out = {}
        try:
            for b, e in self._frames():
                s = self.sec(b)
                if s and s.exec and not s.name.startswith(".plt") and b < e <= s.end:
                    out[b] = max(e, out.get(b, 0))
        except (struct.error, IndexError):
            pass
        starts = sorted(out)
        import bisect
        for n, r, sz, ty, _ in self.symbols():
            if ty in (2, 10) and r is not None and sz and self.is_code(r) and r not in out:
                i = bisect.bisect_right(starts, r) - 1
                if i < 0 or r >= out[starts[i]]:
                    out[r] = r + sz
        res, prev = [], 0
        for b in sorted(out):
            if b >= prev:
                res.append((b, out[b], b))
                prev = out[b]
        return res

    def _frames(self):
        s = next((x for x in self.sections if x.name == ".eh_frame"), None)
        if not s:
            return
        d, o, end = self.d, s.raw, s.raw + s.rawsize
        enc = {}
        while o + 4 <= end:
            n = struct.unpack_from("<I", d, o)[0]
            if n == 0:
                o += 4
                continue
            if n == 0xFFFFFFFF:
                return
            q = o + 4
            cid = struct.unpack_from("<I", d, q)[0]
            if cid == 0:
                enc[o] = self._cie(q + 4, o + 4 + n)
            else:
                f = enc.get(q - cid)
                if f is not None:
                    a = q + 4
                    fmt = {0: "Q", 2: "H", 3: "I", 4: "Q", 10: "h", 11: "i", 12: "q"}.get(f & 15)
                    if fmt:
                        w = struct.calcsize(fmt)
                        b, z = struct.unpack_from("<" + fmt + fmt.upper(), d, a)
                        if f & 0x70 == 0x10:
                            b += s.rva + self.base + a - s.raw
                        if z and w:
                            yield b - self.base, b - self.base + z
            o += 4 + n

    def _cie(self, o, end):
        """how addresses are written in the entries that use this header"""
        d = self.d
        ver = d[o]
        e = d.find(b"\0", o + 1, end)
        aug = d[o + 1:e]
        p = e + 1

        def leb():
            nonlocal p
            v = k = 0
            while True:
                b = d[p]
                p += 1
                v |= (b & 127) << k
                k += 7
                if not b & 128:
                    return v
        if ver == 4:
            p += 2
        leb(), leb()
        leb() if ver > 1 else None
        if ver == 1:
            p += 1
        if not aug.startswith(b"z"):
            return 0
        leb()
        for ch in aug[1:].decode("latin1"):
            if ch == "R":
                return d[p]
            if ch == "L":
                p += 1
            elif ch == "P":
                f = d[p]
                p += 1 + {0: 8, 2: 2, 3: 4, 4: 8, 10: 2, 11: 4, 12: 8}.get(f & 15, 4)
        return 0


def open_image(path):
    """the right reader for a file"""
    h = m = b""
    try:
        if not os.path.isdir(path):                              # a game folder. Opening a folder fails in a different way on each system
            with open(path, "rb") as f:
                h = f.read(8)
                m = h[:4]
    except OSError as e:
        raise Fail(f"cannot open {path}: {e}")
    if m == b"\x7fELF" and h[4:6] == b"\x02\x01":
        return Image(path)
    if m[:2] == b"MZ":
        return Base(path)
    from . import ppc, psx
    return (psx if h == b"PS-X EXE" else ppc).open_image(path)
    raise Fail(f"{os.path.basename(path)} is not a 64-bit Windows or Linux program, so it does not get the full treatment yet. Try zword alone: recompadre z inspect {path}")
