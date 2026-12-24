"""Reads 64-bit Windows programs (PE32+, x86-64). Read only; treats every field as untrusted input."""
import hashlib
import mmap
import os
import re
import struct

from .util import Fail, clean

EXEC, WRITABLE = 0x20000000, 0x80000000


class Section:
    __slots__ = ("name", "rva", "vsize", "raw", "rawsize", "exec", "write")

    def __init__(self, name, rva, vsize, raw, rawsize, flags):
        self.name, self.rva, self.vsize, self.raw, self.rawsize = name, rva, vsize, raw, rawsize
        self.exec, self.write = bool(flags & EXEC), bool(flags & WRITABLE)

    @property
    def end(self):
        return self.rva + max(self.vsize, self.rawsize)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    return h.hexdigest()


class Image:
    kind, arch = "Windows", "x86"
    found = "unwind table"                                       # how function starts are known
    survives = frozenset(("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"))    # registers a call must leave alone
    vector_saved = frozenset(range(6, 16))
    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        try:
            with open(path, "rb") as f:
                self.d = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError) as e:
            raise Fail(f"cannot open {path}: {e}")
        try:
            self._headers()
        except (struct.error, IndexError, UnicodeError):
            raise Fail(f"{self.name}: the program headers are damaged")

    def _headers(self):
        d = self.d
        if d[:2] != b"MZ":
            raise Fail(f"{self.name} is not a Windows program (no MZ header)")
        e = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e:e + 4] != b"PE\0\0":
            raise Fail(f"{self.name} is not a Windows program (no PE header)")
        machine, n = struct.unpack_from("<HH", d, e + 4)
        opt = e + 24
        if machine != 0x8664 or struct.unpack_from("<H", d, opt)[0] != 0x20B:
            raise Fail(f"{self.name} is not a 64-bit x86 Windows program (machine {machine:#x}). Only x86-64 PE files are supported.")
        so = opt + struct.unpack_from("<H", d, e + 20)[0]
        self.entry = struct.unpack_from("<I", d, opt + 16)[0]
        self.base = struct.unpack_from("<Q", d, opt + 24)[0]
        self.size = struct.unpack_from("<I", d, opt + 56)[0]
        nd = min(struct.unpack_from("<I", d, opt + 108)[0], 16)
        self.dirs = [struct.unpack_from("<II", d, opt + 112 + 8 * i) for i in range(nd)] + [(0, 0)] * (16 - nd)
        self.sections = []
        for i in range(n):
            o = so + 40 * i
            vs, va, rs, ro = struct.unpack_from("<IIII", d, o + 8)
            if ro >= len(d):
                rs = 0
            rs = min(rs, len(d) - ro) if rs else 0
            self.sections.append(Section(clean(d[o:o + 8].rstrip(b"\0").decode("latin1")), va, vs, ro, rs,
                                         struct.unpack_from("<I", d, o + 36)[0]))
        self.sections.sort(key=lambda s: s.rva)

    def sec(self, r):
        for s in self.sections:
            if s.rva <= r < s.end:
                return s
        return None

    def is_code(self, r):
        s = self.sec(r)
        return bool(s and s.exec)

    def off(self, r):
        s = self.sec(r)
        if s and r - s.rva < s.rawsize:
            return r - s.rva + s.raw
        return None

    def read(self, r, n):
        """bytes stored in the file at RVA r (shorter at the end of a section), or None"""
        s = self.sec(r)
        if not s or r - s.rva >= s.rawsize:
            return None
        o = r - s.rva + s.raw
        return self.d[o:o + min(n, s.rva + s.rawsize - r)]

    def where(self, r):
        s = self.sec(r)
        if not s:
            return "outside every section"
        return s.name + ("" if self.off(r) is not None else " (zero-filled at load: no bytes in the file)")

    def u(self, fmt, r):
        n = struct.calcsize("<" + fmt)
        b = self.read(r, n)
        if b is None or len(b) < n:
            raise Fail(f"{self.name}: a table points outside the file at {r:X}")
        return struct.unpack("<" + fmt, b)

    def cstr(self, r, limit=4096):
        o = self.off(r)
        if o is None:
            return "?"
        e = self.d.find(b"\0", o, o + limit)
        return clean(self.d[o:e if e >= 0 else o + limit].decode("latin1"))

    # ---------------------------------------------------------------- tables
    def imports(self):
        """{import slot RVA: (library, name)}"""
        res = {}

        def walk(lib, look, iat):
            for i in range(65536):
                v = self.u("Q", look + 8 * i)[0]
                if not v:
                    return
                res[iat + 8 * i] = (lib, f"ordinal {v & 0xFFFF}" if v >> 63 else self.cstr((v & 0x7FFFFFFF) + 2))
        try:
            r = self.dirs[1][0]
            for _ in range(4096 if r else 0):
                a, _, _, n, iat = self.u("IIIII", r)
                if not n:
                    break
                walk(self.cstr(n), a or iat, iat)
                r += 20
            r = self.dirs[13][0]
            for _ in range(4096 if r else 0):
                at, n, _, iat, nt, _, _, _ = self.u("IIIIIIII", r)
                if not n:
                    break
                if at & 1:
                    walk(self.cstr(n) + " (delay-load)", nt, iat)
                r += 32
        except Fail:
            pass            # keep what was readable; status reports the count
        return res

    def exports(self):
        """{RVA: name}, without forwarders"""
        r, sz = self.dirs[0]
        res = {}
        if not r:
            return res
        try:
            nn, fa, na, oa = self.u("IIII", r + 24)
            for i in range(min(nn, 1 << 20)):
                k = self.u("H", oa + 2 * i)[0]
                t = self.u("I", fa + 4 * k)[0]
                if not r <= t < r + sz:
                    res.setdefault(t, self.cstr(self.u("I", na + 4 * i)[0]))
        except Fail:
            pass
        return res

    def pointers(self):
        """(site RVA, target RVA) for every absolute pointer the loader relocates"""
        r, sz = self.dirs[5]
        o = self.off(r) if r else None
        if o is None:
            return
        end = min(o + sz, len(self.d))
        while o + 8 <= end:
            page, bs = struct.unpack_from("<II", self.d, o)
            if bs < 8:
                return
            blk = self.d[o + 8:min(o + bs, end)]
            for (x,) in struct.iter_unpack("<H", blk[:len(blk) & ~1]):
                if x >> 12 == 10:
                    site = page + (x & 0xFFF)
                    b = self.read(site, 8)
                    if b and len(b) == 8:
                        t = struct.unpack("<Q", b)[0] - self.base
                        if 0 <= t < self.size:
                            yield site, t
            o += bs

    def unwind(self):
        """[(start, end, primary start)] from the unwind table, following chained (split) functions"""
        r, sz = self.dirs[3]
        o = self.off(r) if r else None
        if o is None:
            return []
        n = min(sz, len(self.d) - o) // 12
        ents = sorted({(b, e, u) for b, e, u in struct.iter_unpack("<III", self.d[o:o + n * 12]) if b < e <= self.size})
        out = []
        last = -1
        for b, e, u in ents:
            if b == last:
                continue
            last = b
            pb, uu = b, u
            for _ in range(32):
                h = self.read(uu & ~1, 4)
                if not h or len(h) < 4 or not (h[0] >> 3) & 4:
                    break
                q = self.read((uu & ~1) + 4 + 2 * ((h[2] + 1) & ~1), 12)
                if not q or len(q) < 12:
                    break
                pb, _, uu = struct.unpack("<III", q)
            out.append((b, e, pb))
        known = {b for b, _, _ in out}
        return [(b, e, p if p in known else b) for b, e, p in out]

    def text_at(self, r, maxlen=90):
        import json
        b = self.read(r, 400)
        if not b:
            return None
        m = re.match(rb"[\x20-\x7e\t\n\r]{4,}", b)
        if m and m.end() < len(b) and b[m.end()] == 0:
            return json.dumps(m[0].decode())[:maxlen]
        m = re.match(rb"(?:[\x20-\x7e]\0){4,}", b)
        if m:
            return "L" + json.dumps(m[0].decode("utf-16le"))[:maxlen]
        return None
