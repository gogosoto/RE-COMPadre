"""Wii and GameCube game files: the main file (.dol), code modules (.rel), or a folder of them, laid out as one program.

The console loads a module to a place it chooses while the game runs, and then fills in the addresses the module
recorded as "to be filled in". We do the same once, on paper, and write the result as an ELF view into the user's own
folder. The engine and our own reader both read that view. Disc images are encrypted and are never read."""
import hashlib
import json
import os
import struct

from .pe import sha256
from .util import Fail, atomic, clean

LOW, HIGH = 0x80000000, 0x94000000                               # where console programs live in memory
MOST = 256 << 20                                                 # one game's code; larger is refused
DISC = (".iso", ".wbfs", ".rvz", ".gcm", ".gcz", ".wia", ".ciso", ".nkit", ".wad")
NO_DISC = ("is a disc image. Disc images are encrypted, and RE-COMPadre does not decrypt. Extract the game's files from your own disc with Dolphin "
           "(Properties, Filesystem, Extract Entire Disc), then open the folder, or its sys/main.dol")


class Sec:
    __slots__ = ("name", "addr", "size", "data", "exec")

    def __init__(self, name, addr, size, data, exec):
        self.name, self.addr, self.size, self.data, self.exec = name, addr, size, data, exec


def looks_like_dol(h, size):
    """does this header describe a main game file? It has no signature, so every field is checked"""
    if len(h) < 0x100 or size < 0x100:
        return False
    off, addr, sz = (struct.unpack_from(">18I", h, o) for o in (0, 0x48, 0x90))
    entry = struct.unpack_from(">I", h, 0xE0)[0]
    used = [(a, s) for o, a, s in zip(off, addr, sz) if s]
    if not used or not sz[0] or any(s and (o < 0x100 or o + s > size or not LOW <= a < HIGH or a & 3) for o, a, s in zip(off, addr, sz)):
        return False
    return any(a <= entry < a + s for a, s in zip(addr[:7], sz[:7]))


def looks_like_rel(h, size):
    if len(h) < 0x40:
        return False
    n, info, _, _, ver, _, rel, imp, isz = struct.unpack_from(">9I", h, 0x0C)
    return 0 < n < 256 and ver in (1, 2, 3) and 0x40 <= info and info + 8 * n <= size and rel <= size and imp + isz <= size and isz % 8 == 0


def files(path):
    """[(name, path)] of the code files of a game: one main file first, then its modules"""
    if not os.path.isdir(path):
        return [(os.path.basename(path), path)]
    main, mods = [], []
    for dp, dn, fn in os.walk(path):
        dn[:] = sorted(d for d in dn if not os.path.islink(os.path.join(dp, d)))
        if dp[len(path):].count(os.sep) > 8:
            dn[:] = []
        for f in sorted(fn):
            p = os.path.join(dp, f)
            low = f.lower()
            if low.endswith((".dol", ".rel")) and not os.path.islink(p):
                (main if low.endswith(".dol") else mods).append((os.path.relpath(p, path).replace("\\", "/"), p))
        if len(mods) > 4096:
            raise Fail(f"{path} holds more than 4096 code modules")
    main.sort(key=lambda x: (not x[0].lower().endswith("main.dol"), len(x[0]), x[0]))
    return main[:1] + mods


def is_game(path):
    return bool(files(path)) if os.path.isdir(path) else False


def fingerprint(path):
    """one SHA-256 for a game folder: the names and bytes of its code files"""
    h = hashlib.sha256()
    for n, p in files(path):
        h.update(f"{n}\0{os.path.getsize(p)}\0".encode() + bytes.fromhex(sha256(p)))
    return h.hexdigest()


def stamp(path):
    """changes when a code file in the folder does, without reading it"""
    return hashlib.sha256("|".join(f"{n}:{os.stat(p).st_size}:{os.stat(p).st_mtime_ns}" for n, p in files(path)).encode()).hexdigest()


def _read(p):
    if os.path.getsize(p) > MOST:
        raise Fail(f"{os.path.basename(p)} is larger than {MOST >> 20} MB")
    with open(p, "rb") as f:
        return f.read()


def read_dol(name, b):
    """(sections, entry). The zero-filled range of a main file lies around some of its data sections"""
    if not looks_like_dol(b[:0x100], len(b)):
        raise Fail(f"{name} is not a main game file (.dol), or it is damaged")
    off, addr, sz = (struct.unpack_from(">18I", b, o) for o in (0, 0x48, 0x90))
    bss, bsz, entry = struct.unpack_from(">3I", b, 0xD8)
    secs = [Sec(f".text{i}" if i < 7 else f".data{i - 7}", a, s, b[o:o + s], i < 7) for i, (o, a, s) in enumerate(zip(off, addr, sz)) if s]
    secs.sort(key=lambda s: s.addr)
    for x, y in zip(secs, secs[1:]):
        if x.addr + x.size > y.addr:
            raise Fail(f"{name}: two of its sections want the same place in memory")
    if bsz and LOW <= bss < HIGH and bsz <= MOST:
        at, k = bss, 0
        for s in [x for x in secs if x.addr + x.size > bss and x.addr < bss + bsz] + [None]:
            end = s.addr if s else bss + bsz
            if end > at:
                secs.append(Sec(f".bss{k}", at, end - at, None, False))
                k += 1
            at = max(at, s.addr + s.size) if s else at
    return sorted(secs, key=lambda s: s.addr), entry


class Module:
    """one .rel file: its sections, and the references it asks the loader to fill in"""

    def __init__(self, name, b):
        self.name, self.b = name, b
        if not looks_like_rel(b[:0x4C], len(b)):
            raise Fail(f"{name} is not a code module (.rel), or it is damaged")
        self.id, _, _, n, info, _, _, self.version, bsz, rel, self.imp, self.impsize = struct.unpack_from(">12I", b, 0)
        ps, es, us, self.bss_at = b[0x30:0x34]
        self.hooks = [(k, s, struct.unpack_from(">I", b, o)[0]) for k, s, o in (("_prolog", ps, 0x34), ("_epilog", es, 0x38), ("_unresolved", us, 0x3C))]
        self.align = struct.unpack_from(">I", b, 0x40)[0] if self.version >= 2 and len(b) >= 0x48 else 8
        self.table = []                                          # (offset in the file or 0, size, executable)
        for i in range(n):
            o, s = struct.unpack_from(">II", b, info + 8 * i)
            if o & ~3 and ((o & ~3) + s > len(b) or s > MOST):
                raise Fail(f"{name}: a section lies outside the file")
            self.table.append((o & ~3, s if s <= MOST else 0, bool(o & 1)))
        self.at = {}                                             # section number: address, set when the game is laid out

    def place(self, base):
        """give every section an address from base on; returns the sections and the first free address"""
        al = self.align if self.align and self.align & (self.align - 1) == 0 and self.align <= 0x1000 else 8
        out, p = [], base
        stem = os.path.splitext(os.path.basename(self.name))[0]
        for i, (o, s, x) in enumerate(self.table):
            if not s:
                continue
            p = (p + max(al, 4) - 1) & -max(al, 4)
            self.at[i] = p
            out.append(Sec(clean(f"{stem}.{'text' if x else 'data' if o else 'bss'}{i}")[:40], p, s, self.b[o:o + s] if o else None, x))
            p += s
        return out, p

    def references(self):
        """(section, offset, type, target module, target section, addend) for every recorded reference"""
        b = self.b
        for i in range(self.impsize // 8):
            mod, o = struct.unpack_from(">II", b, self.imp + 8 * i)
            sec, at = None, 0
            while o + 8 <= len(b):
                d, t, ts, add = struct.unpack_from(">HBBI", b, o)
                o += 8
                if t == 203:
                    break
                at += d
                if t == 202:
                    sec, at = ts, 0
                elif t != 201:
                    yield sec, at, t, mod, ts, add


def _patch(buf, o, t, target, site):
    """fill one recorded reference in. False if the type is not one we know"""
    if o < 0 or o + (4 if t in (1, 2, 7, 8, 9, 10, 11, 12, 13, 26) else 2) > len(buf):
        return False
    if t in (1, 26):                                             # 26: the distance to the target
        struct.pack_into(">I", buf, o, (target - (site if t == 26 else 0)) & 0xFFFFFFFF)
    elif t in (3, 4):
        struct.pack_into(">H", buf, o, target & 0xFFFF)
    elif t == 5:
        struct.pack_into(">H", buf, o, (target >> 16) & 0xFFFF)
    elif t == 6:
        struct.pack_into(">H", buf, o, ((target + 0x8000) >> 16) & 0xFFFF)
    elif t in (2, 10):
        w = struct.unpack_from(">I", buf, o)[0]
        struct.pack_into(">I", buf, o, (w & ~0x03FFFFFC) | ((target - (site if t == 10 else 0)) & 0x03FFFFFC))
    elif t in (7, 8, 9, 11, 12, 13):
        w = struct.unpack_from(">I", buf, o)[0]
        struct.pack_into(">I", buf, o, (w & ~0xFFFC) | ((target - (site if t > 10 else 0)) & 0xFFFC))
    else:
        return False
    return True


def link(path):
    """the whole game laid out in memory: {sections, entry, names, pointers, notes, parts}"""
    low = path.lower()
    if low.endswith(DISC):
        raise Fail(f"{os.path.basename(path)} {NO_DISC}")
    fs = files(path)
    if not fs:
        raise Fail(f"{path} holds no main game file (.dol) and no code module (.rel)")
    secs, entry, names, notes, parts, mods = [], 0, {}, [], [], []
    for n, p in fs:
        b = _read(p)
        if n.lower().endswith(".dol"):
            s, entry = read_dol(n, b)
            secs += s
            parts.append((n, s[0].addr, max(x.addr + x.size for x in s)))
        else:
            mods.append(Module(n, b))
    ids = {}
    for m in sorted(mods, key=lambda m: (m.id, m.name)):
        if m.id in ids:
            notes.append(f"{clean(m.name)} has the same module number as {clean(ids[m.id].name)} and was left out")
            continue
        ids[m.id] = m
        base = ((max((x.addr + x.size for x in secs), default=LOW + 0x4000) + 0xFFFF) & ~0xFFFF)
        s, end = m.place(base)
        if end > HIGH:
            raise Fail("the modules of this game do not fit into the console's memory")
        secs += s
        parts.append((m.name, base, end))
        stem = os.path.splitext(os.path.basename(m.name))[0]
        for k, sec, off in m.hooks:
            if sec in m.at and off < m.table[sec][1]:            # a damaged file can point far outside its own section
                names[m.at[sec] + off] = clean(f"{stem}{k}")
                entry = entry or (m.at[sec] + off if k == "_prolog" else 0)
    by_addr = {x.addr: x for x in secs}
    pointers, absent, odd, done = [], {}, 0, 0
    for m in ids.values():
        bufs = {i: bytearray(by_addr[a].data) for i, a in m.at.items() if by_addr[a].data is not None}
        for sec, at, t, mod, ts, add in m.references():
            if sec not in bufs:
                odd += 1
                continue
            if mod == 0:
                target = add
            elif mod in ids and ts in ids[mod].at:
                target = ids[mod].at[ts] + add
            else:
                absent[mod] = absent.get(mod, 0) + 1
                continue
            site = m.at[sec] + at
            if not _patch(bufs[sec], at, t, target, site):
                odd += 1
                continue
            done += 1
            if t == 1:
                pointers.append((site, target & 0xFFFFFFFF))
        for i, buf in bufs.items():
            by_addr[m.at[i]].data = bytes(buf)
    for mod, n in sorted(absent.items()):
        notes.append(f"{n:,} reference(s) lead to module {mod}, which is not here. They are left as they are in the file")
    if odd:
        notes.append(f"{odd:,} recorded reference(s) are of a kind this reader does not know and were left alone")
    if mods:
        notes.append(f"{len(ids)} module(s) were given addresses of our own choosing, because the console places them while the game runs. {done:,} recorded references were filled in")
    return {"sections": sorted(secs, key=lambda s: s.addr), "entry": entry, "names": names, "pointers": pointers, "notes": notes, "parts": parts, "exact": bool(mods) and not any(n.lower().endswith(".dol") for n, _ in fs)}


def write_elf(g, order=">", machine=20):
    """the laid-out game as a 32-bit ELF (machine 20 is PowerPC, 8 is MIPS): one loadable piece per section, and our few names as symbols"""
    secs = g["sections"]
    strs, shs = b"\0", b"\0.symtab\0.strtab\0.shstrtab\0"
    body, at, ph, sh = b"", 52 + 32 * len(secs), b"", [struct.pack(order + "10I", *[0] * 10)]
    for s in secs:
        d = s.data or b""
        fl = 5 if s.exec else 6
        ph += struct.pack(order + "8I", 1, at + len(body), s.addr, s.addr, len(d), s.size, fl, 4)
        sh.append(struct.pack(order + "10I", len(shs), 1 if s.data is not None else 8, 2 | (4 if s.exec else 1), s.addr, at + len(body), s.size, 0, 0, 4, 0))
        shs += s.name.encode("ascii", "replace") + b"\0"
        body += d + bytes(-len(d) % 4)
    sym = bytes(16)
    for a, n in sorted(g["names"].items()):
        i = next((k for k, s in enumerate(secs, 1) if s.addr <= a < s.addr + s.size), 0)
        sym += struct.pack(order + "IIIBBH", len(strs), a, 0, 0x12 if i and secs[i - 1].exec else 0x11, 0, i)
        strs += n.encode("ascii", "replace") + b"\0"
    o = at + len(body)
    sh.append(struct.pack(order + "10I", 1, 2, 0, 0, o, len(sym), len(secs) + 2, 1, 4, 16))
    sh.append(struct.pack(order + "10I", 9, 3, 0, 0, o + len(sym), len(strs), 0, 0, 1, 0))
    sh.append(struct.pack(order + "10I", 17, 3, 0, 0, o + len(sym) + len(strs), len(shs), 0, 0, 1, 0))
    tail = sym + strs + shs
    tail += bytes(-len(tail) % 4)
    head = b"\x7fELF\x01" + (b"\x02" if order == ">" else b"\x01") + b"\x01" + bytes(9) + struct.pack(order + "HHIIIIIHHHHHH", 2, machine, 1, g["entry"], 52, o + len(tail), 0, 52, 32, len(secs), 40, len(sh), len(sh) - 1)
    return head + ph + body + tail + b"".join(sh)


def view(path, work, make=None, **elf):
    """(path of the ELF view, what is known beside it). Built once per exact set of files"""
    p, m = os.path.join(work, "view.elf"), os.path.join(work, "view.json")
    try:
        with open(m, encoding="utf-8") as f:
            j = json.load(f)
        if os.path.getsize(p) == j["size"]:
            return p, j
    except (OSError, ValueError, KeyError):
        pass
    g = (make or link)(path)
    b = write_elf(g, **elf)
    j = {"size": len(b), "sha256": hashlib.sha256(b).hexdigest(), "notes": g["notes"], "parts": g["parts"], "pointers": g["pointers"], "exact": g["exact"], **g.get("more", {})}
    atomic(p, b)
    atomic(m, json.dumps(j))
    return p, j
