"""PlayStation 1 main programs (the PS-X EXE that SYSTEM.CNF names), and our own reader for their code (MIPS I, little-endian).

The file is one block of bytes that holds data and code together, and its header does not say where the code is.
So we work that out by following the code from the start of the game, and write the result as an ELF view into the
user's own folder: data, code, data, and then the console's memory after the file. The engine and our own reader both
read that view. Disc images are never read, and nothing is run."""
import os
import struct
import sys
from array import array

import capstone

from . import dol, ppc
from .index import CALL, JCC, JMP, LEA, READ, WRITE, VIA
from .pe import sha256
from .util import Fail

LOW, HIGH = 0x80000000, 0x80200000                               # the console's 2 MB of memory
M = 0xFFFFFFFF
INDEX = 1 << 32                                                  # marks "this address plus an index we do not know"
LOAD = {32: 1, 33: 2, 34: 3, 35: 3, 36: 1, 37: 2, 38: 3, 50: 3}  # opcode: width code
STORE = {40: 1, 41: 2, 42: 3, 43: 3, 46: 3, 58: 3}
SPECIAL = {0, 2, 3, 4, 6, 7, 8, 9, 12, 13, 16, 17, 18, 19, 24, 25, 26, 27, 32, 33, 34, 35, 36, 37, 38, 39, 42, 43,
           48, 49, 50, 51, 52, 53, 54}                           # 48-54 are traps of later MIPS chips. Real games carry them where "this cannot happen" (a division check): the console stops there either way
NO_RESULT = {8, 12, 13, 17, 19, 24, 25, 26, 27, 48, 49, 50, 51, 52, 53, 54}   # jr, syscall, break, traps, and the ones that write only HI and LO
VOLATILE = (*range(1, 16), 24, 25, 26, 27, 31)                   # a call may change these
MOST = 50_000                                                    # functions. A real game has a few thousand; the second engine is asked about each one
WORK = 48                                                        # instructions looked at per word of the file while trying gaps; a file built to waste time stops here
NO_DISC = ("is a disc image, and RE-COMPadre does not read disc images. Copy the game's files from your own disc, "
           "then open the program that SYSTEM.CNF names (for example SLUS_012.34)")


def valid(x):
    """is x an instruction a PlayStation 1 has? (It has no decimal-number unit and none of the later MIPS instructions)"""
    op = x >> 26
    if op == 0:
        return x & 63 in SPECIAL
    if op == 1:
        return (x >> 16) & 31 in (0, 1, 16, 17)
    if op in (6, 7):
        return not (x >> 16) & 31
    if op == 16:
        return (x >> 21) & 31 in (0, 4) or (x >> 21) & 31 == 16 and x & 63 in (1, 2, 6, 8, 16)
    if op == 18:
        return bool(x >> 25 & 1) or (x >> 21) & 31 in (0, 2, 4, 6)
    return 2 <= op <= 15 or op in LOAD or op in STORE


def _target(x, a):
    """where the instruction x at address a can send control: (target, is a call, is conditional), or None"""
    op = x >> 26
    if op in (2, 3):
        return ((a + 4) & 0xF0000000) | (x & 0x03FFFFFF) << 2, op == 3, False
    rs, rt = (x >> 21) & 31, (x >> 16) & 31
    if op in (4, 5, 6, 7) or op == 1 and rt in (0, 1, 16, 17):
        t = (a + 4 + ((((x & 0xFFFF) ^ 0x8000) - 0x8000) << 2)) & M
        return t, op == 1 and rt >= 16, not (op == 4 and rs == rt or op == 1 and rt & 1 and not rs)
    return None


def _ends(x):
    """does control never go on past this instruction and the one after it? (jump, return, jump through a register)"""
    t = _target(x, 0)
    return x >> 26 == 0 and x & 63 == 8 or bool(t) and not t[1] and not t[2]


def _moves(x):
    """does x send control somewhere, so that the instruction after it runs first? (every jump, branch and call)"""
    return bool(_target(x, 0)) or x >> 26 == 0 and x & 63 in (8, 9)


def _calls(x):
    t = _target(x, 0)
    return bool(t and t[1]) or x >> 26 == 0 and x & 63 == 9


def _dest(x):
    """the register x writes, or 0"""
    op = x >> 26
    if op == 0:
        return 0 if x & 63 in NO_RESULT else (x >> 11) & 31
    if 8 <= op <= 15 or op in LOAD and op != 50 or op in (16, 18) and not x >> 25 & 1 and (x >> 21) & 31 in (0, 2):
        return (x >> 16) & 31
    return 31 if _calls(x) else 0


# ---------------------------------------------------------------------------- the file and its view
def read_exe(name, b):
    """(address, bytes, entry, gp from the header or 0)"""
    if len(b) < 0x800 or b[:8] != b"PS-X EXE":
        raise Fail(f"{name} is not a PlayStation 1 main program (PS-X EXE), or it is damaged")
    pc, gp, addr, size = struct.unpack_from("<4I", b, 0x10)
    if not size or size & 3 or addr & 3 or not LOW <= addr < HIGH or addr + size > HIGH:
        raise Fail(f"{name}: its header says it loads outside the console's memory")
    if len(b) - 0x800 < size:
        raise Fail(f"{name} is cut off: its header promises {size:,} bytes of program, the file holds {max(0, len(b) - 0x800):,}")
    if pc & 3 or not addr <= pc < addr + size:
        raise Fail(f"{name}: its start address is not inside the program")
    return addr, b[0x800:0x800 + size], pc, gp


def code_range(w, base, entry):
    """(first, end, [(first, end) of stretches inside that no code path reaches]) as word numbers: where the code lies in a block that mixes it with data.
    Code is what control reaches from the start of the game. Between two reached pieces, what follows a function's end is tried as
    a function too, and kept only if every path from it stays inside real instructions."""
    n, seen, left = len(w), bytearray(len(w)), [WORK * len(w) + 4096]

    def follow(seed, strict):
        got, todo = set(), [seed]
        while todo:
            i = todo.pop()
            while 0 <= i < n and not seen[i] and i not in got:
                x = w[i]
                left[0] -= strict
                if strict and left[0] < 0:
                    return None
                if not valid(x):
                    if strict:
                        return None
                    break
                got.add(i)
                if not _moves(x):
                    i += 1
                    continue
                if i + 1 >= n or not valid(w[i + 1]) or _moves(w[i + 1]):       # the instruction after a jump runs too
                    if strict:
                        return None
                    break
                got.add(i + 1)
                t = _target(x, base + 4 * i)
                if t:
                    ti = (t[0] - base) >> 2
                    if t[0] & 3 or not base <= t[0] < base + 4 * n:
                        if strict:
                            return None
                    else:
                        todo.append(ti)
                if _ends(x):
                    break
                i += 2
            else:
                if strict and not 0 <= i < n:
                    return None
        return got

    def keep(got):
        for i in got:
            seen[i] = 1
    keep(follow((entry - base) >> 2, False) or ())
    if not any(seen):
        raise Fail("the start of this program does not decode as PlayStation 1 code")
    refused = set()
    for _ in range(64):                                          # each round can only grow the range; real programs settle in two or three
        lo, hi, grew = seen.index(1), n - seen[::-1].index(1), False
        i = lo
        while i < hi:
            if seen[i] or not w[i] or i in refused:
                i += 1
                continue
            got = follow(i, True)
            if got:
                keep(got)
                grew = True
            else:
                refused.add(i)
                while i < hi and not seen[i]:                    # the rest of this gap is not code we can vouch for
                    i += 1
        if not grew:
            break
    lo, hi = seen.index(1), n - seen[::-1].index(1)
    holes, i = [], lo
    while i < hi:
        if seen[i] or not w[i]:
            i += 1
            continue
        j = i
        while j < hi and not seen[j]:
            j += 1
        holes.append((i, j))
        i = j
    return lo, hi, holes


def link(path):
    """the program laid out in memory, in the shape dol.write_elf takes"""
    if os.path.getsize(path) > 0x800 + HIGH - LOW:
        raise Fail(f"{os.path.basename(path)} is larger than the console's memory")
    with open(path, "rb") as f:
        b = f.read()
    name = os.path.basename(path)
    addr, body, entry, gp = read_exe(name, b)
    w = array("I", body)
    if sys.byteorder == "big":
        w.byteswap()
    lo, hi, holes = code_range(w, addr, entry)
    lo, hi, holes = addr + 4 * lo, addr + 4 * hi, [(addr + 4 * a, addr + 4 * b) for a, b in holes]
    end = addr + len(body)
    secs = [dol.Sec(n, a, e - a, body[a - addr:e - addr], x) for n, a, e, x in ((".data0", addr, lo, False), (".text", lo, hi, True), (".data1", hi, end, False)) if e > a]
    if end < HIGH:
        secs.append(dol.Sec(".bss", end, HIGH - end, None, False))
    notes = [f"code was found from {lo:X} to {hi:X}, by following it from the start of the game. {lo - addr:,} bytes before it and {end - hi:,} after it are read as data. "
             "Code outside that range, reached only through pointers, is not found",
             f"memory from {end:X} to {HIGH:X} is not in the file. The game clears and uses it, so references to it are listed",
             "code the game loads later from other files is not part of this program"]
    if holes:
        notes.append(f"{sum(b - a for a, b in holes):,} bytes inside the code range are reached by no code path and do not read as functions. They are left alone")
    return {"sections": secs, "entry": entry, "names": {entry: "start"}, "pointers": [], "notes": notes, "parts": [(name, addr, end)], "exact": False, "more": {"gp": gp, "holes": holes}}


# ---------------------------------------------------------------------------- the image
class Image(ppc.Image):
    arch = "mips"
    order, machine, what = "<", 8, "MIPS"

    def gp(self):
        """(value or None, places that set gp, places that reload a saved gp). gp reaches small data; a game sets it once, at its start"""
        if getattr(self, "_gp", None) is None:
            vals, sets, loads = set(), 0, 0
            if self.meta.get("gp"):
                vals.add(self.meta["gp"])
                sets += 1
            for s in self.sections:
                w = self.words(s) if s.exec else ()
                skip = -1
                for i, x in enumerate(w):
                    if _dest(x) != 28 or i == skip:
                        continue
                    if x >> 26 in LOAD:
                        loads += 1
                        continue
                    sets += 1
                    y = w[i + 1] if i + 1 < len(w) else 0
                    if x >> 16 == 0x3C1C and y >> 16 in (0x279C, 0x379C):                  # lui gp, then addiu or ori gp, gp
                        lo = y & 0xFFFF
                        vals.add(((x & 0xFFFF) << 16) + (lo - ((lo & 0x8000) << 1) if y >> 16 == 0x279C else lo) & M)
                        skip = i + 1
                    else:
                        vals.add(None)
            self._gp = (next(iter(vals)) if len(vals) == 1 else None, sets, loads)
        return self._gp

    def bases(self):
        v = self.gp()[0]
        return {28: v} if v is not None else {}

    def unwind(self):
        if self._funcs is None:
            self._funcs = functions(self)
        return self._funcs


def open_image(path):
    from .zword import mine
    v, meta = dol.view(path, mine(os.path.join("work", sha256(path)[:32])), link, order="<", machine=8)
    return Image(path, v, meta)


def _own_cases(img, w, base, start, i, ptrs):
    """where the jump table read just before the jump at w[i] leads, or None when no table is found there"""
    near, high, out = w[max(start, i - 20):i], {}, None
    count = next((x & 0xFFFF for x in reversed(near) if x >> 26 == 11), 0)           # sltiu: how many cases there are
    for x in near:
        if x >> 26 == 15:                                        # lui
            high[x >> 16 & 31] = (x & 0xFFFF) << 16
        elif x >> 26 in (9, 35) and x >> 21 & 31 in high:        # addiu or lw with the lower half
            a = high[x >> 21 & 31] + ((x & 0xFFFF ^ 0x8000) - 0x8000) & M
            if a in ptrs:
                out = {ptrs[a + 4 * k] for k in range(count) if a + 4 * k in ptrs}
    return out or None


def functions(img):
    """[(start, end, start)]: the code section walked from function to function"""
    cases, out, holes = ppc.table_cases(img), [], dict(map(tuple, img.meta.get("holes", [])))
    ptrs = dict(img.pointers())
    for s in img.sections:
        if not s.exec or not s.rawsize:
            continue
        w, base = img.words(s), s.rva
        n = len(w)
        starts = {img.entry} | {t[0] for t in (_target(x, base + 4 * i) for i, x in enumerate(w)) if t and t[1]}
        i = 0
        while i < n:
            if base + 4 * i in holes:                            # bytes we could not vouch for as code
                i = (holes[base + 4 * i] - base) >> 2
                continue
            if not w[i] and base + 4 * i not in starts:          # a zero word is "do nothing": the filler between functions
                i += 1
                continue
            start, far, table = i, i, set()                      # far: the furthest place a branch inside the function leads to
            while i < n:
                x, a = w[i], base + 4 * i
                if i != start and a in starts or a in holes:
                    break
                t = _target(x, a)
                if t and not t[1]:
                    ti = (t[0] - base) >> 2
                    if start <= ti < n and base <= t[0] and (t[0] not in starts or ti == start) and (t[2] or ti - i < 0x2000):
                        far = max(far, ti)
                elif x >> 26 == 0 and x & 63 == 8 and (x >> 21) & 31 != 31:
                    table |= _own_cases(img, w, base, start, i, ptrs) or cases
                i += 2 if _moves(x) else 1                       # the instruction after a jump belongs to it
                if _ends(x) and far < i:
                    if i < n and base + 4 * i in table and base + 4 * i not in starts:
                        far = i                                  # a case of this function's jump table follows
                        continue
                    break
            i = min(i, n)
            out.append((base + 4 * start, base + 4 * i, base + 4 * start))
            if len(out) > MOST:
                raise Fail(f"{img.name} reads as more than {MOST:,} functions. No game for this console has that many, so this is not a program this reader can vouch for")
    return out


# ---------------------------------------------------------------------------- calls and data
def _flow(w, lo, st0, refs):
    """follow the values of registers through one function and report addresses that are used. w: its instructions.
    The instruction after a jump or call runs before control moves, so a block ends after it"""
    n = len(w)
    lead, moves = {0}, []
    for i, x in enumerate(w):
        if not _moves(x):
            continue
        moves.append(i)
        t = _target(x, lo + 4 * i)
        if t and t[1] or not t and not _ends(x):                 # a call comes back
            continue
        if t and 0 <= (t[0] - lo) >> 2 < n and t[0] >= lo:
            lead.add((t[0] - lo) >> 2)
        lead.add(i + 2)
    order = sorted(x for x in lead if x < n)
    nxt = dict(zip(order, order[1:] + [n]))
    come = {b: None for b in order}                              # what is known on entering a block; None: not reached yet
    come[0] = dict(st0)

    def run(b, st, out):
        e, forget = nxt[b], -1
        for i in range(b, e):
            x = w[i]
            _step(x, lo + 4 * i, st, st0, out)
            if i == forget:
                for r in VOLATILE:
                    st.pop(r, None)
            if _calls(x):
                forget = i + 1
        x = w[e - 2] if e - 2 >= b else 0
        if _ends(x):
            t = _target(x, lo + 4 * (e - 2))
            return [(t[0] - lo) >> 2] if t and 0 <= (t[0] - lo) >> 2 < n and t[0] >= lo else []
        t = _target(x, lo + 4 * (e - 2)) if _moves(x) and not _calls(x) else None
        return ([(t[0] - lo) >> 2] if t and 0 <= (t[0] - lo) >> 2 < n and t[0] >= lo else []) + ([e] if e < n else [])

    odd = any(i + 1 in lead for i in moves)                      # something jumps to the instruction right after a jump: believe only what the start code set
    todo, turns = [] if odd else [0], 0
    while todo and turns < 40 * len(order) + 100:
        turns += 1
        b = todo.pop()
        st = dict(come[b])
        for t in run(b, st, None):
            old = come[t]
            new = st if old is None else {r: v for r, v in old.items() if st.get(r) == v}
            if old is None or len(new) != len(old):
                come[t] = dict(new)
                todo.append(t)
    if todo:                                                     # it did not settle
        come = {b: None for b in order}
    for b in order:
        run(b, dict(come[b]) if come[b] is not None else dict(st0), refs)


def _step(x, a, st, st0, out):
    op, rs, rt, imm = x >> 26, (x >> 21) & 31, (x >> 16) & 31, x & 0xFFFF
    simm = imm - ((imm & 0x8000) << 1)
    v = st.get(rs)
    if op == 15:                                                 # the upper half of an address
        v, rt = imm << 16, rt
    elif op in (8, 9, 13):                                       # add or put in the lower half: the address is complete
        if v is not None:
            v = v & INDEX | ((v + simm) & M if op != 13 else v & M | imm)
            if out is not None and rs and (op != 13 or imm):
                out.append((a, v & M, LEA, 0))
    elif op in LOAD or op in STORE:
        if v is not None and rs and out is not None:
            if v & INDEX:                                        # an entry of a table that starts here: which one is not known
                out.append((a, (v + simm) & M, LEA, 0))
            else:
                out.append((a, (v + simm) & M, READ if op in LOAD else WRITE, LOAD.get(op) or STORE[op]))
        if op in STORE or op == 50:
            return
        v = None
    elif op == 0 and x & 63 in (0x20, 0x21, 0x25):               # add or "or" two registers
        rt, u = (x >> 11) & 31, st.get((x >> 16) & 31)
        if not (x >> 16) & 31:
            pass                                                 # a copy of rs
        elif not rs:
            v = u
        elif x & 63 != 0x25 and (v is None) != (u is None):      # an address plus an index
            v = (u if v is None else v) | INDEX
        else:
            v = None
    else:
        if not valid(x):                                         # anything we do not know: forget everything
            st.clear()
            st.update(st0)
            return
        v, rt = None, _dest(x)
    if rt:
        if v is None:
            st.pop(rt, None)
        else:
            st[rt] = v


def scan(img, ents):
    """(rows for the raw index, instructions, 3D-maths-unit instructions, undecodable, references found by following registers)"""
    rows, count, unit, bad, traced = [], 0, 0, 0, 0
    st0 = {0: 0, **img.bases()}
    by_sec = {}
    for b, e, _ in ents:
        by_sec.setdefault(img.sec(b), []).append((b, e))
    for s, fs in by_sec.items():
        w = img.words(s)
        for b, e in fs:
            f = w[(b - s.rva) >> 2:(e - s.rva) >> 2]
            count += len(f)
            for i, x in enumerate(f):
                a = b + 4 * i
                if x >> 26 in (18, 50, 58):
                    unit += 1
                elif not valid(x):
                    bad += 1
                t = _target(x, a)
                if t and (t[1] or not b <= t[0] < e):
                    rows.append((t[0] << 48) | (a << 16) | ((CALL if t[1] else JCC if t[2] else JMP) << 4))
            refs = []
            _flow(f, b, st0, refs)
            for a, v, k, wd in refs:
                if img.sec(v):
                    rows.append((v << 48) | (a << 16) | VIA | (k << 4) | wd)
                    traced += 1
    return rows, count, unit, bad, traced


class Decoder:
    """Capstone writes an instruction's text. The few a PlayStation 1 has and Capstone does not know are written here,
    and what the console cannot run at all is shown as the number it is"""

    def __init__(self):
        self.md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | capstone.CS_MODE_LITTLE_ENDIAN)

    def disasm_lite(self, b, at):
        for o in range(0, len(b) - 3, 4):
            c = bytes(b[o:o + 4])
            x = int.from_bytes(c, "little")
            ins = next(self.md.disasm_lite(c, at + o), None) if valid(x) else None
            if not ins:
                op, rs, rt, rd = x >> 26, (x >> 21) & 31, (x >> 16) & 31, (x >> 11) & 31
                ins = (at + o, 4, "cop2", f"0x{x & 0x1FFFFFF:x}") if op == 18 and x >> 25 & 1 else \
                    (at + o, 4, {0: "mfc2", 2: "cfc2", 4: "mtc2", 6: "ctc2"}[rs], f"${rt}, ${rd}") if op == 18 and valid(x) else \
                    (at + o, 4, "rfe", "") if op == 16 and valid(x) and x & 63 == 16 else (at + o, 4, ".word", f"0x{x:08x}")
            yield ins
