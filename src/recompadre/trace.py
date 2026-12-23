"""Follows addresses after they are loaded into a register.

    lea  rbx, [table]          rbx is known to hold `table`
    mov  eax, [rbx + 0x10]     so this reads table+10
    mov  rsi, [IAT:Sleep]
    call rsi                   so this calls Sleep

Rules, chosen so that a reported use is right even if some are missed:
  * a fact dies when the register is written, and at a call if the register does not survive calls;
  * where paths join, a fact is kept only if every path brings the same value;
  * a jump table hides paths, so in such functions only registers that survive calls and are written once are followed;
  * a pointer is read from memory only if that memory is read-only.
"""
import functools
import re

R64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + [f"r{i}" for i in range(8, 16)]
CANON = {}
for _r in R64:
    CANON[_r] = _r
for _a in "abcd":
    for _n in (f"e{_a}x", f"{_a}x", f"{_a}l", f"{_a}h"):
        CANON[_n] = f"r{_a}x"
for _r in ("sp", "bp", "si", "di"):
    for _n in ("e" + _r, _r, _r + "l"):
        CANON[_n] = "r" + _r
for _i in range(8, 16):
    for _s in "dwb":
        CANON[f"r{_i}{_s}"] = f"r{_i}"
VOLATILE = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}
NOT_KEPT = frozenset(R64)
SURVIVES = {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"}

NO_WRITE = re.compile(r"^(cmp|test|push|jmp|j[a-z]+|bt$|ret|nop|int|ud2|prefetch|clflush|clwb|sfence|lfence|mfence|v?u?comis|v?ptest|vtest|hlt|pause|"
                      r"mov[an]?t|movnt|stmxcsr|ldmxcsr|vzero|endbr|leave$|enter$|xabort|xend|out|kortest|ktest)")
IMPLICIT = {
    "mul": ("rax", "rdx"), "div": ("rax", "rdx"), "idiv": ("rax", "rdx"), "cqo": ("rdx",), "cdq": ("rdx",), "cwd": ("rdx",), "cdqe": ("rax",), "cwde": ("rax",), "cbw": ("rax",),
    "cpuid": ("rax", "rbx", "rcx", "rdx"), "rdtsc": ("rax", "rdx"), "rdtscp": ("rax", "rdx", "rcx"), "xgetbv": ("rax", "rdx"), "rdmsr": ("rax", "rdx"), "rdpmc": ("rax", "rdx"),
    "syscall": ("rax", "rcx", "r11"), "lahf": ("rax",), "in": ("rax",), "leave": ("rsp", "rbp"), "enter": ("rsp", "rbp"), "push": ("rsp",), "pop": ("rsp",), "loop": ("rcx",), "loope": ("rcx",),
    "loopne": ("rcx",), "xlatb": ("rax",), "cmpxchg": ("rax",), "cmpxchg8b": ("rax", "rdx"), "cmpxchg16b": ("rax", "rdx"), "ret": ("rsp",), "xbegin": ("rax",), "insb": ("rdi",), "insw": ("rdi",), "insd": ("rdi",), "outsb": ("rsi",), "outsw": ("rsi",), "outsd": ("rsi",),
    "pushfq": ("rsp",), "popfq": ("rsp",), "pcmpistri": ("rcx",), "pcmpestri": ("rcx",), "vpcmpistri": ("rcx",), "vpcmpestri": ("rcx",),
}
STRING = re.compile(r"^(movs|stos|cmps|scas|lods)[bwdq]$")
WORD = re.compile(r"\w+")


@functools.lru_cache(maxsize=1 << 18)
def writes(mn, ops):
    """the 64-bit registers an instruction may change (a superset is fine, a subset is not)"""
    w = mn.split()
    m = w[-1]
    if m == "call":
        return frozenset(VOLATILE | {"rsp"})
    out = set(IMPLICIT.get(m, ()))
    if STRING.match(m) and ("[" in ops):
        out |= {"rsi", "rdi", "rax"} | ({"rcx"} if len(w) > 1 else set())
    parts = ops.split(", ")
    first = CANON.get(parts[0])
    if m == "imul" and len(parts) == 1:
        out |= {"rax", "rdx"}
    elif first and not NO_WRITE.match(m) or first and m in ("movntdqa",):
        out.add(first)
    if m in ("xchg", "xadd", "mulx", "cmpxchg") and len(parts) > 1:
        q = CANON.get(parts[1])
        if q:
            out.add(q)
    return frozenset(out)


MEM = re.compile(r"\[([a-z]\w*)(?: \+ ([a-z]\w*)(?:\*[1248])?)?(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
NUM = re.compile(r"^-?(?:0x[0-9a-f]+|\d+)$")


def _num(x):
    return int(x, 0)


def _off(m):
    return 0 if not m[4] else _num(m[4]) if m[3] == "+" else -_num(m[4])


def _effect(a, mn, ops, rip, slots, const):
    """(register, rule) describing the new fact an instruction creates, or None"""
    d, _, src = ops.partition(", ")
    if d not in SURVIVES and d not in VOLATILE:
        return None
    b = mn.split()[-1]
    if b == "lea":
        if a in rip:
            return d, ("set", ("addr", rip[a]))
        m = MEM.fullmatch(src)
        return (d, ("add", m[1], _off(m))) if m and not m[2] else None
    if b == "mov":
        if a in rip:
            t = rip[a]
            if not src.startswith("qword ptr"):
                return None
            if t in slots:
                return d, ("set", ("slot", t))
            v = const(t)
            return (d, ("set", ("addr", v))) if v is not None else None
        if src in CANON and CANON[src] == src:
            return d, ("add", src, 0)
        if src.startswith("qword ptr [") and ":" not in src:
            m = MEM.search(src)
            return (d, ("load", m[1], _off(m))) if m and not m[2] else None
        return None
    if b in ("add", "sub") and NUM.match(src):
        return d, ("add", d, _num(src) if b == "add" else -_num(src))
    return None


def trace(ins, rip, size, into, slots, const, survives=frozenset(SURVIVES)):
    """ins: [(address, size, mnemonic, operands)] of one function part, in order
    rip: {address: target} of RIP-relative operands;  into: {address: [jumps seen nearby that go there]};  slots: import slots
    const(rva): the address stored at rva if that memory is read-only, else None
    yields (site, target, mnemonic, operands, position of the memory operand, is_table). For a call whose target is
    worked out, position is -1 and target is the import slot or the function"""
    prog, count, pops, table = [], {}, {}, False
    for a, sz, mn, ops in ins:
        w = writes(mn, ops)
        if mn.split()[-1] == "call":
            w = NOT_KEPT - survives
        for r in w:
            count[r] = count.get(r, 0) + 1
        if mn == "pop" and ops in survives:                       # restoring it at the end is not a second definition
            pops[ops] = pops.get(ops, 0) + 1
        if mn == "jmp" and (ops in CANON or "[" in ops and "rip" not in ops):
            table = True
        prog.append((a, w, _effect(a, mn, ops, rip, slots, const) if mn in ("lea", "mov", "add", "sub") else None))
    single = {r for r in survives if count.get(r, 0) - pops.get(r, 0) == 1}

    here = {x[0] for x in ins}
    internal = {a for a in here if a in into}
    foreign = {a for a in internal if any(f not in here for f in into[a])}         # reached from somewhere we are not following

    # blocks
    lead, n = {0}, len(ins)
    for i, (a, sz, mn, ops) in enumerate(ins):
        if a in internal:
            lead.add(i)
        if (mn[0] == "j" or mn.startswith("ret") or mn in ("int3", "ud2") or mn.startswith("loop")) and i + 1 < n:
            lead.add(i + 1)
    lead = sorted(lead)
    at = {ins[i][0]: k for k, i in enumerate(lead)}

    def step(st, i):
        a, w, eff = prog[i]
        new = None
        if eff:
            d, rule = eff
            if rule[0] == "set":
                new = rule[1]
            elif st:
                v = st.get(rule[1])
                if v and rule[0] == "add" and (v[0] == "addr" or not rule[2]):
                    new = (v[0], v[1] + rule[2])
                elif v and rule[0] == "load" and v[0] == "addr":
                    x = const(v[1] + rule[2])
                    new = ("addr", x) if x is not None else None
            if new and (not 0 <= new[1] < size or table and d not in single):
                new = None
        if st and w:
            for r in w:
                if r in st:
                    del st[r]
        if new:
            st[eff[0]] = new

    stop = [lead[k + 1] if k + 1 < len(lead) else n for k in range(len(lead))]
    if table:
        # some edges are invisible: only values that hold everywhere after their single definition are used
        start, stable = [], {}
        for k, i0 in enumerate(lead):
            start.append(dict(stable))
            st = dict(stable)
            for i in range(i0, stop[k]):
                step(st, i)
                if prog[i][2] and prog[i][2][0] in single and prog[i][2][0] in st:
                    stable[prog[i][2][0]] = st[prog[i][2][0]]
    else:
        start = [None] * len(lead)
        start[0] = {}
        work, inq = [0], {0}
        while work:
            k = work.pop(0)
            inq.discard(k)
            st = dict(start[k])
            for i in range(lead[k], stop[k]):
                step(st, i)
            a, sz, mn, ops = ins[stop[k] - 1]
            nxt = []
            if mn[0] == "j" or mn.startswith("loop"):
                t = int(ops, 16) if ops[:2] == "0x" else None
                if t in at:
                    nxt.append(at[t])
                if mn != "jmp" and k + 1 < len(lead):
                    nxt.append(k + 1)
            elif not (mn.startswith("ret") or mn in ("int3", "ud2")) and k + 1 < len(lead):
                nxt.append(k + 1)
            for q in nxt:
                old = start[q]
                m = {} if ins[lead[q]][0] in foreign else dict(st) if old is None else {r: v for r, v in old.items() if st.get(r) == v}
                if old is None or len(m) != len(old):
                    start[q] = m
                    if q not in inq:
                        inq.add(q)
                        work.append(q)

    for k, i0 in enumerate(lead):
        st = dict(start[k] or {})                                  # never reached by a visible path: nothing is known
        for i in range(i0, stop[k]):
            a, sz, mn, ops = ins[i]
            if st:
                b = mn.split()[-1]
                if ops in st:
                    if b in ("call", "jmp"):
                        yield a, st[ops][1], b, ops, -1, False
                elif "[" in ops and b not in ("nop", "lea") and ":" not in ops:
                    m = MEM.search(ops)
                    if m:
                        r, other = m[1], m[2]
                        if r not in st and other in st and "*" not in m[0]:
                            r, other = other, r
                        v = st.get(r)
                        if v and v[0] == "addr" and other not in st:
                            t = v[1] + _off(m)
                            if 0 <= t < size and (t >= 0x1000 or not other):        # image base + something says nothing
                                yield a, t, mn, ops, m.start(), bool(other)
                                if b in ("call", "jmp") and not other:
                                    x = t if t in slots else const(t)
                                    if x is not None:
                                        yield a, x, b, ops, -1, False
            step(st, i)
