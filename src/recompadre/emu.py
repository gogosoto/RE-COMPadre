"""Runs one function of a console game inside Unicorn (optional: pip install recompadre[emulate]). The game itself never runs.

The answer has the shape of zword's emulator answer, so run, the emulate claim and same work unchanged."""
from .util import Fail

STACK, BUFS, STOP = 0x7F000000, 0x7E000000, 0x7FFF0000           # all below 0x80000000, where no console code or data lives
SIZE = 0x100000
LIMIT = 2_000_000                                                # instructions; a loop that never ends stops here
MOST = 0x10000                                                   # written bytes one answer lists


def run(img, start, args):
    try:
        from unicorn import UC_ARCH_PPC, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, UC_MODE_BIG_ENDIAN, UC_MODE_PPC32, Uc, UcError
        from unicorn import ppc_const as P
    except ImportError:
        raise Fail("running console code needs the optional Unicorn engine. Install it with: pip install recompadre[emulate]")
    u = Uc(UC_ARCH_PPC, UC_MODE_PPC32 | UC_MODE_BIG_ENDIAN)
    end = 0
    for s in sorted(img.sections, key=lambda s: s.rva):
        lo, hi = max(s.rva & ~0xFFF, end), (s.end + 0xFFF) & ~0xFFF
        if hi > lo:
            u.mem_map(lo, hi - lo)
            end = hi
        if s.rawsize:
            u.mem_write(s.rva, bytes(img.d[s.raw:s.raw + s.rawsize]))
    for at in (STACK, BUFS):
        u.mem_map(at, SIZE)
    u.mem_map(STOP, 0x1000)
    regs, p = [], BUFS
    for x in args:
        if x.startswith("hex:"):
            try:
                b = bytes.fromhex(x[4:])
            except ValueError:
                raise Fail(f"{x} is not hex bytes")
            if p + len(b) > BUFS + SIZE:
                raise Fail("the buffers are larger than 1 MB together")
            u.mem_write(p, b)
            regs.append(p)
            p += (len(b) + 0x1F) & ~0xF
        else:
            try:
                regs.append(int(x, 0) & 0xFFFFFFFF)
            except ValueError:
                raise Fail(f"{x} is not a whole number or hex:BYTES")
    if len(regs) > 8:
        raise Fail("at most 8 arguments: the ones a console function gets in registers")
    for i, v in enumerate(regs):
        u.reg_write(P.UC_PPC_REG_3 + i, v)
    u.reg_write(P.UC_PPC_REG_1, STACK + SIZE - 0x100)
    u.reg_write(P.UC_PPC_REG_LR, STOP)
    u.reg_write(P.UC_PPC_REG_MSR, u.reg_read(P.UC_PPC_REG_MSR) | 0x2000)       # floating point on, as the console has it
    for r, v in img.bases().items():
        u.reg_write(P.UC_PPC_REG_13 if r == 13 else P.UC_PPC_REG_2, v)
    wrote, count = set(), [0]

    def on_write(_, kind, addr, size, value, user):
        if not STACK <= addr < STACK + SIZE and len(wrote) <= MOST:             # past that the answer only says "more", so nothing more is kept
            wrote.update(range(addr, addr + size))

    def on_block(_, addr, size, user):
        count[0] += size // 4
    u.hook_add(UC_HOOK_MEM_WRITE, on_write)
    u.hook_add(UC_HOOK_BLOCK, on_block)
    why = None
    try:
        u.emu_start(start, STOP, count=LIMIT)
    except UcError as e:
        why = "an instruction or a memory address the emulator cannot handle (" + str(e) + ")"
    pc = u.reg_read(P.UC_PPC_REG_PC)
    out = {"instructions": count[0], "engine": "Unicorn"}
    if why or pc != STOP:
        out["stop"] = {"reason": why or f"still running after {LIMIT:,} instructions", "at": f"{pc:X}"}
        return out
    r3 = u.reg_read(P.UC_PPC_REG_3)
    out["stop"] = {"reason": "returned"}
    out["return"] = {"rax": hex(r3), "low32": hex(r3)}
    rows, run_ = [], []
    for a in sorted(wrote)[:MOST + 1]:
        if run_ and a == run_[-1] + 1:
            run_.append(a)
        else:
            run_ = [a]
            rows.append(run_)
    out["memory_written"] = {"ranges": [{"address": hex(r[0] - (BUFS if BUFS <= r[0] < BUFS + SIZE else 0)), "length": len(r), "bytes": bytes(u.mem_read(r[0], len(r))).hex(),
                                         "region": "buffer" if BUFS <= r[0] < BUFS + SIZE else "image"} for r in rows]}
    if len(wrote) > MOST:
        out["memory_written"]["next_offset"] = MOST
    return out
