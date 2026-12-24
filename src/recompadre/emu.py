"""Runs one function of a console game (Wii, GameCube, PlayStation 1) inside Unicorn (optional: pip install recompadre[emulate]). The game itself never runs.

The answer has the shape of zword's emulator answer, so run, the emulate claim and same work unchanged."""
from .util import Fail

STACK, BUFS, STOP = 0x7F000000, 0x7E000000, 0x7FFF0000           # all below 0x80000000, where no console code or data lives
SIZE = 0x100000
LIMIT = 2_000_000                                                # instructions; a loop that never ends stops here
MOST = 0x10000                                                   # written bytes one answer lists
M = 0xFFFFFFFF


def run(img, start, args):
    try:
        from unicorn import UC_ARCH_MIPS, UC_ARCH_PPC, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, UC_MODE_BIG_ENDIAN, UC_MODE_LITTLE_ENDIAN, UC_MODE_MIPS32, UC_MODE_PPC32, Uc, UcError
        from unicorn import mips_const as Mi, ppc_const as P
    except ImportError:
        raise Fail("running console code needs the optional Unicorn engine. Install it with: pip install recompadre[emulate]")
    mips = img.arch == "mips"
    if mips:                                                     # Unicorn's MIPS model looks for 0x8xxxxxxx in low memory, as the console's own chip does
        u, low = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN), 0x1FFFFFFF
        first, sp, lr, pc_, ret, gp, most = Mi.UC_MIPS_REG_A0, Mi.UC_MIPS_REG_SP, Mi.UC_MIPS_REG_RA, Mi.UC_MIPS_REG_PC, Mi.UC_MIPS_REG_V0, {28: Mi.UC_MIPS_REG_GP}, 4
    else:
        u, low = Uc(UC_ARCH_PPC, UC_MODE_PPC32 | UC_MODE_BIG_ENDIAN), M
        first, sp, lr, pc_, ret, gp, most = P.UC_PPC_REG_3, P.UC_PPC_REG_1, P.UC_PPC_REG_LR, P.UC_PPC_REG_PC, P.UC_PPC_REG_3, {13: P.UC_PPC_REG_13, 2: P.UC_PPC_REG_2}, 8
    end = 0
    for s in sorted(img.sections, key=lambda s: s.rva):
        lo, hi = max(s.rva & low & ~0xFFF, end), ((s.end - 1 & low) + 0x1000) & ~0xFFF
        if hi > lo:
            u.mem_map(lo, hi - lo)
            end = hi
        if s.rawsize:
            u.mem_write(s.rva & low, bytes(img.d[s.raw:s.raw + s.rawsize]))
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
    if len(regs) > most:
        raise Fail(f"at most {most} arguments: the ones a console function gets in registers")
    for i, v in enumerate(regs):
        u.reg_write(first + i, v)
    u.reg_write(sp, STACK + SIZE - 0x100)
    u.reg_write(lr, STOP)
    if not mips:
        u.reg_write(P.UC_PPC_REG_MSR, u.reg_read(P.UC_PPC_REG_MSR) | 0x2000)   # floating point on, as the console has it
    for r, v in img.bases().items():
        u.reg_write(gp[r], v)
    wrote, count, last = set(), [0], [start]

    def on_write(_, kind, addr, size, value, user):
        if mips and addr < SIZE * 2:                             # reported in low memory: back to the console's own address
            addr |= 0x80000000
        if not STACK <= addr < STACK + SIZE and len(wrote) <= MOST:             # past that the answer only says "more", so nothing more is kept
            wrote.update(range(addr, addr + size))

    def on_block(_, addr, size, user):
        count[0] += size // 4
        last[0] = addr
    u.hook_add(UC_HOOK_MEM_WRITE, on_write)
    u.hook_add(UC_HOOK_BLOCK, on_block)
    why = None
    try:
        u.emu_start(start, STOP, count=LIMIT)
    except UcError as e:
        why = "an instruction or a memory address the emulator cannot handle (" + str(e) + ")"
    pc = last[0] if mips and why else u.reg_read(pc_)            # after an error Unicorn's MIPS model no longer knows where it was: name the last piece of code it entered
    out = {"instructions": count[0], "engine": "Unicorn"}
    if why or pc != STOP:
        out["stop"] = {"reason": why or f"still running after {LIMIT:,} instructions", "at": f"{pc:X}"}
        return out
    r3 = u.reg_read(ret)
    out["stop"] = {"reason": "returned"}
    out["return"] = {"rax": hex(r3), "low32": hex(r3)}
    rows, run_ = [], []
    for a in sorted(wrote)[:MOST + 1]:
        if run_ and a == run_[-1] + 1:
            run_.append(a)
        else:
            run_ = [a]
            rows.append(run_)
    out["memory_written"] = {"ranges": [{"address": hex(r[0] - (BUFS if BUFS <= r[0] < BUFS + SIZE else 0)), "length": len(r), "bytes": bytes(u.mem_read(r[0] & low if r[0] >> 31 else r[0], len(r))).hex(),
                                         "region": "buffer" if BUFS <= r[0] < BUFS + SIZE else "image"} for r in rows]}
    if len(wrote) > MOST:
        out["memory_written"]["next_offset"] = MOST
    return out
