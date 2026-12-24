"""Console games (Wii, GameCube). Every expected answer is known because we wrote the game being read (fixtures/wii.c and
its two modules), and because the linker kept its own record of every reference in it: that record is the referee."""
import os
import shutil
import struct
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures"))
import wiibuild  # noqa: E402
from recompadre import cli, dol, zword  # noqa: E402
from recompadre.index import CALL, JMP, LEA, READ, RW, WRITE  # noqa: E402
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402
from recompadre.util import Fail  # noqa: E402

FUNCS = ["leaf_add", "calls_leaf", "calls_calls_leaf", "reads_value", "writes_value", "text_user", "loop_sum", "two_paths", "tail",
         "through_table", "pick", "scale", "fill", "mix", "mix_bad", "spin", "_start"]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return wiibuild.game(str(tmp_path_factory.mktemp("wii")))


@pytest.fixture(scope="module")
def sym(built):
    return {n: v for n, (v, x) in wiibuild.symbols(open(built["wii.elf"], "rb").read()).items() if x}


def project(tmp, *files):
    """a project in a folder of its own that holds only these game files"""
    try:
        zword.find()
    except Fail:
        zword.fetch()
    g = tmp / "game"
    g.mkdir()
    for f in files:
        shutil.copy(f, g)
    os.chdir(tmp)
    code, text = cli.execute(["init", str(g) if len(files) > 1 else str(g / os.path.basename(files[0]))])
    return code, text


@pytest.fixture(scope="module")
def game(built, tmp_path_factory):
    old = os.getcwd()
    d = tmp_path_factory.mktemp("proj")
    code, text = project(d, built["main.dol"], built["mod1.rel"], built["mod2.rel"])
    assert code == 0, text
    yield d, text
    os.chdir(old)


@pytest.fixture(scope="module")
def s(game):
    return Session(Project.find())


def ask(*a):
    return cli.execute([str(x) for x in a])[1]


def referee(path):
    """[(type, place, target)] from the linker's own records of the linked game"""
    d = open(path, "rb").read()
    ss = wiibuild.sections(d)
    out = []
    for name, ty, _, _, off, size, link, info, _ in ss:
        if ty == 4 and ss[info][2] & 2:
            for i in range(size // 12):
                at, inf, add = struct.unpack_from(">IIi", d, off + 12 * i)
                _, v, _, _, _, shndx = struct.unpack_from(">IIIBBH", d, ss[link][4] + 16 * (inf >> 8))
                if shndx:
                    out.append((inf & 255, at, (v + add) & 0xFFFFFFFF))
    return out


def test_it_opens_and_the_two_readers_agree(game, s):
    assert "PASSED" in game[1] and "FAIL " not in game[1]
    st = ask("status")
    assert "addresses are the console's own" in st and "main.dol" in st and "mod1.rel" in st


def test_every_function_start_is_found(s, sym):
    for n in FUNCS:
        assert s.fn(sym[n]) and s.fn(sym[n])[0] == sym[n], n
        assert s.fn(sym[n] + 4)[0] == sym[n], n
    assert set(s.ix.fstart) >= {sym[n] for n in FUNCS}


def test_calls_match_the_linkers_record(built, s):
    """every call and jump the linker recorded between places in the main file is in our list, to the same target"""
    want = {(at, t) for ty, at, t in referee(built["wii.elf"]) if ty == 10}
    lo, hi = min(a for a, _ in want) & ~0xFFFF, max(a for a, _ in want) + 4
    got = {(site, t) for site, t, k, _, _ in s.ix.out(lo, hi) if k in (CALL, JMP)}
    assert want and want <= got, sorted(f"{a:X}->{t:X}" for a, t in want - got)


def test_data_matches_the_linkers_record(built, s):
    """an address the linker built in two halves is one we list at that spot, or at the instruction that uses it"""
    lows = [(at - 2, t) for ty, at, t in referee(built["wii.elf"]) if ty == 4 and not s.img.is_code(t)]
    assert lows
    miss = []
    for site, t in lows:
        f = s.fn(site)
        if not any(k in (LEA, READ, WRITE, RW) and site <= x <= site + 12 for _, x, k, _, _ in s.ix.to(t)) and f:
            miss.append(f"{site:X}->{t:X}")
    assert not miss, miss


def test_a_value_is_only_trusted_when_every_path_agrees(s, sym):
    """two_paths loads through a register that holds a different address on each path: no reference may be invented for it"""
    lo, hi, _ = s.fn(sym["two_paths"])
    for a in (sym["g_counter"], sym["g_value"]):
        assert not [x for x in s.ix.to(a) if lo <= x[1] < hi and x[2] in (READ, WRITE, RW)]


def test_claims_need_both_readers(s, sym):
    reads = sorted(x[1] for x in s.ix.to(sym["g_value"]) if x[2] == READ)
    assert len(reads) >= 3
    t = ask("claim", f"reads {sym['g_value']:X} = " + " ".join(f"{x:X}" for x in reads))
    assert t.startswith("TRUE") and "both readers" in t
    assert ask("claim", f"reads {sym['g_value']:X} = " + " ".join(f"{x:X}" for x in reads[1:])).startswith("FALSE")
    calls = sorted(x[1] for x in s.ix.to(sym["leaf_add"]) if x[2] in (CALL, JMP))
    t = ask("claim", f"callers {sym['leaf_add']:X} = " + " ".join(f"{x:X}" for x in calls))
    assert t.startswith("TRUE") and "both readers list the same call sites" in t


def test_modules_are_linked_to_the_main_file(s, sym):
    """mod_twice in module 1 calls leaf_add and reads g_value, both in the main file; module 2 calls into module 1"""
    callers = [x[1] for x in s.ix.to(sym["leaf_add"]) if x[2] == CALL]
    assert any(c >= 0x80010000 for c in callers), [f"{c:X}" for c in callers]
    assert any(x[1] >= 0x80010000 and x[2] == READ for x in s.ix.to(sym["g_value"]))
    assert "module(s) were given addresses of our own choosing" in ask("status")


def test_a_module_alone_opens(built, tmp_path):
    old = os.getcwd()
    try:
        code, text = project(tmp_path, built["mod2.rel"])                        # it calls into module 1, which is not there
        assert code == 0, text
        assert "lead to module 1, which is not here" in ask("status")
    finally:
        os.chdir(old)


def test_decompile_and_assembly(s, sym):
    t = ask("dec", f"{sym['calls_leaf']:X}")
    assert f"{sym['leaf_add']:x}" in t.lower()
    t = ask("asm", f"{sym['calls_leaf']:X}")
    assert f"bl {sym['leaf_add']:X}" in t and "returns to" in t


def test_save_writes_the_whole_game(game, s, sym, tmp_path):
    out = tmp_path / "out"
    t = ask("save", out)
    assert "saved to" in t
    rows = [x.split("\t") for x in (out / "functions.tsv").read_text().splitlines()[1:]]
    assert {int(r[0], 16) for r in rows} >= {sym[n] for n in FUNCS}
    assert all(r[4] in ("agree", "differ", "partial", "missing") for r in rows)
    file = {int(r[0], 16): out / r[8] for r in rows}
    code = file[sym["calls_leaf"]].read_text()
    assert f"sub_{sym['leaf_add']:X}(" in code and "Both readers agree" in code
    assert f"// Called by: sub_{sym['calls_calls_leaf']:X}" in code and f"g_{sym['g_counter']:X}" in code       # the counter it adds to, as a named place
    assert '"wii-known-string"' in file[sym["text_user"]].read_text()                                          # a text is shown as the text
    scale = file[sym["scale"]].read_text()
    assert "f1 = f1 * f0;" in scale and "1.5 in the file" in scale and "\n    asm {" not in scale                           # decimal maths as C, with the constant read from the file
    assert "INDEX.md" in (out / "README.txt").read_text() and f"sub_{sym['leaf_add']:X}" not in (out / "INDEX.md").read_text()
    assert f"{sym['leaf_add']:X}\tcall" in (out / "calls.tsv").read_text()
    assert "wii-known-string" in (out / "strings.tsv").read_text()
    assert "already has something in it" in ask("save", out)
    assert "saved to" in ask("save", tmp_path / "again")                               # a second time, the names come from the kept list: same files
    assert sorted(x.name for x in (out / "code").rglob("*.c")) == sorted(x.name for x in (tmp_path / "again" / "code").rglob("*.c"))


def test_disc_images_are_refused(tmp_path):
    p = tmp_path / "game.wbfs"
    p.write_bytes(b"WBFS" + bytes(600))
    old = os.getcwd()
    os.chdir(tmp_path)
    try:
        code, text = cli.execute(["init", str(p)])
        assert code != 0 and "does not decrypt" in text and "Dolphin" in text
    finally:
        os.chdir(old)


def test_damaged_files_are_refused_not_crashed(built, tmp_path):
    d = open(built["main.dol"], "rb").read()
    cases = {"cut.dol": d[:0x180],
             "overlap.dol": d[:0x48 + 28] + d[0x48:0x48 + 4] + d[0x48 + 32:],          # the first data section moved onto the code
             "huge.dol": d[:0x90] + struct.pack(">I", 0x7FFFFFFF) + d[0x94:]}
    r = open(built["mod1.rel"], "rb").read()
    n, at = struct.unpack_from(">II", r, 0x0C)
    cases["far.rel"] = r[:at + 8] + struct.pack(">II", 0x7FFFFF00, 64) + r[at + 16:]
    cases["cut.rel"] = r[:0x60]
    for name, data in cases.items():
        p = tmp_path / name
        p.write_bytes(data)
        with pytest.raises(Fail):
            dol.link(str(p))
    p = tmp_path / "hook.rel"                                                        # its start-up function is said to lie 4 GB into a small section
    p.write_bytes(r[:0x34] + b"\xff" * 4 + r[0x38:])
    (tmp_path / "w").mkdir()
    assert os.path.getsize(dol.view(str(p), str(tmp_path / "w"))[0])


def hand(words, data=b"", at=0x80004000, data_at=0x80005000):
    """a main game file from instruction words written out by hand"""
    code = b"".join(struct.pack(">I", w) for w in words)
    offs, addrs, sizes = [0] * 18, [0] * 18, [0] * 18
    offs[0], addrs[0], sizes[0] = 0x100, at, len(code)
    if data:
        offs[7], addrs[7], sizes[7] = 0x100 + len(code), data_at, len(data)
    h = struct.pack(">18I18I18I3I", *offs, *addrs, *sizes, 0, 0, at)
    return h + bytes(0x100 - len(h)) + code + data


def opened(tmp_path, blob):
    p = tmp_path / "main.dol"
    p.write_bytes(blob)
    os.chdir(tmp_path)
    code, text = cli.execute(["init", str(p)])
    assert code == 0, text
    return Session(Project.find())


def test_data_reached_through_a_base_register(tmp_path):
    """the start code sets r13 once; later code reads 'r13 minus 16'. The reference must name the real address"""
    old = os.getcwd()
    try:
        s = opened(tmp_path, hand([0x3DA08000,          # lis r13, 0x8000
                                   0x61AD5080,          # ori r13, r13, 0x5080
                                   0x48000005,          # bl next
                                   0x806DFFF0,          # lwz r3, -16(r13)
                                   0x4E800020], bytes(0x100)))
        assert [x[1] for x in s.ix.to(0x80005070) if x[2] == READ] == [0x8000400C]
        assert "r13 = 80005080" in ask("status")
    finally:
        os.chdir(old)


def test_the_second_base_register_when_other_code_borrows_it(tmp_path):
    """r2 holds the constants. It points past the end of the data, and other code puts its own value in it for a while"""
    old = os.getcwd()
    try:
        s = opened(tmp_path, hand([0x3C408001, 0x6042D000,          # lis r2, 0x8001; ori r2, r2, 0xD000
                                   0x3DA08000, 0x61AD5080,          # lis r13, 0x8000; ori r13, r13, 0x5080
                                   0x48000009, 0x4E800020,          # bl next; blr
                                   0xC0228010, 0x4E800020,          # lfs f1, -0x7FF0(r2); blr
                                   0, 0, 0, 0, 0, 0, 0, 0,
                                   0x3C408000, 0x60425000,          # far away: r2 borrowed
                                   0x4E800020], bytes(0x100), data_at=0x80015000))
        assert [x[1] for x in s.ix.to(0x80015010) if x[2] == READ] == [0x80004018]
    finally:
        os.chdir(old)


def test_a_jump_table_keeps_its_cases_in_one_function(tmp_path):
    """a switch: the cases are reached only through a table of addresses, and must not become functions of their own"""
    cases = [0x80004020, 0x80004028, 0x80004030, 0x80004038]
    words = [0x28030003,                                 # cmplwi r3, 3
             0x41810018 + 0x10,                          # bgt 0x8000402C+... (past the cases, to the last one)
             0x3C808000,                                 # lis r4, 0x8000
             0x38845000,                                 # addi r4, r4, 0x5000
             0x5460103A,                                 # slwi r0, r3, 2
             0x7C04002E,                                 # lwzx r0, r4, r0
             0x7C0903A6,                                 # mtctr r0
             0x4E800420,                                 # bctr
             0x38600001, 0x4E800020,                     # case 0: li r3, 1; blr
             0x38600002, 0x4E800020,
             0x38600003, 0x4E800020,
             0x38600004, 0x4E800020]
    old = os.getcwd()
    try:
        s = opened(tmp_path, hand(words, b"".join(struct.pack(">I", c) for c in cases)))
        for c in cases:
            assert s.fn(c)[0] == 0x80004000, f"{c:X}"
    finally:
        os.chdir(old)


def test_a_function_runs_in_the_emulator(s, sym):
    """the game never runs: one function runs inside Unicorn, with the game's memory as the file has it"""
    pytest.importorskip("unicorn")
    assert "returned 0x5 " in ask("run", f"{sym['leaf_add']:X}", 2, 3)
    assert "returned 0x25 " in ask("run", f"{sym['pick']:X}", 2)
    t = ask("run", f"{sym['calls_leaf']:X}", 5)
    assert "returned 0x24 " in t and f"{sym['g_counter']:#x}" in t and "00000005" in t
    t = ask("run", f"{sym['fill']:X}", "hex:0000000000000000", 8, 1)
    assert "0102030405060708" in t and '"region": "buffer"' in t
    assert "DID NOT FINISH" in ask("run", f"{sym['spin']:X}")
    assert ask("claim", f"emulate {sym['leaf_add']:X}(2, 3) = 5").startswith("TRUE")
    assert ask("claim", f"emulate {sym['leaf_add']:X}(2, 3) = 6").startswith("FALSE")
    assert ask("claim", f"emulate {sym['spin']:X}() = 1").startswith("CANNOT")


def test_same_finds_the_rewrite_that_differs(s, sym):
    """mix_bad differs from mix only when the first number is negative"""
    pytest.importorskip("unicorn")
    assert "SAME on all" in ask("same", f"{sym['mix']:X}", f"{sym['mix']:X}", "-a", "i32,i32")
    code, t = cli.execute(["same", f"{sym['mix']:X}", f"{sym['mix_bad']:X}", "-a", "i32,i32"])
    assert code == 1 and "DIFFERENT" in t
    assert "not compared on console code" in ask("same", f"{sym['mix']:X}", f"{sym['mix']:X}", "-a", "i64,i32")


def test_a_jump_to_another_function_ends_the_function(tmp_path):
    """A function may leave through a plain jump to another function (a tail call). The functions after it must stay
    functions of their own, while a loop entered at its test and an if/else with a shared ending stay in one piece."""
    words = [0x48000011, 0x4E800020, 0, 0,                                     # 00 start: bl A; blr; padding
             0x2C030000, 0x4182000C, 0x38600001, 0x4800004C, 0x38600002, 0x4E800020,   # 10 A: one arm jumps away to C, the other returns
             0x38600003, 0x4E800020,                                           # 28 B: nothing calls it, it just comes next
             0x4800000C, 0x38630001, 0x60000000, 0x2C030005, 0x4180FFF4, 0x4E800020,   # 30 D: a loop entered at its test
             0x2C030000, 0x4182000C, 0x38600001, 0x4800000C, 0x38600002, 0x4E800020, 0x38630001, 0x4E800020,   # 48 E: both arms meet after a return
             0x38600009, 0x4E800020]                                           # 68 C: only reached by A's jump
    old = os.getcwd()
    try:
        s = opened(tmp_path, hand(words))
        for lo, hi in ((0x00, 0x08), (0x10, 0x28), (0x28, 0x30), (0x30, 0x48), (0x48, 0x68), (0x68, 0x70)):
            f = s.fn(0x80004000 + hi - 4)
            assert f and (f[0], f[1]) == (0x80004000 + lo, 0x80004000 + hi), f"{lo:X}: {f[0]:X}-{f[1]:X}"
        ask("save", tmp_path / "out")                                              # the saved C warns where a function leaves by a jump
        a = (tmp_path / "out" / "code" / "unnamed" / "8000" / "sub_80004010.c").read_text()
        assert "It leaves by jumping to sub_80004068" in a and "return sub_80004068(...);" in a and "= 9" not in a      # C's own code is not shown inside A
        assert "leaves by jumping" not in (tmp_path / "out" / "code" / "unnamed" / "8000" / "sub_80004030.c").read_text()
    finally:
        os.chdir(old)
