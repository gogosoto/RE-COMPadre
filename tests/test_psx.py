"""PlayStation 1 games. Every expected answer is known because we wrote the program being read (fixtures/psx.c and psx.s),
and because the linker kept its own record of every reference in it: that record is the referee."""
import os
import shutil
import struct
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures"))
import psxbuild  # noqa: E402
from recompadre import cli, psx, zword  # noqa: E402
from recompadre.index import CALL, JMP, LEA, READ, RW, WRITE  # noqa: E402
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402
from recompadre.util import Fail  # noqa: E402

FUNCS = ["leaf_add", "calls_leaf", "calls_calls_leaf", "reads_value", "writes_value", "text_user", "loop_sum", "two_paths", "tail",
         "through_table", "pick", "scale", "fill", "mix", "mix_bad", "spin", "c_main", "_start", "use_gp", "muldiv", "sw", "after_sw", "gte", "hop", "bios_puts"]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return psxbuild.game(str(tmp_path_factory.mktemp("psx")))


@pytest.fixture(scope="module")
def sym(built):
    return {n: v for n, (v, x) in psxbuild.symbols(open(built["psx.elf"], "rb").read(), "<").items() if x}


def project(tmp, file):
    """a project in a folder of its own that holds only this file"""
    try:
        zword.find()
    except Fail:
        zword.fetch()
    g = tmp / "game"
    g.mkdir()
    shutil.copy(file, g)
    os.chdir(tmp)
    return cli.execute(["init", str(g / os.path.basename(file))])


@pytest.fixture(scope="module")
def game(built, tmp_path_factory):
    old = os.getcwd()
    d = tmp_path_factory.mktemp("proj")
    code, text = project(d, built["SLUS_000.01"])
    assert code == 0, text
    yield d, text
    os.chdir(old)


@pytest.fixture(scope="module")
def s(game):
    return Session(Project.find())


def ask(*a):
    return cli.execute([str(x) for x in a])[1]


def referee(path):
    """[(type, place, target)] from the linker's own records of the linked program: which instruction refers to something,
    and to what. A MIPS record keeps part of the target in the instruction itself, so the target is put together as the linker
    says: 26 bits of a call (type 4), or the upper half (5) and the lower half (6) of an address from two instructions"""
    d = open(path, "rb").read()
    ss = psxbuild.sections(d, "<")
    out = []
    for name, ty, _, _, off, size, link, info, _ in ss:
        if ty == 9 and ss[info][2] & 4:
            hi = None
            for i in range(size // 8):
                at, inf = struct.unpack_from("<II", d, off + 8 * i)
                _, v, _, _, _, shndx = struct.unpack_from("<IIIBBH", d, ss[link][4] + 16 * (inf >> 8))
                w, = struct.unpack_from("<I", d, ss[info][4] + at - ss[info][3])
                if inf & 255 == 5:
                    hi = w & 0xFFFF
                    continue
                if inf & 255 not in (4, 6):
                    continue
                to = (at & 0xF0000000) | (w & 0x03FFFFFF) << 2 if inf & 255 == 4 else ((hi << 16) + ((w & 0xFFFF ^ 0x8000) - 0x8000)) & 0xFFFFFFFF
                assert 0 <= to - v < 0x10000, (hex(at), hex(to), hex(v))        # the record's own symbol and the bytes agree
                out.append((inf & 255, at, to))
    return out


def test_it_opens_and_the_two_readers_agree(game, s):
    assert "PASSED" in game[1] and "FAIL " not in game[1]
    st = ask("status")
    assert "addresses are the console's own" in st and "SLUS_000.01" in st
    assert "code was found from" in st and "loads later from other files" in st


def test_the_code_is_found_between_the_data(s, sym):
    """the file starts with data (the jump table and a table of numbers). None of it may be read as code"""
    text = [x for x in s.img.sections if x.exec]
    assert len(text) == 1 and text[0].rva == sym["_start"] and not s.img.is_code(sym["k_table"]) and not s.img.is_code(sym["g_value"])
    assert min(s.ix.fstart) == sym["_start"]


def test_every_function_start_is_found(s, sym):
    for n in FUNCS:
        assert s.fn(sym[n]) and s.fn(sym[n])[0] == sym[n], n
        assert s.fn(sym[n] + 4)[0] == sym[n], n
    assert set(s.ix.fstart) == {sym[n] for n in FUNCS}                         # and nothing that was not written


def test_calls_match_the_linkers_record(built, s, sym):
    """every call the linker recorded, and every jump to the start of another function, is in our list, to the same target,
    and we list no other. (A jump inside its own function has a record too, and is no call)"""
    starts = {sym[n] for n in FUNCS}
    want = {(at, t) for ty, at, t in referee(built["psx.elf"]) if ty == 4 and (s.img.read(at, 4)[3] >> 2 == 3 or t in starts and t != at)}
    text = next(x for x in s.img.sections if x.exec)
    got = {(site, t) for site, t, k, _, _ in s.ix.out(text.rva, text.end) if k in (CALL, JMP)}
    assert want and want == got, sorted(f"{a:X}->{t:X}" for a, t in want ^ got)


def test_data_matches_the_linkers_record(built, s, sym):
    """every address the linker built in two halves is one we list, at the instruction that completes it, and nothing we list is made up.
    Left out on both sides: what goes through gp. The linker has no record of that; test_gp_data_follows_the_owners_rule covers it"""
    text = next(x for x in s.img.sections if x.exec)
    want = {(at, t) for ty, at, t in referee(built["psx.elf"]) if ty == 6 and at != sym["_start"] + 4}
    got = {(site, t) for site, t, k, _, _ in s.ix.out(text.rva, text.end) if k in (LEA, READ, WRITE, RW)
           and (int.from_bytes(s.img.read(site, 4), "little") >> 21) & 31 != 28}
    assert len(want) > 10 and want <= got, sorted(f"{a:X}->{t:X}" for a, t in want - got)
    # what we list beyond the records: a use through a register that still holds a recorded address, in the same function
    odd = [f"{a:X}->{t:X}" for a, t in got - want if not any(0 <= t - t0 < 16 and s.fn(a0)[0] == s.fn(a)[0] for a0, t0 in want)]
    assert not odd, odd


def test_a_value_is_only_trusted_when_every_path_agrees(s, sym):
    """two_paths loads through a register that holds a different address on each path: no read may be invented for it"""
    lo, hi, _ = s.fn(sym["two_paths"])
    for a in (sym["g_counter"], sym["g_value"]):
        assert not [x for x in s.ix.to(a) if lo <= x[1] < hi and x[2] in (READ, WRITE, RW)]


def test_the_instruction_after_a_jump_counts(s, sym):
    """use_gp writes small_b in the instruction after its return. gte writes in the same place"""
    lo, hi, _ = s.fn(sym["use_gp"])
    assert [x[1] for x in s.ix.to(sym["small_b"]) if x[2] == WRITE] == [hi - 4]
    assert any(x[2] == WRITE for x in s.ix.to(sym["vec"] + 8))


def test_a_trap_word_is_code(s, sym):
    """real games carry a trap word of later MIPS chips after a division. It must not end the function or hide the code after it"""
    lo, hi, _ = s.fn(sym["muldiv"])
    assert hi == sym["sw"] and "0 undecodable spots" in ask("status") and "reached by no code path" not in ask("status")


def test_a_jump_table_keeps_its_cases_in_one_function(s, sym):
    lo, hi, _ = s.fn(sym["sw"])
    assert lo == sym["sw"] and hi == sym["after_sw"]                            # a function only pointers lead to is not taken for a case
    assert s.fn(sym["c2"])[0] == sym["sw"]
    assert any(x[2] == LEA and lo <= x[1] < hi for x in s.ix.to(sym["table"]))  # the table is used with an index we do not know: listed as taken, not as read


def test_claims_need_both_readers(s, sym):
    reads = sorted(x[1] for x in s.ix.to(sym["g_value"]) if x[2] == READ)
    assert len(reads) >= 2
    t = ask("claim", f"reads {sym['g_value']:X} = " + " ".join(f"{x:X}" for x in reads))
    assert t.startswith("TRUE") and "both readers" in t, t
    assert ask("claim", f"reads {sym['g_value']:X} = " + " ".join(f"{x:X}" for x in reads[1:])).startswith("FALSE")
    calls = sorted(x[1] for x in s.ix.to(sym["calls_leaf"]) if x[2] in (CALL, JMP))
    t = ask("claim", f"callers {sym['calls_leaf']:X} = " + " ".join(f"{x:X}" for x in calls))
    assert len(calls) == 2 and t.startswith("TRUE") and "both readers list the same call sites" in t, t
    # hop ends by jumping to leaf_add. The second engine does not list such a jump, so a claim that includes it cannot be TRUE
    calls = sorted(x[1] for x in s.ix.to(sym["leaf_add"]) if x[2] in (CALL, JMP))
    t = ask("claim", f"callers {sym['leaf_add']:X} = " + " ".join(f"{x:X}" for x in calls))
    assert sym["hop"] in calls and t.startswith("CANNOT CHECK") and "the two readers disagree" in t, t


def test_gp_data_follows_the_owners_rule(s, sym, built, tmp_path):
    """TRUE needs the same gp offset in the second engine's C and exactly one place that sets gp"""
    assert s.img.gp() == (sym["small_a"] + 0x7FF0, 1, 0)
    site = sym["use_gp"]
    t = ask("claim", f"reads {sym['small_a']:X} = {site:X}")
    assert t.startswith("TRUE") and "both readers" in t, t
    assert "Set at 1 place(s)" in ask("status")
    b = bytearray(open(built["SLUS_000.01"], "rb").read())                       # the same program with a second place that sets gp
    at = 0x800 + sym["bios_puts"] - psxbuild.BASE
    b[at:at + 4] = struct.pack("<I", 0x3C1C8001)                                # lui gp, 0x8001
    p = tmp_path / "SLUS_000.02"
    p.write_bytes(b)
    old = os.getcwd()
    try:
        code, text = project(tmp_path, p)
        assert code == 0, text
        assert "CANNOT CHECK" in ask("status")
        assert ask("claim", f"reads {sym['small_a']:X} = {site:X}").startswith(("CANNOT CHECK", "FALSE"))
        assert not ask("claim", f"reads {sym['small_a']:X} = {site:X}").startswith("TRUE")
    finally:
        os.chdir(old)


def test_decompile_and_assembly(s, sym):
    t = ask("dec", f"{sym['calls_leaf']:X}")
    assert f"{sym['leaf_add']:x}" in t.lower() and "both engines agree" in t
    t = ask("asm", f"{sym['calls_leaf']:X}")
    assert f"jal {sym['leaf_add']:X}" in t and "returns to" in t
    t = ask("asm", f"{sym['gte']:X}")                                           # the 3D maths unit: Capstone knows two of these five
    assert "cop2 0x180001" in t and "ctc2 $0, $0" in t and "lwc2" in t and "swc2" in t and ".word" not in t
    t = ask("dec", f"{sym['gte']:X}")
    assert "asm { cop2 0x180001 }" in t and "asm { swc2 $14, 8($t0) }" in t and "asm { jr" not in t
    assert "psx-known-string" in ask("strings", "psx-known")


def test_save_writes_the_whole_game(game, s, sym, tmp_path):
    out = tmp_path / "out"
    assert "add_two" in ask("name", f"{sym['leaf_add']:X}", "add_two", "--why", "it returns the sum of its two numbers: run 2 3 gives 5")
    t = ask("save", out)
    assert "saved to" in t
    rows = [x.split("\t") for x in (out / "functions.tsv").read_text().splitlines()[1:]]
    assert {int(r[0], 16) for r in rows} == {sym[n] for n in FUNCS}
    file = {int(r[0], 16): out / r[8] for r in rows}
    assert "add_two(" in file[sym["tail"]].read_text()                                              # a saved name is used in the C of its callers
    assert all(r[4] in ("agree", "differ", "partial", "missing") for r in rows)
    code = file[sym["calls_leaf"]].read_text()
    assert "Calls: add_two" in code and "Both readers agree" in code
    assert "asm { cop2 0x180001 }" in file[sym["gte"]].read_text()
    assert f"{sym['leaf_add']:X}\tyours\t" in (out / "names.tsv").read_text().replace("add_two\t", "")
    assert f"{sym['leaf_add']:X}\tcall" in (out / "calls.tsv").read_text()
    assert "psx-known-string" in (out / "strings.tsv").read_text()
    assert "already has something in it" in ask("save", out)


def test_disc_images_are_refused(tmp_path):
    cue = tmp_path / "game.cue"
    cue.write_text('FILE "game.bin" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n')
    raw = tmp_path / "game.bin"
    raw.write_bytes(b"\0" + b"\xff" * 10 + b"\0" + bytes(2340))
    old = os.getcwd()
    os.chdir(tmp_path)
    try:
        for p in (cue, raw):
            code, text = cli.execute(["init", str(p)])
            assert code != 0 and "does not read disc images" in text and "SYSTEM.CNF" in text, text
    finally:
        os.chdir(old)


def test_damaged_files_are_refused_not_crashed(built, tmp_path):
    good = open(built["SLUS_000.01"], "rb").read()

    def head(**k):
        b = bytearray(good)
        for o, v in k.items():
            struct.pack_into("<I", b, int(o[1:], 16), v)
        return bytes(b)
    bad = {"cut.01": good[:0x900], "short.01": good[:0x40], "outside.01": head(x18=0x90000000), "huge.01": head(x1c=0x7FFFFFFC), "odd.01": head(x1c=0x801),
           "entry.01": head(x10=0x80000000), "nocode.01": good[:0x800] + bytes([0xFF]) * (len(good) - 0x800), "zero.01": head(x1c=0),
           # a start that calls the last of 53,248 functions that only return: every one of them is found, and that is too many to be a game
           "many.01": head(x10=0x80010000, x1c=0x68010)[:0x800] + struct.pack("<4I", 0x0C000000 | (0x80010000 + 0x68008) >> 2 & 0x03FFFFFF, 0, 0x03E00008, 0) + struct.pack("<II", 0x03E00008, 0) * 0xD000}
    old = os.getcwd()
    try:
        for n, b in bad.items():
            d = tmp_path / n
            d.mkdir()
            (d / n).write_bytes(b)
            os.chdir(d)
            code, text = cli.execute(["init", str(d / n)])
            assert code != 0 and len(text.strip().splitlines()) <= 2 and "Traceback" not in text, (n, text)
    finally:
        os.chdir(old)


def test_data_is_never_followed_as_code():
    """code_range: the code is what control reaches. A gap between two reached pieces is kept only when every path from it is real code"""
    nop, ret, bad = 0, 0x03E00008, 0xFFFFFFFF
    jal = lambda i: 0x0C000000 | (0x80010000 + 4 * i) >> 2 & 0x03FFFFFF           # noqa: E731
    #    0-1: data    2: start, calls 10    4: returns    6: never called (li v0,1; return)    10: the callee    12: data
    w = [bad, bad, jal(10), nop, ret, nop, 0x24020001, nop, ret, nop, ret, nop, bad]
    assert psx.code_range(w, 0x80010000, 0x80010008) == (2, 12, [])             # the uncalled function between them is code
    w[6] = bad                                                                  # the same stretch, but it does not decode: it is left alone
    assert psx.code_range(w, 0x80010000, 0x80010008) == (2, 12, [(6, 10)])


def test_a_file_built_to_waste_time_is_cut_short(monkeypatch):
    """gaps are tried only while a budget lasts. Past it they are left alone, and the code that was reached is still the answer"""
    nop, ret = 0, 0x03E00008
    jal = lambda i: 0x0C000000 | (0x80010000 + 4 * i) >> 2 & 0x03FFFFFF           # noqa: E731
    w = [jal(10), nop, ret, nop, 0x24020001, nop, ret, nop, nop, nop, ret, nop]
    assert psx.code_range(w, 0x80010000, 0x80010000) == (0, 12, [])
    monkeypatch.setattr(psx, "WORK", -1000)
    assert psx.code_range(w, 0x80010000, 0x80010000) == (0, 12, [(4, 10)])


def test_a_function_runs_in_the_emulator(s, sym):
    pytest.importorskip("unicorn")
    assert "returned 0x5 " in ask("run", f"{sym['leaf_add']:X}", "2", "3")
    assert "returned 0x33 " in ask("run", f"{sym['calls_calls_leaf']:X}", "1")       # (1+7)*3 + (2+7)*3
    assert "returned 0x25 " in ask("run", f"{sym['pick']:X}", "2")
    assert "returned 0x25 " in ask("run", f"{sym['sw']:X}", "2")                     # through the jump table
    assert "returned 0x30 " in ask("run", f"{sym['muldiv']:X}", "6")                 # 42 + 42 / 7
    assert "returned 0x1235 " in ask("run", f"{sym['use_gp']:X}")                    # small_a + 1, reached through gp
    t = ask("run", f"{sym['fill']:X}", "hex:0000000000000000", 8, 1)
    assert "0102030405060708" in t and '"region": "buffer"' in t, t
    t = ask("run", f"{sym['writes_value']:X}", "0x55667788")                         # memory the game writes is named by the console's own address
    assert f"{sym['g_value']:#x}" in t and "88776655" in t, t
    for n in ("gte", "bios_puts", "spin"):                                           # the 3D maths unit, the console's system code, a loop without end
        assert "DID NOT FINISH" in ask("run", f"{sym[n]:X}"), n
    assert ask("claim", f"emulate {sym['leaf_add']:X}(2, 3) = 5").startswith("TRUE")
    assert ask("claim", f"emulate {sym['leaf_add']:X}(2, 3) = 6").startswith("FALSE")
    assert ask("claim", f"emulate {sym['gte']:X}() = 1").startswith("CANNOT")
    assert "at most 4 arguments" in ask("run", f"{sym['leaf_add']:X}", "1", "2", "3", "4", "5")


def test_same_finds_the_rewrite_that_differs(s, sym):
    """mix_bad differs from mix only when the first number is negative"""
    pytest.importorskip("unicorn")
    assert "SAME on all" in ask("same", f"{sym['mix']:X}", f"{sym['mix']:X}", "-a", "i32,i32")
    code, t = cli.execute(["same", f"{sym['mix']:X}", f"{sym['mix_bad']:X}", "-a", "i32,i32"])
    assert code == 1 and "DIFFERENT" in t
    assert "not compared on console code" in ask("same", f"{sym['mix']:X}", f"{sym['mix']:X}", "-a", "i64,i32")
