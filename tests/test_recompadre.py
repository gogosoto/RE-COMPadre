"""Every expected answer here is known because we wrote the program being analysed (fixtures/known.c)."""
import io
import json
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures"))
from recompadre import claims, cli, mcp, zword  # noqa: E402
from recompadre.index import READ, WRITE, classify  # noqa: E402
from recompadre.pe import Image  # noqa: E402
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402
from recompadre.util import Fail, short  # noqa: E402


@pytest.fixture(scope="session")
def exe(tmp_path_factory):
    p = os.environ.get("RECOMPADRE_KNOWN_EXE")
    if p:
        return os.path.abspath(p)
    from build import build
    return build(str(tmp_path_factory.mktemp("exe") / "known.exe"))


@pytest.fixture(scope="session")
def proj(exe, tmp_path_factory):
    try:
        zword.find()
    except Fail:
        zword.fetch()
    d = tmp_path_factory.mktemp("proj")
    (d / "notes").mkdir()
    old = os.getcwd()
    os.chdir(d)
    code, text = cli.execute(["init", exe])
    assert code == 0, text
    cli.execute(["config", "notes", "notes"])
    yield d
    os.chdir(old)


@pytest.fixture(scope="session")
def s(proj):
    return Session(Project.find())


def ask(*a):
    code, text = cli.execute(list(a))
    assert code in (0, 1, 3), text
    return text


# ------------------------------------------------------------------ the gaps this tool exists to close
def test_vector_write_to_zero_filled_memory_is_found(s):
    r = s.addr("g_zero_block")
    assert s.img.off(r + 4096) is None                          # part of it has no bytes in the file
    rows = [x for x in s.refs(r) if x[2] == WRITE]
    assert len(rows) == 1 and rows[0][3] == 16 and s.fn(rows[0][1])[0] == s.addr("vector_write")


def test_zword_alone_is_silent_about_zero_filled_memory(s):
    """the reason the raw index exists; if zword ever fixes this, this test tells us"""
    r = s.addr("g_zero_counter")
    if s.img.off(r) is not None:
        pytest.skip("the linker gave this global bytes in the file")
    assert s.refs(r) and not s.z.refs(r)[0]


def test_vector_instructions_are_shown_not_left_blank(proj):
    t = ask("dec", "vector_write")
    assert "__opaque" not in t and "asm { vmov" in t and "g_zero_block" in t
    assert "01000000 00010000 02000000 00401000" in t          # the constant it copies
    assert "WARNING" in t


def test_vector_instruction_that_decides_a_branch_is_flagged(proj):
    assert "RESULT USED BY LOGIC" in ask("dec", "vector_logic")


def test_import_called_through_a_register_is_reported(proj):
    t = ask("callers", "GetTickCount")
    assert "load it into a register" in t and "register_calls" in t


def test_starting_inside_an_instruction_is_caught(s, proj):
    f = s.fn(s.addr("calls_leaf"))
    a = [x[0] for x in s.dis(f[0], None, f[1])]
    inside = next(x + 1 for x, y in zip(a, a[1:]) if y - x > 1)
    assert "NOT an instruction start" in ask("asm", f"{inside:X}", "-n", "2")


# ------------------------------------------------------------------ everyday questions
def test_callers_and_path(s, proj):
    direct, _, _ = s.call_sites(s.addr("leaf_add"))
    assert {s.fn(x[1])[0] for x in direct} == {s.addr("calls_leaf"), s.addr("vector_logic")}
    assert "calls_calls_leaf" in ask("path", "calls_calls_leaf", "leaf_add")


def test_tables_strings_and_bytes(proj):
    t = ask("bytes", "g_table", "24", "-t", "ptr")
    assert [t.index(x) for x in ("calls_leaf", "calls_calls_leaf", "register_calls")] == sorted(t.index(x) for x in ("calls_leaf", "calls_calls_leaf", "register_calls"))
    assert "text_user" in ask("strings", "recompadre-known")
    assert "no bytes in the file" in ask("bytes", "g_zero_counter") or "0" in ask("bytes", "g_zero_counter")


def test_every_answer_has_an_evidence_id_that_can_be_shown(proj):
    t = ask("xrefs", "leaf_add")
    eid = t[t.rindex("[E-") + 1:].split("]")[0]
    assert "references to" in ask("show", eid)
    assert "same question and same answer" in ask("xrefs", "leaf_add")


def test_both_engines_agree_on_the_test_program(proj):
    assert "PASSED" in ask("selftest", "--sample", "30", "--seed", "7")


# ------------------------------------------------------------------ claims
def test_true_claims(s):
    site = s.call_sites(s.addr("calls_leaf"))[0][0][1]
    ret = site + len(next(s.dis(site, 1))[1])
    for c in (f"calls {site:X} -> calls_leaf", f"returns {site:X} = {ret:X}", "emulate leaf_add(2, 3) = 5", "emulate leaf_add(-7, 3) = -4",
              "emulate calls_calls_leaf(1) = 28", "bytes k_params = 01000000 00010000 02000000 00401000", "function vector_write = vector_write",
              "import Sleep = Sleep"):
        v, why = claims.check(s, c)
        assert v == claims.TRUE, (c, why)


def test_false_claims_are_caught_and_corrected(s):
    site = s.call_sites(s.addr("calls_leaf"))[0][0][1]
    for c, say in ((f"calls {site:X} -> Sleep", "calls_leaf"), (f"calls {site + 1:X} -> calls_leaf", "middle"), ("callers leaf_add = none", "missing from the claim"),
                   ("emulate leaf_add(2, 3) = 6", "0x5"), ("writes g_zero_block = none", "missing"), ("bytes k_params = 02", "01"), ("import Sleep = CreateFileW", "Sleep")):
        v, why = claims.check(s, c)
        assert v == claims.FALSE and say in why, (c, v, why)


def test_what_cannot_be_known_is_not_called_true_or_false(s):
    assert claims.check(s, "emulate vector_write() = 0")[0] == claims.UNKNOWN
    f = s.fn(s.addr("through_table"))
    site = next(x[0] for x in s.dis(f[0], None, f[1]) if x[2].startswith(("jmp qword", "call qword", "jmp r", "call r")))
    assert claims.check(s, f"calls {site:X} -> calls_leaf")[0] == claims.UNKNOWN


@pytest.mark.parametrize("c", ["", "calls", "calls zz -> Sleep", "bytes 1000 = xyz", "frobnicate 1000 = 2", "callers leaf_add", "function 99999999 = 1000", "emulate leaf_add = 5"])
def test_unreadable_claims_are_errors(s, c):
    assert claims.check(s, c)[0] == claims.BAD


def test_check_fails_when_a_note_is_wrong(proj):
    n = proj / "notes" / "a.md"
    n.write_text("Leaf: `claim: emulate leaf_add(2, 3) = 5`.\n")
    assert cli.execute(["check"])[0] == 0
    n.write_text("Leaf: `claim: emulate leaf_add(2, 3) = 5`.\nclaim: callers leaf_add = none\n")
    code, text = cli.execute(["check"])
    assert code == 1 and "a.md:2" in text and "1 FALSE" in text
    n.write_text("claim: emulate vector_write() = 0\n")
    assert cli.execute(["check"])[0] == 0 and cli.execute(["check", "--strict"])[0] == 3
    n.unlink()


def test_notes_are_found_by_address(s, proj):
    n = proj / "notes" / "b.md"
    n.write_text(f"The leaf at 0x{s.addr('leaf_add'):X} adds.\n")
    assert "b.md:1" in ask("at", "leaf_add")
    n.unlink()


# ------------------------------------------------------------------ refusing bad input
def test_wrong_file_is_refused(exe, tmp_path, monkeypatch):
    p = tmp_path / "copy.exe"
    p.write_bytes(open(exe, "rb").read())
    monkeypatch.chdir(tmp_path)
    pr = Project.create(str(tmp_path))
    pr.add(str(p), "copy")
    b = bytearray(p.read_bytes())
    b[-1] ^= 1
    p.write_bytes(b)
    with pytest.raises(Fail, match="WRONG FILE"):
        Session(Project.find())


@pytest.mark.parametrize("data", [b"", b"MZ", b"\x7fELF" + b"\0" * 200, b"MZ" + b"\0" * 58 + struct.pack("<I", 0xFFFFFF) + b"\0" * 64])
def test_not_a_windows_program(tmp_path, data):
    p = tmp_path / "x.exe"
    p.write_bytes(data)
    with pytest.raises(Fail):
        Image(str(p))


def test_damaged_programs_never_crash(exe, tmp_path):
    import random
    good, rnd = open(exe, "rb").read(), random.Random(3)
    for i in range(150):
        b = bytearray(good)
        for _ in range(rnd.randrange(1, 12)):
            b[rnd.randrange(0, 0x600 if i % 2 else len(b))] = rnd.randrange(256)
        p = tmp_path / f"d{i}.exe"
        p.write_bytes(b)
        try:
            m = Image(str(p))
            m.imports(), m.exports(), m.unwind(), list(m.pointers())
        except Fail:
            pass


def test_mistyped_addresses_are_refused(s):
    for x in ("0x14000000100000", "nope", "FFFFFFFF"):
        with pytest.raises(Fail):
            s.addr(x)


# ------------------------------------------------------------------ small parts
def test_operand_kinds():
    assert classify("mov", "dword ptr [rip + 8], eax", 10) == (WRITE, 3)
    assert classify("vmovups", "ymm0, ymmword ptr [rip + 8]", 18) == (READ, 6)
    assert classify("cmp", "byte ptr [rip + 8], 0", 9)[0] == READ


def test_short_names():
    assert short("?Run@Engine@@QEAAXXZ") == "Engine::Run" and short("??1Engine@@QEAA@XZ") == "Engine::~Engine" and short("Sleep") == "Sleep"


def test_fetch_refuses_a_changed_archive(tmp_path):
    p = tmp_path / "z.zip"
    p.write_bytes(b"not the real one")
    with pytest.raises(Fail, match="REFUSED"):
        zword.fetch(str(p))


def test_mcp_session(proj):
    q = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
         {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "claim", "arguments": {"text": "emulate leaf_add(2, 3) = 5"}}},
         {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "dec", "arguments": {}}},
         {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "run", "arguments": {"function": "leaf_add", "args": ["-7", "3"]}}},
         {"jsonrpc": "2.0", "id": 6, "method": "nope"}]
    out = io.StringIO()
    mcp.serve(io.StringIO("not json\n" + "\n".join(map(json.dumps, q)) + "\n"), out)
    r = {x["id"]: x for x in map(json.loads, out.getvalue().splitlines())}
    assert len(r) == 7 and len(r[2]["result"]["tools"]) == len(mcp.TOOLS)
    assert r[3]["result"]["content"][0]["text"].startswith("TRUE")
    assert r[4]["result"]["isError"] and "signed 32-bit number: -4" in r[5]["result"]["content"][0]["text"] and r[6]["error"]["code"] == -32601


def test_every_mcp_tool_builds_a_valid_command():
    sample = {"string": "1", "integer": 3, "boolean": True, "array": ["1"]}
    for n, (_, props, _, _) in mcp.TOOLS.items():
        args = {k: (v["enum"][0] if "enum" in v else sample[v["type"]]) for k, v in props.items()}
        assert cli.parser().parse_args(mcp.to_argv(n, args)).cmd == n


def test_a_range_that_ends_inside_an_instruction_is_not_called_bad_code(s):
    f = s.fn(s.addr("calls_leaf"))
    a = [x[0] for x in s.dis(f[0], None, f[1])]
    cut = next(y - 1 for x, y in zip(a, a[1:]) if y - x > 1)
    assert not any("<<<" in x[2] for x in s.dis(f[0], None, cut))
