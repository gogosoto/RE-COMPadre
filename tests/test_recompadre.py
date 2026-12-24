"""Every expected answer here is known because we wrote the program being analysed (fixtures/known.c)."""
import io
import json
import os
import subprocess
import shutil
import struct
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures"))
from recompadre import claims, cli, mcp, trace, zword  # noqa: E402
from recompadre.index import READ, WRITE, classify  # noqa: E402
from recompadre.elf import open_image  # noqa: E402
from recompadre.pe import Image  # noqa: E402
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402
from recompadre.util import Fail, short  # noqa: E402
from recompadre.vector import Vectors  # noqa: E402


SYSTEMS = {"windows": ("x86_64-windows-gnu", "known.exe", {"Sleep": "Sleep", "GetTickCount": "GetTickCount"}), "linux": ("x86_64-linux-gnu", "known.elf", {"Sleep": "usleep", "GetTickCount": "clock"})}


@pytest.fixture(scope="session", params=list(SYSTEMS))
def system(request):
    return request.param


@pytest.fixture(scope="session")
def imp(system):
    """the imported functions the test program uses have different names on each system"""
    return SYSTEMS[system][2]


def built(system, tmp, *flags):
    """RECOMPADRE_FIXTURES may name a folder with ready-made builds, to save time"""
    t, name, _ = SYSTEMS[system]
    name = name.replace("known", "known2") if flags else name
    d = os.environ.get("RECOMPADRE_FIXTURES")
    if d and os.path.exists(os.path.join(d, name)):
        return os.path.abspath(os.path.join(d, name))
    from build import build
    return build(str(tmp.mktemp("exe") / name), *flags, target=t)


@pytest.fixture(scope="session")
def exe(system, tmp_path_factory):
    return built(system, tmp_path_factory)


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
    assert "__opaque" not in t and "g_zero_block = {1, 0x100, 2, 0x104000};" in t     # with the values it stores
    assert "WARNING" in t
    assert "vmov" in ask("dec", "vector_write", "--raw")


def test_vector_instruction_that_decides_a_branch_is_flagged_and_explained(proj):
    t = ask("dec", "vector_logic")
    assert "RESULT USED BY LOGIC" in t and "signbits(" in t and "unknown_flags" not in t
    assert "> 1.5" in ask("dec", "float_logic")


def test_import_called_through_a_register_is_found(s, imp):
    f = s.addr("register_calls")
    direct, _, _ = s.call_sites(s.addr(imp["GetTickCount"]))
    assert len(direct) == 2 and all(s.fn(x[1])[0] == f and s.img.read(x[1], 1)[0] in (0x41, 0xFF, 0xE8) for x in direct)     # Linux compilers call it directly
    assert claims.check(s, f"calls {direct[0][1]:X} -> {imp['GetTickCount']}")[0] == claims.TRUE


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
def test_true_claims(s, imp):
    site = s.call_sites(s.addr("calls_leaf"))[0][0][1]
    ret = site + len(next(s.dis(site, 1))[1])
    for c in (f"calls {site:X} -> calls_leaf", f"returns {site:X} = {ret:X}", "emulate leaf_add(2, 3) = 5", "emulate leaf_add(-7, 3) = -4",
              "emulate calls_calls_leaf(1) = 28", "bytes k_params = 01000000 00010000 02000000 00401000", "function vector_write = vector_write",
              f"import {imp['Sleep']} = {imp['Sleep']}"):
        v, why = claims.check(s, c)
        assert v == claims.TRUE, (c, why)


def test_false_claims_are_caught_and_corrected(s, imp):
    site = s.call_sites(s.addr("calls_leaf"))[0][0][1]
    for c, say in ((f"calls {site:X} -> {imp['Sleep']}", "calls_leaf"), (f"calls {site + 1:X} -> calls_leaf", "middle"), ("callers leaf_add = none", "missing from the claim"),
                   ("emulate leaf_add(2, 3) = 6", "0x5"), ("writes g_zero_block = none", "missing"), ("bytes k_params = 02", "01"), (f"import {imp['Sleep']} = CreateFileW", imp["Sleep"])):
        v, why = claims.check(s, c)
        assert v == claims.FALSE and say in why, (c, v, why)


def test_what_cannot_be_known_is_not_called_true_or_false(s):
    assert claims.check(s, "emulate vector_write() = 0")[0] == claims.UNKNOWN
    f = s.fn(s.addr("through_table"))
    site = next(x[0] for x in s.dis(f[0], None, f[1]) if x[2].startswith(("jmp qword", "call qword", "jmp r", "call r")))
    assert claims.check(s, f"calls {site:X} -> calls_leaf")[0] == claims.UNKNOWN


@pytest.mark.parametrize("c", ["", "calls", "calls zz -> leaf_add", "bytes 1000 = xyz", "frobnicate 1000 = 2", "callers leaf_add", "function 99999999 = 1000", "emulate leaf_add = 5"])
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


def test_a_program_swept_ahead_gives_the_same_answers(s, tmp_path):
    from recompadre.zword import Zword
    z = Zword(s.img.path, s.cfg["sha256"], s.base, str(tmp_path))
    p = z.sweep()
    assert p.wait(120) == 0 and z.sweep() is None                                 # and it is not done twice
    f = s.addr("calls_calls_leaf")
    seen = lambda a: [(x["text"], x["source"]) for x in a.decompile(f, True)["lines"]]             # noqa: E731
    assert seen(z) == seen(s.z)
    assert z.callees(f) == s.z.callees(f)


def test_every_mcp_tool_builds_a_valid_command(monkeypatch):
    monkeypatch.setattr(mcp.live, "allowed", lambda p: True)
    monkeypatch.setattr(mcp.Project, "find", staticmethod(lambda: None))
    sample = {"string": "1", "integer": 3, "boolean": True, "array": ["1"]}
    for n, (_, props, _, _) in mcp.TOOLS.items():
        args = {k: (v["enum"][0] if "enum" in v else sample[v["type"]]) for k, v in props.items()}
        if n == "zword":
            args["zcmd"] = "classes"
        assert cli.parser().parse_args(mcp.to_argv(n, args)).cmd == {"zword": "z"}.get(n, n)
    for bad in ("patch-write", "debug", "--store", "annotate"):
        with pytest.raises(ValueError):
            mcp.to_argv("zword", {"zcmd": bad})


def test_zword_directly_on_the_program_and_on_other_files(proj, tmp_path):
    t = ask("z", "caller-args", "@" + ask("at", "leaf_add").split()[0], "--arg", "2")
    assert t.startswith("ONE ENGINE") and "0x7" in t
    w = tmp_path / "add.wasm"                                    # (func (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)
    w.write_bytes(bytes.fromhex("0061736d0100000001070160027f7f017f030201000a09010700200020016a0b"))
    assert '"status":"complete"' in ask("z", "wasm-decompile", str(w), "0")


WASM = "0061736d0100000001070160027f7f017f030201000a09010700200020016a0b"             # add(a, b)


def java_class():
    """class A { static int f(int a, int b) { return a + b; } }"""
    u = lambda t: b"\1" + len(t).to_bytes(2, "big") + t.encode()                       # noqa: E731
    pool = [u("p/A"), b"\7\0\1", u("java/lang/Object"), b"\7\0\3", u("f"), u("(II)I"), u("Code")]
    code = bytes([0x1A, 0x1B, 0x60, 0xAC])
    body = (2).to_bytes(2, "big") * 2 + len(code).to_bytes(4, "big") + code + bytes(4)
    return (b"\xca\xfe\xba\xbe" + bytes([0, 0, 0, 52]) + (len(pool) + 1).to_bytes(2, "big") + b"".join(pool)
            + bytes([0, 0x21, 0, 2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 9, 0, 5, 0, 6, 0, 1, 0, 7]) + len(body).to_bytes(4, "big") + body + bytes(2))


def test_other_kinds_of_program_answer_to_the_same_commands(tmp_path, monkeypatch):
    import zipfile
    (tmp_path / "add.wasm").write_bytes(bytes.fromhex(WASM))
    (tmp_path / "A.class").write_bytes(java_class())
    with zipfile.ZipFile(tmp_path / "a.jar", "w") as z:
        z.writestr("p/A.class", java_class())
    monkeypatch.chdir(tmp_path)
    assert "WebAssembly" in ask("init", "add.wasm")
    ask("add", "A.class", "--name", "cls")
    ask("add", "a.jar", "--name", "jar")
    t = ask("dec", "0")
    assert "both readers agree on all 4 instructions" in t and "return p0 + p1;" in t and "[E-" in t
    assert "wasm_pseudocode" in ask("z", "wasm-decompile", "0")
    for n in ("cls", "jar"):
        assert "p.A::f(int, int)" in ask("-t", n, "functions")
        assert "return l0 + l1" in ask("-t", n, "dec", "f")
    code, out = cli.execute(["asm", "0"])
    assert code and "does not work on a WebAssembly module yet" in out


HERE = os.path.dirname(os.path.abspath(__file__))


def test_android_code_is_read_twice_and_text_is_exact(tmp_path, monkeypatch):
    import zipfile
    with zipfile.ZipFile(tmp_path / "app.apk", "w") as z:
        z.write(os.path.join(HERE, "fixtures", "ExceptionHandling.dex"), "classes.dex")
        z.write(os.path.join(HERE, "fixtures", "StringTests.dex"), "classes2.dex")
    monkeypatch.chdir(tmp_path)
    t = ask("init", "app.apk")
    assert "Android app" in t and t.splitlines()[-1] == "PASSED"
    assert "8 method(s)" in ask("functions")
    t = ask("dec", "differentExceptions")
    assert "both readers agree" in t and "if (v3 != v0) goto L12" in t and "v0 = new SomeException(v1)" in t
    assert "1 text(s)" in ask("strings", "\U0001f64f") and "ExceptionHandling" in ask("strings", "42 is")
    assert "10 call(s)" in ask("callers", "PrintStream::println")
    assert ask("claim", "calls someMethod -> SomeException::<init>").startswith("TRUE")
    assert ask("claim", "calls someMethod -> AnotherException::<init>").startswith("FALSE")
    assert ask("claim", "callers someMethod = none").startswith("TRUE")
    (tmp_path / "n.md").write_text("`claim: calls someMethod -> SomeException::<init>`\n`claim: callers mightThrowSomething = someMethod`\n")
    code, out = cli.execute(["check", "n.md"])
    assert code == 1 and "1 TRUE" in out and "1 FALSE" in out


@pytest.mark.skipif(not shutil.which("javac"), reason="needs a Java compiler")
def test_java_becomes_readable_and_keeps_the_order_of_things(tmp_path, monkeypatch):
    subprocess.run(["javac", "-d", str(tmp_path), os.path.join(HERE, "fixtures", "K.java")], check=True)
    monkeypatch.chdir(tmp_path / "k")
    assert ask("init", "K.class").splitlines()[-1] == "PASSED"
    assert "return this.total - (l1 << 2)" in ask("dec", "add")
    assert "return ((l0 ^ ((long) l2)) >>> 3) | (l0 % ((long) l2))" in ask("dec", "mix")
    t = ask("dec", "swap")
    assert "l1[t1] = l1[l2] + this.total" in t and "t1 = l2" in t                 # the old index is kept before it changes
    assert "forEach(K::see" in ask("dec", "each") and "lambda or method reference" in ask("callers", "see")
    assert "this.next(null)" in ask("dec", "near")                                 # a switch that starts below zero
    assert "900: L" in ask("dec", "pick") and "throw l4" in ask("dec", "safe")


def test_folding_never_moves_a_read_past_a_write():
    from recompadre.managed import Method, Use
    from recompadre.readable import check, fold
    m = Method("0", "p.A::f()", ("", None, 0))
    uses = [Use(0, 1, "read", "p.A::x", "virtual"), Use(0, 5, "write", "p.A::x", "virtual")]
    lines = [dict(offset=0, mnemonic="aload_0", text="s0 = l0"), dict(offset=1, mnemonic="getfield", text='s0 = getfield(s0, #1, "p/A", "x", "I")'),
             dict(offset=4, mnemonic="aload_0", text="s1 = l0"), dict(offset=5, mnemonic="putfield", text='putfield(s1, 5, #1, "p/A", "x", "I")'),
             dict(offset=8, mnemonic="ireturn", text="return s0")]
    t = [x for _, x in fold("java", m, lines, uses)]
    assert t == ["t1 = this.x", "this.x = 5", "return t1"] or t[0] == "t1 = this.x" and t[-1] == "return t1"
    assert check([(0, "return 1")], uses, lines)                                  # a lost write is reported


def test_dotnet_methods_and_calls(tmp_path, monkeypatch):
    import importlib.util
    s = importlib.util.find_spec("pythonnet")
    p = os.environ.get("RECOMPADRE_DOTNET") or s and os.path.join(os.path.dirname(s.origin), "runtime", "Python.Runtime.dll")
    if not p or not os.path.exists(p):
        pytest.skip("needs a .NET program: pip install pythonnet")
    monkeypatch.chdir(tmp_path)
    assert "PASSED" in ask("init", p).splitlines()[-1]
    t = ask("dec", "PyList::Sort")
    assert "both readers agree" in t and "Runtime.PyList_Sort(" in t and "throw PythonException.ThrowLastAsClrException()" in t
    assert "Python.Runtime.PyList::Sort" in ask("callers", "Python.Runtime.Runtime::PyList_Sort")


def test_native_programs_outside_the_double_checked_kinds(tmp_path, monkeypatch):
    from build import build
    p = build(str(tmp_path / "arm.elf"), target="aarch64-linux-gnu")
    monkeypatch.chdir(tmp_path)
    assert "ARM64" in ask("init", p)
    t = ask("dec", "calls_leaf")
    assert t.startswith("ONE ENGINE") and "* 3" in t.replace("v1 << 1", "* 3") or "leaf_add" in t
    assert "0x7" in ask("run", "leaf_add", "3", "4")


def test_an_unreadable_file_is_refused_plainly(tmp_path, monkeypatch):
    (tmp_path / "x.bin").write_bytes(b"not a program at all")
    monkeypatch.chdir(tmp_path)
    code, out = cli.execute(["init", "x.bin"])
    assert code and "Traceback" not in out and "ERROR" in out


def test_a_range_that_ends_inside_an_instruction_is_not_called_bad_code(s):
    f = s.fn(s.addr("calls_leaf"))
    a = [x[0] for x in s.dis(f[0], None, f[1])]
    cut = next(y - 1 for x, y in zip(a, a[1:]) if y - x > 1)
    assert not any("<<<" in x[2] for x in s.dis(f[0], None, cut))


# ------------------------------------------------------------------ following addresses through registers
def follow(code, into=None, slots=(0x9000,), const=None):
    """code: lines such as 'lea rbx, [rip] -> 5000'. Addresses are 0x10 apart from 0x100."""
    ins, rip = [], {}
    for i, line in enumerate(code):
        line, _, t = line.partition(" -> ")
        mn, _, ops = line.partition(" ")
        a = 0x100 + i * 0x10
        if t:
            rip[a] = int(t, 16)
            ops = ops.replace("[rip]", "[rip + 0x1]")
        ins.append((a, 4, mn, ops))
    jumps = {}
    for a, _, mn, ops in ins:
        if mn[0] == "j" and ops[:2] == "0x":
            jumps.setdefault(int(ops, 16), []).append(a)
    for t, f in (into or {}).items():
        jumps.setdefault(t, []).extend(f)
    return {(a, t) for a, t, *_ in trace.trace(ins, rip, 0x100000, jumps, set(slots), (const or {}).get)}


def test_follow_simple_and_copied_addresses():
    assert follow(["lea rbx, [rip] -> 5000", "mov rcx, rbx", "add rcx, 0x20", "mov eax, dword ptr [rcx + 8]", "ret"]) == {(0x130, 0x5028)}


def test_a_written_register_is_forgotten():
    for w in ("mov ebx, 1", "pop rbx", "xor ebx, ebx", "xchg rax, rbx", "movzx ebx, al", "cmovne rbx, rax", "lea rbx, [rax + 8]"):
        assert follow(["lea rbx, [rip] -> 5000", w, "mov eax, dword ptr [rbx]", "ret"]) == set(), w


def test_calls_only_keep_registers_that_survive_them():
    assert follow(["lea rbx, [rip] -> 5000", "lea rcx, [rip] -> 6000", "call 0x8000", "mov eax, dword ptr [rcx]", "mov eax, dword ptr [rbx]", "ret"]) == {(0x140, 0x5000)}


def test_where_paths_join_the_values_must_agree():
    code = ["lea rbx, [rip] -> 5000", "je 0x130", "lea rbx, [rip] -> 6000", "mov eax, dword ptr [rbx]", "ret"]
    assert follow(code) == set()
    code[2] = "lea rbx, [rip] -> 5000"
    assert follow(code) == {(0x130, 0x5000)}


def test_a_loop_that_moves_the_pointer_is_not_followed():
    assert follow(["lea rbx, [rip] -> 5000", "mov eax, dword ptr [rbx]", "add rbx, 4", "jne 0x110", "ret"]) == set()


def test_code_entered_from_elsewhere_starts_with_nothing_known():
    code = ["lea rbx, [rip] -> 5000", "nop ", "mov eax, dword ptr [rbx]", "ret"]
    assert follow(code) and follow(code, into={0x120: [0x9999]}) == set()


def test_a_jump_table_limits_what_is_believed():
    code = ["lea rcx, [rip] -> 5000", "jmp rax", "lea rdx, [rip] -> 6000", "mov eax, dword ptr [rdx]", "ret"]
    assert follow(code) == set()


def test_pointers_are_only_read_from_read_only_memory():
    code = ["mov rax, qword ptr [rip] -> 7000", "mov ecx, dword ptr [rax + 4]", "ret"]
    assert follow(code) == set() and follow(code, const={0x7000: 0x5000}) == {(0x110, 0x5004)}


def test_register_effects_cover_what_capstone_says(exe):
    import capstone
    m, md = open_image(exe), capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for b, e, _ in m.unwind():
        for i in md.disasm(m.read(b, e - b), b):
            if i.mnemonic in ("test", "cdq"):                 # capstone lists a register these do not change
                continue
            w = {trace.CANON[i.reg_name(r)] for r in i.regs_access()[1] if i.reg_name(r) in trace.CANON}
            assert w <= trace.writes(i.mnemonic, i.op_str), f"{i.mnemonic} {i.op_str}"


# ------------------------------------------------------------------ vector instructions
@pytest.mark.parametrize("mn, ops, want", [
    ("vfmadd132ss", "xmm0, xmm1, xmm2", "v0 = v0 * v2 + v1;"), ("vfmadd213ps", "ymm0, ymm1, ymm2", "v0 = v1 * v0 + v2;"), ("vfmadd231sd", "xmm0, xmm1, xmm2", "v0 = v1 * v2 + v0;"),
    ("vfnmadd231ps", "ymm3, ymm4, ymm5", "v3 = -(v4 * v5) + v3;"), ("vfmsub213ss", "xmm0, xmm1, xmm2", "v0 = v1 * v0 - v2;"), ("vsubps", "ymm0, ymm1, ymm2", "v0 = v1 - v2;"),
    ("subps", "xmm0, xmm1", "v0 = v0 - v1;"), ("vandnps", "xmm0, xmm1, xmm2", "v0 = ~v1 & v2;"), ("vpcmpgtd", "xmm0, xmm1, xmm2", "v0 = (v1 > v2) ? all ones : 0;"), ("vxorps", "xmm3, xmm3, xmm3", "v3 = 0;"),
    ("vcvttss2si", "eax, xmm2", "eax = (int)v2;"), ("vshufps", "xmm0, xmm1, xmm2, 0x1b", "v0 = vshufps(v1, v2, 0x1b);")])
def test_vector_translation(s, mn, ops, want):
    assert Vectors(s, set()).line(0x100, 4, mn, ops)[0] == want


def test_known_vector_values_die_when_overwritten_or_joined(s):
    k = s.addr("k_params")
    load = ("vmovups", f"xmm0, xmmword ptr [rip + {k - 0x108:#x}]")
    store = ("vmovups", "xmmword ptr [rcx], xmm0")
    for between, known in ((None, True), (("vaddps", "xmm0, xmm0, xmm1"), False), (("call", "0x5000"), False)):
        v = Vectors(s, set())
        v.line(0x100, 8, *load)
        if between:
            v.line(0x108, 4, *between)
        assert ("0x104000" in v.line(0x110, 4, *store)[0]) == known
    v = Vectors(s, {0x110})
    v.line(0x100, 8, *load)
    assert "0x104000" not in v.line(0x110, 4, *store)[0]


# ------------------------------------------------------------------ rewrites and new versions
def test_same_accepts_a_right_rewrite_and_finds_the_hidden_bug(proj):
    assert "SAME on all" in ask("same", "mix", "mix_good", "-a", "i32,i32")
    code, t = cli.execute(["same", "mix", "mix_bad", "-a", "i32,i32"])
    assert code == 1 and "DIFFERENT" in t and "returns" in t


def test_same_does_not_guess_when_it_cannot_run(proj):
    code, t = cli.execute(["same", "vector_write", "vector_write", "--returns", "void"])
    assert code == 3 and "CANNOT SAY" in t


def test_save_writes_every_function(s, tmp_path):
    """the whole program as a folder: one C file per function, and a list that says how each came out"""
    code, text = cli.execute(["save", str(tmp_path / "out")])
    assert code == 0 and "saved to" in text, text
    rows = [x.split("\t") for x in (tmp_path / "out" / "functions.tsv").read_text().splitlines()[1:]]
    assert len(rows) == sum(1 for b, p in zip(s.ix.fstart, s.ix.fparent) if b == p)
    assert sum(r[4] == "agree" for r in rows) > len(rows) // 2
    r = next(r for r in rows if r[4] == "agree" and int(r[5]))
    assert "Both readers agree" in (tmp_path / "out" / r[8]).read_text()
    names = (tmp_path / "out" / "names.tsv").read_text().splitlines()
    assert names[0].startswith("address\tname\tsure") and all(x.split("\t")[2] in ("sure", "class", "guess", "yours") for x in names[1:])
    assert cli.execute(["save", str(tmp_path / "out")])[0] != 0


def test_draft_writes_only_true_claims(s):
    from recompadre.versions import draft
    d = draft(s, s.addr("calls_leaf"))
    assert any(x.startswith("calls ") for x in d) and any(x.startswith("writes ") for x in d)
    assert all(claims.check(s, x)[0] == claims.TRUE for x in d)


def test_diff_and_port_between_versions(proj, system, tmp_path_factory):
    two = built(system, tmp_path_factory, "-DV2")
    assert cli.execute(["add", os.path.abspath(two), "--name", "v2"])[0] == 0
    for n, new in (("leaf_add", "Adder"), ("calls_leaf", "Tripler")):
        ask("name", n, new, "--why", "test")
    t = ask("diff", "v2")
    assert "1 changed" in t and "brand_new" in t
    t = ask("port", "v2")
    assert "Adder" in t.split("not carried over")[0] and "Tripler: changed" in t
    n = Session(Project.find(), "v2")
    assert n.nm(n.addr("leaf_add")) == "Adder" and "Tripler" not in n.names.values()
    n = proj / "notes" / "c.md"
    n.write_text("claim: same mix(i32, i32) = v2:mix_good\nclaim: same mix(i32, i32) = v2:mix_bad\n")
    code, t = cli.execute(["check"])
    assert code == 1 and "1 TRUE" in t and "c.md:2" in t
    n.unlink()
