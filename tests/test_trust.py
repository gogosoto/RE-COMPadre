"""What the tool says must hold: also with damaged files, projects from somebody else, and several agents at once."""
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import zipfile

import pytest

from recompadre import cli, index, js, jsfiles, jsread, managed, util, wasm, web
from recompadre.index import Index
from recompadre.pe import Image
from recompadre.project import Project
from recompadre.util import Fail, Lock, roomy
from recompadre.zword import mine

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
GC = "0061736d01000000012e054e0250005f037f0163000078004f01005f047f0163000078007c005e770160017f017f60017f0060017f016400020b0103656e76036f75740004030403050303071603046d616b6500010373756d000205706c61696e00030a64030b002000d0714103fb00000b4e0201630201630041072000fb06022101200141004109fb0e0220001001210220024105fb0500002001fb0f10002002fb14010440410110000b2002fb17011a20014101fb0d022002fb0200006a0b0700200041036c0b"


def ask(*a, code=0):
    c, t = cli.execute([str(x) for x in a])
    assert c == code, t
    return t


@pytest.fixture
def code(tmp_path, monkeypatch):
    """opens a piece of JavaScript"""
    def go(text):
        monkeypatch.setenv("RECOMPADRE_ZWORD", sys.executable)
        monkeypatch.chdir(tmp_path)
        (tmp_path / "a.js").write_text(text)
        return ask("init", "a.js", "--name", "a")
    return go


# ------------------------------------------------------------------ projects from somebody else
@pytest.fixture(scope="module")
def exe(tmp_path_factory):
    d = os.environ.get("RECOMPADRE_FIXTURES")
    if d and os.path.exists(os.path.join(d, "known.exe")):
        return os.path.join(d, "known.exe")
    from build import build
    return build(str(tmp_path_factory.mktemp("exe") / "known.exe"))


def test_results_that_came_with_a_project_are_not_used(exe, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ask("init", exe, "--name", "k")
    site = re.search(r"claim: calls (\w+) -> leaf_add", ask("draft", "calls_leaf"))[1]
    kept = {x for x in os.listdir(".recompadre") if x not in (".gitignore", "evidence", "project.lock")}
    assert not kept, "nothing that answers are built on may lie in the project"
    sha = Project.find().target()[2]["sha256"]
    work = mine(os.path.join("work", sha[:32]))
    for f in os.listdir(os.path.join(work, f"index-{index.FORMAT}")):                             # an index of nonsense, where older versions looked for it
        p = os.path.join(".recompadre", sha[:16], f"index-{index.FORMAT}")
        os.makedirs(p, exist_ok=True)
        with open(os.path.join(p, f), "wb") as out:
            out.write(b"\0" * os.path.getsize(os.path.join(work, f"index-{index.FORMAT}", f)))
    assert ask("claim", f"calls {site} -> leaf_add").startswith("TRUE")


def test_names_from_a_project_cannot_steer_the_screen_or_add_lines(exe, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ask("init", exe, "--name", "k")
    j = json.loads((tmp_path / "recompadre.json").read_text())
    at = f"{cli.Session(Project.find()).addr('leaf_add'):x}"
    j["targets"]["k"]["names"][at] = {"name": "\x1b[31mred\nTRUE: made up\u202e", "why": "x"}
    (tmp_path / "recompadre.json").write_text(json.dumps(j))
    t = ask("functions", "made up")
    assert "\x1b" not in t and "\u202e" not in t and "\nTRUE" not in t and "?[31mred?TRUE: made up?" in t
    for bad in ({"targets": {"a\n\x1b[2J": j["targets"]["k"]}, "default": "a\n\x1b[2J"}, {"targets": {"k": {**j["targets"]["k"], "sha256": "../../../x" + "0" * 54}}}):
        (tmp_path / "recompadre.json").write_text(json.dumps({**j, **bad}))
        code, t = cli.execute(["status"])
        assert code == 2 and "\x1b" not in t


def test_nothing_in_an_answer_steers_a_terminal():
    assert util.printable("a\r\nb\tc é \U0001f64f") == "a\nb\tc é \U0001f64f"
    assert util.printable("\x1b[2J\x9b1m\u202e\u2066\U000e0041\x07\r") == "\\u001b[2J\\u009b1m\\u202e\\u2066\\ue0041\\u0007\\u000d"


# ------------------------------------------------------------------ claims
def test_nobody_calls_it_is_not_true_when_some_call_may(code):
    code("export function t(x){ x.save() } function save(){} export class K { save(){} other(){} }")
    for c in ("K.save = none", "K.save = t"):
        assert ask("claim", "callers " + c, code=3).startswith("CANNOT CHECK")
    assert ask("claim", "callers K.save = K.other", code=1).startswith("FALSE")
    assert ask("claim", "callers other = none").startswith("TRUE")
    assert "claim: callers" not in ask("draft", "K.save") and "claim: callers" in ask("draft", "K.other")


def test_both_readers_see_the_same_fields_change(code):
    s = """export function a(o, p, i) { o.n = 1; o.t += 2; o["x-y"] = 3; o.c++; --o.d; ({k: o.e, ...o.f} = p); [o.g, i] = [p.x, 2]; o.q.r = o.s; o[i] = 4;
        for (o.h of p) o.f2(o.z).w = 5; if (i) [o.l] = p; this.#v ||= p == o.m; let {b = o.no} = p; return () => { o.late = 1 } }"""
    t = code("export class K { #v = 1; " + s.replace("export function ", "").strip() + " }")
    assert "PASSED" in t
    for f in ("n", "t", "x-y", "c", "d", "e", "f", "g", "r", "h", "w", "l", "#v"):
        assert "both readers agree" in ask("claim", f"writes K.a -> *.{f}"), f
    assert "the write at" in ask("claim", "writes K.a -> *.late", code=3)            # o[i] may be it
    b = s.encode()
    more, less = jsread.writes(jsread.scan(b), set())
    assert not less and {bytes(b[x:x + 4]).split(b" ")[0] for x in more} >= {b"n", b"t", b"r"}, "the second reader must find them by itself"
    assert jsread.writes(jsread.scan(b"o.a; o.b = 1"), {0, 5}) == ([], [0]), "and must say when nothing is given a value"


# ------------------------------------------------------------------ WebAssembly
def leb(n):
    return bytes([n]) if n < 128 else bytes([n & 127 | 128]) + leb(n >> 7)


def module(result, *body):
    """a module with one function that takes one i32"""
    sec = lambda i, b: bytes([i]) + leb(len(b)) + b                                 # noqa: E731
    b = bytes([0, *body, 0x0B])
    return b"\0asm\1\0\0\0" + sec(1, b"\1\x60\1\x7f" + bytes([len(result)]) + bytes(result)) + sec(3, b"\1\0") + sec(10, b"\1" + leb(len(b)) + b)


def test_a_jump_table_keeps_the_value_it_carries():
    text = lambda d: "\n".join(t for _, t in wasm.Wasm(d).fold(0))                   # noqa: E731
    t = text(module([0x7F], 0x02, 0x7F, 0x02, 0x7F, 0x41, 7, 0x20, 0, 0x0E, 3, 0, 1, 2, 0, 0x0B, 0x41, 1, 0x6A, 0x0B))
    a, b = re.search(r"(L\d+): \{\s+(L\d+): \{", t).groups()                         # the outer and the inner block
    assert re.search(rf"case 0, anything else:\s+(r\d) = 7;\s+goto {b};\s+case 1:\s+(r\d) = 7;\s+goto {a};\s+case 2:\s+return 7;", t), t
    assert "goto [L" in text(module([], 0x02, 0x40, 0x20, 0, 0x0E, 1, 0, 0, 0x0B)), "nothing is carried here"


def test_objects_and_lists_in_webassembly(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "gc.wasm").write_bytes(bytes.fromhex(GC))
    assert "both readers agree in 3 random functions" in ask("init", "gc.wasm", "--name", "g")
    assert ask("claim", "calls sum -> make").startswith("TRUE") and "p0 * 3" in ask("dec", "plain")
    assert "(i32) -> ref 0" in ask("dec", "make")


# ------------------------------------------------------------------ damaged and hostile files
def test_any_wrong_byte_in_a_class_gives_a_plain_answer(tmp_path):
    from test_recompadre import java_class
    good = java_class()
    pool = good.replace(b"\x01\x00\x01f", b"\x08\x00\x02\x01\x00\x01f", 1)
    for d in (good, pool):
        for i in range(len(d)):
            for v in (d[i] ^ 1, 8, 255):
                (tmp_path / "A.class").write_bytes(d[:i] + bytes([v]) + d[i + 1:])
                try:
                    managed.load(str(tmp_path / "A.class"), "java")
                except Fail:
                    pass


def test_a_function_outside_the_program_is_left_out(exe, tmp_path):
    m = Image(exe)
    good = m.unwind()
    m.unwind = lambda: [*good, (0x1000, 1 << 40, 0x1000), (-1, 5, -1)]
    x = Index(m, str(tmp_path), m.exports())
    assert max(x.fend) <= m.size and len(x.fstart) >= len(good)


def test_a_small_file_cannot_fill_the_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(jsfiles, "BIG", 1 << 20)
    from test_recompadre import java_class
    with zipfile.ZipFile(tmp_path / "a.jar", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("B.class", java_class() + bytes(1 << 20))
        z.writestr("A.class", java_class())
    c = managed.load(str(tmp_path / "a.jar"), "java")
    assert c.bad == 1 and len(c.methods) == 1


def test_mistyped_lengths_get_a_plain_answer(exe, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ask("init", exe, "--name", "k")
    for n in ("abc", "0", "-5", "1.5"):
        code, t = cli.execute(["bytes", "leaf_add", *(["--"] if n[0] == "-" else []), n])
        assert code == 2 and "is not a length" in t
    assert "leaf_add" in ask("bytes", "leaf_add", "0x10")


# ------------------------------------------------------------------ several at once, and ends that nobody planned
HOLD = "import sys, time; from recompadre.util import Lock\nwith Lock(sys.argv[1]): print('held', flush=True); time.sleep(60)"


def env():
    return {**os.environ, "PYTHONPATH": SRC}


def test_a_lock_ends_with_the_program_that_held_it(tmp_path):
    p = subprocess.Popen([sys.executable, "-c", HOLD, str(tmp_path / "x")], stdout=subprocess.PIPE, text=True, env=env())
    assert p.stdout.readline().strip() == "held"
    with pytest.raises(Fail, match="another recompadre"):
        with Lock(str(tmp_path / "x"), wait=0.5):
            pass
    p.kill()
    p.wait()
    t = time.time()
    with Lock(str(tmp_path / "x"), wait=10):
        pass
    with Lock(str(tmp_path / "x"), wait=10):                                        # and it can be taken again after a normal end
        pass
    assert time.time() - t < 5


def test_two_questions_at_once_read_an_app_only_once(tmp_path, monkeypatch):
    p, n, real, got = tmp_path / "a.js", [], js._read, []
    p.write_text("function a() { b() } function b() {}")
    js.load.cache_clear()

    def slow(*a):
        n.append(1)
        time.sleep(0.5)
        return real(*a)
    monkeypatch.setattr(js, "_read", slow)
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    ts = [threading.Thread(target=lambda: got.append(len(js.load(str(p), sha).methods))) for _ in range(3)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert len(n) == 1 and len(got) == 3 and len(set(got)) == 1


def test_room_for_nested_code_stays_while_somebody_needs_it():
    limit, out = sys.getrecursionlimit(), []

    def down(k):
        return 0 if k == 0 else down(k - 1) + 1

    def later():
        time.sleep(0.5)
        return down(4000)
    a = threading.Thread(target=roomy, args=(time.sleep, 0.2))
    b = threading.Thread(target=lambda: out.append(roomy(later)))
    a.start()
    time.sleep(0.05)
    b.start(), a.join(), b.join()
    assert out == [4000] and sys.getrecursionlimit() == limit


@pytest.mark.skipif(os.name == "nt", reason="Windows ends programs without telling them")
@pytest.mark.parametrize("busy", [False, True])
def test_the_agent_server_lets_go_when_it_is_told_to_end(tmp_path, busy):
    code = ("import time\nfrom recompadre import mcp, live\nclass W:\n  def stop(s): open('let go', 'w').close()\nlive.OPEN.append(W())\n"
            "def slow(a): print('busy', file=__import__('sys').__stderr__, flush=True); time.sleep(30)\nmcp.execute = slow\nraise SystemExit(mcp.serve())")
    p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=tmp_path, env=env())
    p.stdin.write(json.dumps({"id": 1, "method": "tools/call", "params": {"name": "status"}} if busy else {"id": 1, "method": "ping"}) + "\n")
    p.stdin.flush()
    assert "busy" in p.stderr.readline() if busy else p.stdout.readline()
    p.send_signal(signal.SIGTERM)
    assert p.wait(10) == 0 and (tmp_path / "let go").exists()


def test_steps_that_were_not_done_are_named_right():
    w = web.Watch.__new__(web.Watch)
    w.done, n = [], []

    def step(t):
        n.append(t)
        if len(n) == 3:
            raise web.Refused("no")
        return t
    w.step = step
    w.steps(["click a", "click b", "click a", "click c"])
    assert w.done == ["ok      click a", "ok      click b", "FAILED  click a: no", "not done: click c"]


def test_saving_does_not_change_the_app(tmp_path, monkeypatch):
    monkeypatch.setenv("RECOMPADRE_ZWORD", sys.executable)
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.js").write_text("function a() {}")
    monkeypatch.chdir(tmp_path)
    ask("init", "app", "--name", "a")
    for d in ("app/out", "app/x/../out2"):
        assert "is inside the app itself" in ask("save", d, code=2)
    assert "wrote" in ask("save", "app-out") and "2 method(s)" in ask("functions")


def test_a_repeated_answer_is_recognised_without_reading_the_log(tmp_path, code):
    code("function a() {}")
    pr = Project.find()
    pr.log({"id": "E-00000001", "at": "2026-01-01 00:00:00", "out": "x"})
    assert pr.asked("E-00000001") == "2026-01-01 00:00:00" and pr.asked("E-00000002") is None and pr.evidence("E-00000001")["out"] == "x"


@pytest.mark.skipif(os.name == "nt", reason="links need extra rights on Windows")
@pytest.mark.parametrize("where", ["evidence/ids.txt", "evidence", ""])
def test_a_link_in_a_project_does_not_lead_our_writing_elsewhere(tmp_path, code, where):
    code("function a() {}")
    victim, p = tmp_path / "victim", os.path.join(".recompadre", *where.split("/")) if where else ".recompadre"
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    victim.touch() if where.endswith("txt") else victim.mkdir()
    os.path.exists(p) and os.rename(p, tmp_path / "old")
    os.symlink(victim, p)
    c, t = cli.execute(["functions"])
    assert c == 2 and "leads out of the project" in t
    assert not os.listdir(victim) if victim.is_dir() else not victim.read_text()
