"""Watches real programs while they run. Every fixture's behaviour is known, because loop.c is ours."""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

import pytest

pytest.importorskip("frida")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "fixtures"))
from recompadre import claims, cli, live, mcp, zword  # noqa: E402
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402

NT = os.name == "nt"


@pytest.fixture(scope="session")
def loop(tmp_path_factory):
    d, n = os.environ.get("RECOMPADRE_FIXTURES"), "loop.exe" if NT else "loop.elf"
    if d and os.path.exists(os.path.join(d, n)):
        return os.path.join(d, n)
    from build import build
    return build(str(tmp_path_factory.mktemp("loop") / n), target="x86_64-windows-gnu" if NT else "x86_64-linux-gnu", source="loop.c")


@pytest.fixture
def proj(loop, tmp_path, monkeypatch):
    """a project of its own, with the switch and the program's commands in private folders"""
    monkeypatch.setenv("RECOMPADRE_ZWORD", zword.find())
    monkeypatch.setenv("LOCALAPPDATA" if NT else "XDG_CACHE_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    exe = shutil.copy(loop, tmp_path)
    assert cli.execute(["init", exe, "--name", "loop"])[0] == 0
    (tmp_path / "cmd").write_text("")
    yield tmp_path
    for w in live.OPEN:
        w.stop()
    live.OPEN.clear()
    for pid, _ in live.programs(os.path.basename(loop)):              # only this program, which only these tests start
        try:
            os.kill(pid, 9)
        except OSError:
            pass


def ask(*a):
    code, text = cli.execute(list(a))
    assert code in (0, 1, 3), text
    return text


def tell(p, what):
    (p / "cmd").write_text(what)
    time.sleep(0.5)


def running(text):
    pid = int(re.search(r"process (\d+)", text)[1])
    time.sleep(0.5)
    return any(p == pid for p, _ in live.programs())


def agent(name, **a):
    r = mcp.handle({"id": 1, "method": "tools/call", "params": {"name": name, "arguments": a}})
    return r["isError"], r["content"][0]["text"]


def test_an_agent_can_do_nothing_until_a_person_switches_it_on(proj):
    for name, a in (("watch", {"functions": ["dispatch"]}), ("watch", {"program": sys.executable}), ("watched", {}), ("programs", {})):
        bad, text = agent(name, **a)
        assert bad and "switched off" in text
    j = json.loads((proj / "recompadre.json").read_text())                          # a downloaded project cannot bring the switch with it
    j["live"] = True
    (proj / "recompadre.json").write_text(json.dumps(j))
    s = Session(Project.find())
    fake = {"calls": {"@%X>@%X" % (s.addr("dispatch"), s.addr("greet")): [9, "2026-01-01"]}, "samples": {}}
    for d in (proj / ".recompadre", proj / ".recompadre" / "live", proj):
        os.makedirs(d, exist_ok=True)
        (d / "allowed.json").write_text(json.dumps({os.path.realpath(proj): True}))
        (d / "live.json").write_text(json.dumps(fake))
        (d / (s.cfg["sha256"] + ".json")).write_text(json.dumps(fake))
    assert claims.check(s, "seen dispatch -> greet")[0] == claims.UNKNOWN             # nor records of things that never happened
    assert agent("programs")[0]
    assert "config" not in mcp.TOOLS and agent("zword", zcmd="config")[0]
    ask("config", "live", "on")
    assert not agent("programs")[0]
    ask("config", "live", "off")
    assert agent("programs")[0]


def test_calls_values_callers_and_hidden_calls(proj):
    t = ask("watch", "dispatch", "greet", "never", "--seconds", "3")               # runs to its end by itself
    assert "dispatch: ran 2 time(s)" in t and "(0, 5) = 6" in t and "(1, 2) = 4" in t
    assert '-> "short run") = 9' in t and "(0) = -1" in t
    assert "went to" in t and "add_score, 1 time(s)" in t and "sub_score, 1 time(s)" in t
    assert t.count("called 1 time(s) from") == 4 and "it ended by itself" in t
    assert "SEEN LIVE" in ask("callers", "sub_score") and "SEEN LIVE" in ask("callees", "dispatch")
    s = Session(Project.find())
    assert claims.check(s, "seen dispatch -> sub_score")[0] == claims.TRUE
    assert claims.check(s, "seen dispatch -> greet")[0] == claims.UNKNOWN            # never FALSE
    d = ask("draft", "never")
    assert "emulate" in d and "= 4294967295" in d
    t = ask("draft", "dispatch")
    assert "-> add_score" in t and "-> sub_score" in t


def test_a_busy_function_is_counted_in_full_and_the_program_is_left_running(proj):
    (proj / "cmd").write_text("million")
    t = ask("watch", "hot", "--with", f'"{proj / "cmd"}"', "--seconds", "4", "--samples", "3")
    n = int(t.split("hot: ran ")[1].split()[0].replace(",", ""))
    assert n >= 1_000_000 and n % 1000 == 0 or n > 1_000_000
    assert len(t) < 2500 and "still running" in t and running(t)


def test_who_changes_this_value(proj):
    t = ask("watch", "--writes", "score", "--with", f'"{proj / "cmd"}"', "--seconds", "2")
    lines = [x for x in t.splitlines() if "time(s) so far by" in x]
    assert len(lines) == 2 and "add_score" in t and "sub_score" in t
    assert running(t)                                                               # an armed trap would have killed it


def test_a_thread_that_starts_later_is_watched_too(proj):
    ask("config", "live", "on")
    agent("watch", writes="score", argv=f'"{proj / "cmd"}"', seconds=1)
    tell(proj, "thread")
    time.sleep(1)
    t = agent("watched", stop=True)[1]
    assert "in worker" in t and running(t)


def test_what_did_that_and_reading_an_open_watch(proj):
    ask("config", "live", "on")
    bad, t = agent("watch", did_that=True, functions=["secret"], argv=f'"{proj / "cmd"}"', seconds=2)
    assert not bad and "quiet moment recorded" in t and "secret: ran 0" in t
    assert agent("watch", functions=["hot"])[0]                                     # one at a time
    tell(proj, "secret")
    t = agent("watched")[1]
    new = [x for x in t.splitlines() if "secret" in x and "1 time(s)" in x]
    assert new and "(7, 5) = 705" in t and not any("dispatch" in x or "greet" in x for x in t.splitlines())
    t = agent("watched", stop=True)[1]
    assert "secret: ran 0" in t and "still running" in t and running(t)             # nothing is told twice
    assert agent("watched")[0]


def test_what_did_that_in_a_library_that_loads_later(proj, tmp_path):
    from build import build
    lib = build(str(tmp_path / ("late.dll" if NT else "late.so")), "-shared", target="x86_64-windows-gnu" if NT else "x86_64-linux-gnu", source="loop.c")
    exe = str(proj / ("loop.exe" if NT else "loop.elf"))
    os.makedirs(tmp_path / "lib")
    os.chdir(tmp_path / "lib")
    assert cli.execute(["init", lib, "--name", "late"])[0] == 0
    ask("config", "live", "on")
    bad, t = agent("watch", did_that=True, program=exe, argv=f'"{proj / "cmd"}" "{lib}"', seconds=1)
    assert not bad and "quiet moment recorded: 0 of" in t, t
    tell(proj, "load")
    time.sleep(1)
    t = agent("watched", stop=True)[1]
    assert "secret  " in t and "still running" in t and running(t), t


def test_letting_go_ends_even_when_the_program_is_already_gone():
    class Gone:
        def release(self):
            w._detached("process-terminated")                                       # as Frida reports it, from its own thread
            raise RuntimeError("script has been destroyed")
        memory = release
    w = live.Watch.__new__(live.Watch)
    w.gone = w.module = None
    w.agent = type("A", (), {"exports_sync": Gone(), "unload": lambda self: None})()
    t = threading.Thread(target=w.stop, daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive() and w.gone == "it ended by itself"


def test_joining_a_running_program_and_the_wrong_file(proj, loop):
    p = subprocess.Popen([str(proj / os.path.basename(loop)), str(proj / "cmd")], stdout=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        t = ask("watch", "dispatch", "--pid", str(p.pid), "--seconds", "1")
        assert "joined" in t and "WARNING" not in t and "dispatch: ran 0" not in t and p.poll() is None
        with open(proj / "other.bin", "wb") as f:                                   # one byte longer: another program with the same functions
            f.write(open(loop, "rb").read() + b"x")
        os.makedirs(proj / "other")
        shutil.move(proj / "other.bin", proj / "other" / os.path.basename(loop))
        ask("add", str(proj / "other" / os.path.basename(loop)), "--name", "other")
        t = ask("-t", "other", "watch", "dispatch", "--pid", str(p.pid), "--seconds", "1")
        assert "not the exact file" in t and "dispatch: ran 0" in t
        assert p.poll() is None
    finally:
        p.kill()


def test_code_that_changes_itself_is_noticed(proj):
    a = f'"{proj / "cmd"}"'
    assert "not what the file says" not in ask("watch", "dispatch", "--with", a, "--seconds", "1")
    (proj / "cmd").write_text("patch")
    t = ask("watch", "dispatch", "--with", a, "--seconds", "2")
    assert "not what the file says in 1 place" in t and "patched" in t


def test_my_own_script(proj):
    (proj / "s.js").write_text("send({hello: Process.mainModule.name}); setTimeout(() => { nope(); }, 100);")
    t = ask("watch", "--script", "s.js", "--with", f'"{proj / "cmd"}"', "--seconds", "1")
    assert '"hello"' in t and "ERROR line 1" in t and "SHA-256" in t and "still running" in t


def test_real_inputs_come_first_when_a_rewrite_is_tested(proj):
    from recompadre.versions import real
    (proj / "cmd").write_text("secret")
    ask("watch", "secret", "--with", f'"{proj / "cmd"}"', "--seconds", "1")
    s = Session(Project.find())
    assert list(real(s, s.addr("secret"), ["i32", "i32"]))[0] == ["0x7", "0x5"]
    assert not list(real(s, s.addr("secret"), ["buf16"]))


def test_the_program_survives_when_we_are_killed(proj):
    code = "import sys; from recompadre import cli; print(cli.execute(['watch', '--writes', 'score', 'dispatch', '--with', sys.argv[1], '--seconds', '60']))"
    p = subprocess.Popen([sys.executable, "-c", code, f'"{proj / "cmd"}"'], env={**os.environ, "PYTHONPATH": os.path.join(HERE, "..", "src")})
    name, out = "loop.exe" if NT else "loop.elf", None
    for _ in range(300):                                                           # until it really runs: it is started first, and let go on once the watch is in place
        time.sleep(0.2)
        out = out or next((proj / "home").rglob("*-output.txt"), None)
        if out and "tick 5" in out.read_text(errors="replace"):
            break
    p.kill()
    p.wait()
    time.sleep(2)
    assert live.programs(name)
