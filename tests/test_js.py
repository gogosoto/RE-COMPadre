"""JavaScript whose behaviour is known: tests/fixtures/js/src is ours, and the bundles were made from it."""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import zipfile

import pytest

from recompadre import cli, js, jsfiles, jsread, mcp

JS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "js")


@pytest.fixture
def here(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA" if os.name == "nt" else "XDG_CACHE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECOMPADRE_ZWORD", sys.executable)                          # JavaScript never needs zword
    (tmp_path / "p").mkdir()
    monkeypatch.chdir(tmp_path / "p")
    js.load.cache_clear()
    return tmp_path / "p"


def ask(*a, code=0):
    c, t = cli.execute([str(x) for x in a])
    assert c == code, t
    return t


def graph(name):
    r = js.Reader(jsfiles.Files(os.path.join(JS, name)))
    uses = r.finish()
    return r, {(re.sub(r"@.*", "", r.full[u.method]), re.sub(r"@.*", "", u.target)) for u in uses if u.kind in ("call", "new", "message")}


def asar(root, out, bad=(), extra=None):
    """packs a folder the way Electron does"""
    body, tree = b"", {"files": {}}
    for dp, _, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(dp, f)
            with open(p, "rb") as fh:
                b = fh.read()
            t = tree
            *ds, n = os.path.relpath(p, root).replace("\\", "/").split("/")
            for d in ds:
                t = t["files"].setdefault(d, {"files": {}})
            t["files"][n] = {"size": len(b), "offset": str(len(body)), "integrity": {"algorithm": "SHA256", "hash": hashlib.sha256(b + (b"!" if n in bad else b"")).hexdigest()}}
            body += b
    tree["files"].update(extra or {})
    h = json.dumps(tree).encode()
    pad = -len(h) % 4
    with open(out, "wb") as f:
        f.write(struct.pack("<4I", 4, len(h) + pad + 8, len(h) + pad + 4, len(h)) + h + b"\0" * pad + body)
    return str(out)


@pytest.mark.parametrize("name, mods, first, save", [
    ("webpack5.js", {"src/disk.js", "src/store.js"}, "src/store.js::addToCart", "src/disk.js::save"),
    ("webpack4.js", {"0", "1", "2"}, "0::addToCart", "1::save"),
    ("esbuild.js", None, "addToCart", "save"),
    ("esbuild-dev.js", {"src/disk.js", "src/store.js"}, "src/store.js::addToCart", "src/disk.js::save"),
    ("browserify.js", {"1", "2", "3", "4"}, "4::addToCart", "1::save"),
    ("metro.js", {"0", "1", "2", "3"}, "2::addToCart", "3::save"),
    ("parcel.js", {"kM5x1", "9aBc2"}, "9aBc2::addToCart", "kM5x1::save"),
    ("turbopack.js", {"4412", "7093", "112"}, "7093::addToCart", "4412::save")])
def test_a_bundle_is_taken_apart_and_calls_cross_between_its_files(name, mods, first, save):
    r, calls = graph(name)
    got = {m.name for m in r.mods if m.how not in ("file", "source map")}
    assert got == mods if mods else len(got) == 2
    assert any(a.endswith(first) and b.endswith(save) for a, b in calls)
    assert any(b == "localStorage.setItem" and a.endswith(save) for a, b in calls)


def test_a_name_that_can_change_is_never_presented_as_known(tmp_path):
    (tmp_path / "a.js").write_text("""
        let f = one; function one() {} function two() {}
        if (Math.random() > .5) f = two;
        f();                                     // either
        const g = one; g();                      // one
        const o = { m() {}, n() {} }; o.m = two; o.m(); o.n();
        function p(cb) { cb(); } p(two);
        class A { go() { this.stop(); } stop() {} } class B extends A { stop() {} }
        new B().go(); const a = new A(); a.stop();
        function h(one) { one(); }               // hides the outer name
    """)
    r, calls = graph(tmp_path / "a.js")
    top = {b for a, b in calls if a == "a.js::(module)"}
    assert "?f" in top and "a.js::one" in top and "a.js::two" not in top
    assert "*.m" in top and "a.js::n" in top
    assert ("a.js::p", "?cb") in calls and ("a.js::h", "?one") in calls and "a.js::A.stop" in top and "a.js::A.go" in top


def test_an_export_that_another_file_replaces_stays_open(tmp_path):
    (tmp_path / "a.js").write_text("exports.go = function () { real() }; exports.stay = function () {};")
    (tmp_path / "b.js").write_text("const a = require('./a'); a.go = () => {}; a.go(); a.stay();")
    r, calls = graph(tmp_path)
    (i,) = [i for i, n in enumerate(r.full) if n == "a.js::go"]
    assert ("b.js::(module)", "a.js::stay") in calls and r.ev(r.calls[[c[0].text for c in r.calls].index(b"a.go()")][1], r.calls[[c[0].text for c in r.calls].index(b"a.go()")][3])[0] == "glob"


def test_the_readable_form_and_its_check(here):
    ask("init", os.path.join(JS, "esbuild.js"), "--name", "b")
    t = ask("dec", "addToCart")
    assert "both readers agree" in t and "if (" not in t and "f is L1C" in t and "true" in t and "!0" not in t.split("agree")[1]
    src = b'function a(e){return e?(b(),!0):!1,void 0}'
    lines = jsread.tidy(src)
    assert not jsread.check(lines, src)
    assert jsread.check([(0, "function a(e) { return e ? true : false, undefined }", "")], src)      # a lost call is noticed
    assert jsread.check([(0, "returntrue", "")], b"return!0")                                         # so are two words that ran together
    for s in (b"function a(){if(x)y&&z();else for(;;)break;try{t()}catch{u()}finally{}}", b"function*g(){yield*a();let{b:c=1,...d}=e}", b"async e=>{for await(const f of g)h`x${i(j)}y`}",
              b"function k(){a:for(const b in c)switch(b){case 1:continue a;default:return/[/]x/g.test(b)}}", b"function q(){return a- -b+ +c-(--d)}", b"function r(){(function(){})();let s=function(){}(1),[,t]=u}"):
        assert not jsread.check(jsread.tidy(s), s), (s, jsread.tidy(s), jsread.check(jsread.tidy(s), s))


def test_the_second_reader_knows_a_call_when_it_sees_one():
    for src, want in ((b"function a(e){return of(e)||b(e)}", 2), (b"let s=new class extends A{d(){r.x(s)}}(t,o)", 2), (b"for(const a of(b))c()", 1), (b"if(a){b()}(c)", 1), (b"(function(){})(1),!function(){}(2)", 2),
                      (b"x={async*[Symbol.i](){y()},get a(){return z()}}", 2), (b"class A{} (b)", 0), (b"a/(b)/c(d)", 1), (b"if(a)/x(/.test(b)", 1), (b"f`a${g(1)}b`", 2)):
        assert len(jsread.calls(jsread.scan(src))) == want, src


def test_claims_need_both_readers_and_admit_what_is_open(here):
    ask("init", os.path.join(JS, "webpack4.js"), "--name", "b")
    assert ask("claim", "calls 0::addToCart -> 1::save").startswith("TRUE")
    assert ask("claim", "calls 1::load -> 1::save", code=1).startswith("FALSE")
    assert ask("claim", "callers 1::save = 0::addToCart ; 0::Store.clear").startswith("TRUE")
    (here / "a.js").write_text("function save(){} function t(x){ x.save() }")
    ask("add", "a.js", "--name", "a")
    assert ask("-t", "a", "claim", "calls t -> save", code=3).startswith("CANNOT CHECK")
    assert "may or may not be this one" in ask("-t", "a", "callers", "save")
    (here / "n.md").write_text("`claim[b]: calls 0::addToCart -> 1::save`\n")
    assert "1 TRUE" in ask("check", "n.md")


def test_source_map(here):
    ask("init", os.path.join(JS, "webpack5.js"), "--name", "b")
    t = ask("dec", "checkout")
    assert "ORIGINAL SOURCE" in t and "src/index.js from line 3" in t and "async function checkout(user) {" in t
    assert "async function t(t)" in ask("dec", "checkout", "--raw")


def test_an_electron_app(here, tmp_path):
    p = asar(os.path.join(JS, "app"), tmp_path / "app.asar", bad=("main.js",), extra={"..": {"size": 1, "offset": "0"}, "big.js": {"size": 10 ** 9, "offset": "0"}, "l.js": {"link": "../../x"}})
    ask("init", p, "--name", "a")
    m = ask("map")
    assert "Tiny Notes 2.1.0" in m and "contextIsolation: true, nodeIntegration: false, sandbox: false" in m
    assert re.search(r"clipboard:copy +from preload.js::copy line \d+ +to main.js::copyText", m) and "link:open" in m and "tiny.copy" in m
    assert "worked out while running" in m and "native/fast.node" in m and "https://notes.example/api/notes/${...}" in m
    assert "DO NOT: main.js" in m and "unsafe name was refused" in m and "does not fit" in m and "link was not followed" in m
    t = ask("path", "in_addEventListener_click", "electron::clipboard.writeText")
    assert t.startswith("3 step(s)") and 'sends the message "clipboard:copy" to main.js::copyText' in t and "given to the page by a preload script" in t
    assert 'by the message "clipboard:copy"' in ask("callers", "copyText")
    ask("path", "sync", "copyText", code=1)
    assert "in ui/ui.js::sync" in ask("at", "ui/ui.js:2:60")


def test_an_electron_folder_with_its_program(here, tmp_path):
    d = tmp_path / "Tiny"
    (d / "resources").mkdir(parents=True)
    asar(os.path.join(JS, "app"), d / "resources" / "app.asar")
    with open(d / "tiny.exe", "wb") as f:
        f.truncate(21 << 20)
        f.seek((1 << 24) - 10)                                                     # across the edge of a read
        f.write(jsfiles.FUSE + b"\x01\x08" + b"10011011")
    t = ask("init", d, "--name", "a") + ask("map")
    assert "Electron desktop app" in t and re.search(r"on +run as plain Node.js", t) and re.search(r"off +cookies are encrypted", t)
    (d / "resources" / "app.asar").write_bytes((d / "resources" / "app.asar").read_bytes().replace(b"Copy", b"Kopy"))
    os.utime(d / "resources" / "app.asar", (1, 1))
    js.load.cache_clear()
    assert "WRONG FILE" in ask("map", code=2)


def test_an_extension_and_node_modules(here, tmp_path):
    with zipfile.ZipFile(tmp_path / "x.zip", "w") as z:
        z.writestr("manifest.json", '{"manifest_version": 3}')
        z.writestr("bg.js", "chrome.runtime.onMessage.addListener(go); function go() { fetch('https://a.example/x'); }")
        z.writestr("node_modules/q/i.js", "nothing()")
        z.writestr("../evil.js", "evil()")
    t = ask("init", tmp_path / "x.zip", "--name", "x")
    assert "browser extension" in t and "1 files in node_modules were not read" in t and "unsafe name" in t
    assert "https://a.example/x   fetch, bg.js::go line 1" in ask("map")


def test_save_writes_only_inside_a_new_folder(here, tmp_path):
    ask("init", os.path.join(JS, "webpack5.js"), "--name", "b")
    ask("save", "out")
    got = sorted(os.path.relpath(os.path.join(d, f), "out").replace("\\", "/") for d, _, fs in os.walk("out") for f in fs)
    assert "original/src/index.js" in got and "files/webpack5.js.parts/src/disk.js" in got and "index.json" in got
    assert 'localStorage.setItem("shop:" + e' in open("out/files/webpack5.js.parts/src/disk.js").read()
    assert "already has something in it" in ask("save", "out", code=2)
    m = json.dumps({"version": 3, "sources": ["../../../../up.js", "C:\\win\\..\\..\\d.js", "con.js", "a/x.js", "A/X.js", "a"], "sourcesContent": ["1", "2", "3", "4", "5", "6"], "names": [], "mappings": "AAAA"})
    (here / "m.js").write_text("f()\n//# sourceMappingURL=m.js.map")
    (here / "m.js.map").write_text(m)
    ask("add", "m.js", "--name", "m")
    ask("-t", "m", "save", "o2")
    files = [os.path.realpath(os.path.join(d, f)) for d, _, fs in os.walk("o2") for f in fs]
    assert len(files) == 8 and all(f.startswith(os.path.realpath("o2")) for f in files) and not (here.parent / "up.js").exists()


def test_versions_are_compared_without_squashed_names(here):
    a = 'function a(e){return b(e)+1}function b(t){return t.price*2}function c(){log("gone")}function d(o){o.title="Cart";o.show("cart");o.load("items")}'
    (here / "a.js").write_text(a)
    (here / "b.js").write_text('function z(q){return y(q)+1}function y(w){return w.price*2}function x(r){r.title="Cart";r.show("cart");r.load("items","all")}function n(){fetch("/new")}')
    ask("init", "a.js", "--name", "old")
    ask("add", "b.js", "--name", "new")
    t = ask("diff", "new")
    assert "2 the same" in t or "3 the same" in t
    assert re.search(r"a.js::d -> b.js::x", t) and "a.js::c" in t.split("only in old")[2] and "b.js::n" in t


def test_hostile_code_ends_in_an_answer(here):
    (here / "deep.js").write_text("x(" + "[" * 60000 + "]" * 60000 + ")")
    (here / "chain.js").write_text("function f(){return " + "+".join(["g()"] * 30000) + "}")
    (here / "nest.js").write_text("function n(){return " + "f(" * 20000 + ")" * 20000 + "}\nfunction m(){" + "if(a)" * 20000 + "b()}")
    (here / "pat.js").write_text("let " + "[" * 20000 + "a" + "]" * 20000 + "=b;")
    (here / "broken.js").write_text("function ok(){ good() } function ( { ; } }} \x1b[31mclass")
    (here / "loop.js").write_text("var a=b,b=a;a();class A extends A{x(){super.x()}}new A().x()\nmodule.exports=require('./loop')")
    r = subprocess.run([sys.executable, "-m", "recompadre", "init", ".", "--name", "h"], capture_output=True, text=True, encoding="utf-8", timeout=120, env={**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(js.__file__))})
    assert r.returncode in (0, 1) and "methods" in r.stdout and "\x1b" not in r.stdout, r.stdout[-500:] + r.stderr[-500:]
    assert "good" in ask("callees", "ok") and "pat.js is nested too deep" in ask("map")
    for n in ("deep.js::(module)", "chain.js::f", "nest.js::n", "nest.js::m"):
        assert "ERROR" not in ask("dec", n)


def test_crafted_files_neither_crash_nor_hang(here, tmp_path):
    import time
    t = time.time()
    (here / "a.html").write_bytes(b"<script>" * 400000)
    (here / "b.js").write_bytes(b"go();\n" + b"//# sourceMappingURL=x" * 300000)
    (here / "c.js").write_bytes(b"routes=[" + b'{path:"/a",name:1},' * 30000 + b"]")
    ask("init", ".", "--name", "h")
    ask("map")
    assert time.time() - t < 60
    for n, tree in enumerate(({"files": []}, {"files": {"a.js": []}}, [], {"files": {"a.js": {"size": "x", "offset": "0"}}}, {"files": {"a.js": {"size": 4, "offset": "0", "integrity": []}}})):
        h = json.dumps(tree).encode()
        (tmp_path / f"{n}.asar").write_bytes(struct.pack("<4I", 4, len(h) + 8, len(h) + 4, len(h)) + h + b"go()")
        assert "Traceback" not in cli.execute(["add", str(tmp_path / f"{n}.asar"), "--name", f"n{n}"])[1]


def test_text_from_a_program_cannot_steer_the_terminal(here):
    (here / "a.js").write_text("f('caf\u00e9 \u202e\u009b31m \u0007')", encoding="utf-8")
    ask("init", "a.js", "--name", "a")
    t = ask("strings", "caf")
    assert "caf\u00e9" in t and "\\u202e" in t and "\u202e" not in t and "\u009b" not in t


def test_an_agent_can_ask_for_the_map(here):
    ask("init", os.path.join(JS, "app"), "--name", "a")
    r = mcp.handle({"id": 1, "method": "tools/call", "params": {"name": "map", "arguments": {"text": "clipboard"}}})
    assert not r["isError"] and "clipboard:copy" in r["content"][0]["text"]
    assert "save" not in mcp.TOOLS                                                  # writing files is for a person


WASM_C = """
#define OUT(n) __attribute__((import_module("env"), import_name(n)))
#define API(n) __attribute__((export_name(n), noinline))
OUT("log") void log_text(const char *s, int n);
OUT("now") double now(void);
int score;
API("add") int add(int a, int b) { score += a; return a * 3 + b; }
API("greet") void greet(int n) { log_text(n > 3 ? "hello partner" : "so long", n); }
static int twice(int x) { return add(x, x); }
static int thrice(int x) { return add(x, 2 * x); }
int (*volatile table[2])(int) = {twice, thrice};
API("pick") int pick(int i) { return table[i & 1](i) + (int)now(); }
API("order") int order(int *p) { int a = p[0]; p[0] = 9; int b = p[0]; return a - b; }
"""


def test_webassembly_is_read_twice(here, monkeypatch, tmp_path):
    from recompadre import zword
    pytest.importorskip("ziglang")
    monkeypatch.undo()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RECOMPADRE_ZWORD", zword.find())
    (tmp_path / "t.c").write_text(WASM_C)
    subprocess.run([sys.executable, "-m", "ziglang", "cc", "-target", "wasm32-freestanding", "-O2", "-Wl,--no-entry", "-nostdlib", "-o", "t.wasm", "t.c"], check=True)
    assert "both readers agree in 6 random functions" in ask("init", "t.wasm")
    assert re.search(r"env::log\(\(p0 > 3\) \? 0x\w+ /\* 'hello partner' \*/ : 0x\w+ /\* 'so long' \*/, p0\);", ask("dec", "greet"))
    assert "table[" in ask("dec", "pick")
    t = ask("dec", "order")                                                         # the old value is read before the new one is written
    assert re.search(r"(\w+) = i32\[p0\];\n.*i32\[p0\] = 9;", t) and ("- 9" in t or "+ -9" in t), t
    m = ask("map")
    assert "env::now  function () -> f64" in m and "pick  function (i32) -> i32" in m and "in the call table (2)" in m
    assert "twice" in ask("callers", "add") and "1 place(s) call something with the same inputs" in ask("callers", "thrice")
    assert ask("claim", "calls greet -> env::log").startswith("TRUE") and ask("claim", "calls greet -> add", code=1).startswith("FALSE")
    assert "hello partner" in ask("strings", "partner")
    d = (tmp_path / "t.wasm").read_bytes()
    for cut in (9, 40, len(d) // 2):
        (tmp_path / f"c{cut}.wasm").write_bytes(d[:cut])
        assert cli.execute(["add", f"c{cut}.wasm"])[0] in (0, 1, 2)


def test_compiled_javascript_shows_its_texts_and_claims_no_more(here):
    d = struct.pack("<6I", 0xC0DE0688, 0x11223344, 120, 0x55667788, 200, 0) + b"\0\1sendMessage\0\0" + "wide text".encode("utf-16-le") + b"\0\0"
    (here / "a.jsc").write_bytes(d)
    assert "compiled JavaScript (V8)" in ask("init", "a.jsc", "--name", "c")
    assert "sendMessage" in ask("strings", "send") and "wide text" in ask("strings", "WIDE", "-i")
    assert "not decompiled" in ask("dec", "x", code=2)
