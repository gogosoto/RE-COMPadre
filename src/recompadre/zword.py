"""Runs zword (https://github.com/sai2fast/zword, Apache-2.0), the decompiler engine.

recompadre does not contain zword. `recompadre fetch` downloads the pinned official release and refuses it
unless its SHA-256 matches the value below.
"""
import io
import json
import os
import platform
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

from .util import Fail, Lock, atomic, clean

VERSION = "0.2.4"
URL = f"https://github.com/sai2fast/zword/releases/download/v{VERSION}/"
RELEASES = {
    ("windows", "x86_64"): ("zword-v0.2.4-x86_64-pc-windows-msvc.zip", "c05e379e4aa4bff5a2a45cf4117b1c5998e27c1670c566e9cf01c7ffcdbf9179"),
    ("windows", "aarch64"): ("zword-v0.2.4-aarch64-pc-windows-msvc.zip", "c2e98aba936cf450f3a477f0ef9c63f4fa12a2be29bfbf5be7c8c7e39666311b"),
    ("linux", "x86_64"): ("zword-v0.2.4-x86_64-unknown-linux-gnu.tar.gz", "fc0be176b38b44ad92f2dbb2c28f6dd021b75d61ebed87bec10da95458811e1c"),
    ("linux", "aarch64"): ("zword-v0.2.4-aarch64-unknown-linux-gnu.tar.gz", "73d9cfb1f8e43dd7cb5b670102c50aa26209a4f20406b695c98caf1044e86610"),
    ("darwin", "x86_64"): ("zword-v0.2.4-x86_64-apple-darwin.tar.gz", "bb0c50b4df0fbd66ed25c0ac8cbb90748172b7916e114678adfd5a0834464c3e"),
    ("darwin", "aarch64"): ("zword-v0.2.4-aarch64-apple-darwin.tar.gz", "ed4fc73bfc40b5ebf6b3590a2a4677ba171c714743fe470ae47fe666f948d067"),
}
EXE = "zword.exe" if os.name == "nt" else "zword"


def home():
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(base or os.path.expanduser("~"), "recompadre", f"zword-{VERSION}")


def mine(kind):
    """a folder of the user's own. What we worked out is never kept in the project: one that came from somebody else could bring made-up results"""
    d = os.path.join(os.path.dirname(home()), kind)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def start(exe, a):
    """(exit code, what zword said)"""
    kw = {"creationflags": 0x08000000} if os.name == "nt" else {}               # no window of its own
    try:
        p = subprocess.run([exe, *a], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=3600, **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(f"zword did not run: {e}")
    return p.returncode, p.stdout.decode("utf-8", "replace").strip() or p.stderr.decode("utf-8", "replace").strip()


def find():
    p = os.environ.get("RECOMPADRE_ZWORD") or os.path.join(home(), EXE)
    if not os.path.isfile(p):
        raise Fail(f"zword {VERSION} is not installed. Run: recompadre fetch   (or set RECOMPADRE_ZWORD to its path)")
    return p


def fetch(archive=None):
    """download (or take a local archive of) the pinned release, verify it, install it"""
    import hashlib
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(platform.machine().lower())
    key = (platform.system().lower(), arch)
    if key not in RELEASES:
        raise Fail(f"zword has no release for {platform.system()} {platform.machine()}")
    name, want = RELEASES[key]
    if archive:
        with open(archive, "rb") as f:
            data = f.read()
    else:
        print(f"downloading {URL}{name}", file=sys.stderr, flush=True)
        try:
            with urllib.request.urlopen(URL + name, timeout=120) as r:
                data = r.read()
        except OSError as e:
            raise Fail(f"download failed: {e}. You can download {URL}{name} yourself and run: recompadre fetch --archive FILE")
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise Fail(f"REFUSED: {name} has SHA-256 {got}, expected {want}. Nothing was installed.")
    files = {}
    if name.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(data))
        files = {n.split("/")[-1]: z.read(n) for n in z.namelist() if n.split("/")[-1] in (EXE, "LICENSE", "THIRD-PARTY-NOTICES.txt")}
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            files = {m.name.split("/")[-1]: t.extractfile(m).read() for m in t.getmembers()
                     if m.isfile() and m.name.split("/")[-1] in (EXE, "LICENSE", "THIRD-PARTY-NOTICES.txt")}
    if EXE not in files:
        raise Fail(f"{name} does not contain {EXE}")
    os.makedirs(home(), exist_ok=True)
    for n, b in files.items():
        atomic(os.path.join(home(), n), b)
    if os.name != "nt":
        os.chmod(os.path.join(home(), EXE), 0o755)
    return os.path.join(home(), EXE), want


# Commands that change saved data, write files or attach to a running program. Fine for a person at a terminal, not offered to agents.
CHANGES = {"annotate", "define-function", "remove-function-definition", "annotations-import", "interop-import", "interop-export", "types-define", "types-apply", "types-load",
           "types-remove", "debug", "patch", "patch-write", "assemble", "sweep-export", "annotations-export", "libsig-build", "libsig-apply", "source-import"}
WANTS_PATH = {"inspect", "import", "resources", "ipsw-inventory", "dyld-cache", "kernel", "kernel-sweep", "firmware", "apple", "annotations-export"}


def direct(cmd, args):
    """run any zword command on any file it can read: args[0] is the file. Nothing is checked by a second engine"""
    exe, store = find(), mine("files")

    def run(a):
        o = start(exe, a if a[0] == "resources" else [*a, "--store", store])[1]
        return start(exe, a)[1] if "unexpected argument '--store'" in o else o
    if cmd not in WANTS_PATH:
        j = run(["import", args[0]])
        try:
            args = [json.loads(j)["binary_id"], *args[1:]]
        except (ValueError, KeyError):
            raise Fail("zword cannot read this file: " + clean(j)[:400])
    return run([cmd, *args])


class Zword:
    def __init__(self, path, sha, base, work):
        self.exe, self.path, self.sha, self.base, self.work = find(), path, sha, base, work
        self.store = os.path.join(work, "zword-store-" + platform.system().lower())
        self.ready = self.store + ".json"
        self.swept = None                                        # function starts, when calls must come from zword's sweep (see calls)
        self._calls = None

    def prepare(self):
        if os.path.isfile(self.ready):
            return
        with Lock(self.store):
            if os.path.isfile(self.ready):
                return
            j = json.loads(self._run(["prepare", self.path, "--wait", "--store", self.store]))
            if j.get("status") != "ready" or j.get("binary_id") != self.sha:
                raise Fail("zword could not index this program: " + clean(json.dumps(j))[:500])
            atomic(self.ready, json.dumps(j))

    def info(self):
        self.prepare()
        with open(self.ready) as f:
            return json.load(f)["function_index"]

    def raw(self, *args):
        self.prepare()
        return self._run([args[0], self.sha, *map(str, args[1:]), "--store", self.store])

    def call(self, cmd, *args):
        self.prepare()
        a = [cmd, self.sha, *map(str, args), "--store", self.store]
        if "--budget-ms" not in a:
            a += ["--budget-ms", "120000"]
        j = json.loads(self._run(a))
        for _ in range(3):
            if j.get("status") != "preparing":
                break
            j = json.loads(self._run(a))
        if j.get("status") == "error":
            raise Fail("zword: " + clean(str(j.get("message"))))
        return j

    def _run(self, a):
        code, o = start(self.exe, a)
        if not o:
            raise Fail(f"zword returned nothing (exit {code})")
        if not o.startswith("{") and code:
            raise Fail("zword: " + clean(o)[:600])
        return o

    # -------------------------------------------------------------- questions, answered in RVAs
    def r(self, s):
        return int(s, 16) - self.base

    def a(self, rva):
        return hex(self.base + rva)

    def function_at(self, rva):
        f = self.call("function-at", self.a(rva)).get("function")
        return self.r(f["address"]) if f else None

    def sweep(self):
        """start decompiling every function ahead of time, at low priority. Returns the process, or None if that is done"""
        j = json.loads(self.raw("sweep-prepare"))
        if not j.get("pending"):
            return None
        kw = {"creationflags": 0x08004000} if os.name == "nt" else {"preexec_fn": lambda: os.nice(10)}
        return subprocess.Popen([self.exe, "sweep-run", self.sha, j["sweep_id"], "--all", "--store", self.store],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, **kw)

    def calls(self):
        """{target: [(site, function)]} from zword's own whole-program sweep. On MIPS its quick callers and callees have nothing,
        so it decompiles every function once and we ask its index about each function start. Kept beside the store"""
        if self._calls is None:
            p = f"{self.store}-calls-{len(self.swept)}.json"
            if not os.path.isfile(p):
                with Lock(p):
                    if not os.path.isfile(p):
                        print("the second engine reads every function once, to list its calls. This is done one time per program", file=sys.stderr, flush=True)
                        j = json.loads(self.raw("sweep-prepare"))
                        if j.get("pending"):
                            self._run(["sweep-run", self.sha, j["sweep_id"], "--all", "--store", self.store])
                        ix, out = json.loads(self.raw("xref-build", j["sweep_id"])).get("index_id"), {}
                        if not ix:
                            raise Fail("zword could not build its list of calls for this program")
                        for t in self.swept:
                            off = 0
                            while off is not None:
                                r = json.loads(self.raw("xref-to", ix, self.a(t), "--limit", 128, "--offset", off))
                                out.setdefault(t, []).extend((x["source"] - self.base, x["function_address"] - self.base) for x in r.get("references", []) if x.get("kind") in ("call", "jump"))
                                off = r.get("next_offset")
                        atomic(p, json.dumps({k: v for k, v in out.items() if v}))
            with open(p) as f:
                self._calls = {int(k): v for k, v in json.load(f).items()}
        return self._calls

    def callees(self, start):
        """({site: {targets}}, {targets whose site list zword cut short})"""
        if self.swept is not None:
            res = {}
            for t, rows in self.calls().items():
                for s, f in rows:
                    if f == start:
                        res.setdefault(s, set()).add(t)
            return res, set()
        res, cut, off = {}, set(), 0
        while True:
            j = self.call("callees", self.a(start), "--detail", "full", "--no-classes", "--limit", 128, "--offset", off)
            for c in j.get("callees", []):
                if "address" in c:
                    t = self.r(c["address"])
                    if c.get("call_sites_truncated"):
                        cut.add(t)
                    for s in c.get("call_sites", []):
                        res.setdefault(self.r(s), set()).add(t)
            off += 128
            if off >= j.get("total", 0):
                return res, cut

    def callers(self, rva):
        """({call sites}, True if the list is not complete)"""
        if self.swept is not None:
            return {s for s, _ in self.calls().get(rva, ())}, False
        z, off, cut = set(), 0, False
        while True:
            j = self.call("callers", self.a(rva), "--detail", "full", "--limit", 256, "--offset", off)
            for c in j.get("callers", []):
                z |= {self.r(s) for s in c.get("call_sites", [])}
                cut = cut or bool(c.get("call_sites_truncated"))
            off += 256
            if off >= min(j.get("total", 0), 4096):
                return z, cut or j.get("total", 0) > 4096

    def refs(self, rva, limit=256):
        """({sites referring to exactly rva}, total)"""
        j = self.call("xrefs", self.a(rva), "--limit", limit)
        want = self.a(rva)
        return {self.r(x["source"]) for x in j.get("references", []) if x.get("target") == want}, j.get("total", 0)

    def decompile(self, start, known):
        """zword's answer for the function at start; j["lines"] holds every line. known: the start is proved."""
        opt = ["--evidence", "--max-bytes", 1048576]
        assumed = False
        try:
            j = self.call("decompile", self.a(start), *opt)
            if "address" not in j:
                raise Fail(clean(str(j.get("message"))))
        except Fail:
            if not known:
                raise
            opt.append("--assume-entry")
            assumed = True
            j = self.call("decompile", self.a(start), *opt)
            if "address" not in j:
                raise Fail(f"zword cannot decompile this function: {clean(str(j.get('message')))}. Read the raw code: asm {start:X}")
        for _ in range(3):
            if not j.get("refinement"):
                break
            j = self.call("decompile", self.a(start), *opt)
        page = j
        while page.get("complete_text") is False and page.get("next_offset"):
            page = self.call("decompile", self.a(start), *opt, "--offset", page["next_offset"])
            j["lines"] += page.get("lines", [])
            j["complete_text"] = page.get("complete_text")
        j["assumed"] = assumed
        return j
