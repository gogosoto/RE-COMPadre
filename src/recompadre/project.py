"""A recompadre project: which programs, pinned by fingerprint, plus notes, names, facts and evidence.

recompadre.json   safe to commit: targets, fingerprints, note/source folders, facts, saved names
.recompadre/      the evidence log (ignored by git)

Everything worked out about a program is kept in the user's own folder, see zword.mine.
"""
import hashlib
import json
import os
import re
import time

from . import dol
from .elf import open_image
from .jsfiles import Files
from .pe import sha256
from .util import Fail, Lock, atomic, clean
from .zword import mine

FILE = "recompadre.json"
NAME = re.compile(r"[A-Za-z0-9_-]+")

# Libraries a normal Windows PC already provides. `audit` lists everything else first. Override with "provided" in recompadre.json.
PROVIDED = (r"^(api-ms-win-(crt|core|security|eventing)|ucrtbase|msvcp\d|msvcrt|vcruntime\d|concrt\d|kernel32|kernelbase|ntdll|user32|gdi32|"
            r"advapi32|shell32|shlwapi|ole32|oleaut32|combase|rpcrt4|ws2_32|winhttp|wininet|crypt32|bcrypt|secur32|dxgi|d3d11|d3d12|"
            r"d3dcompiler_47|dwmapi|winmm|version|setupapi|cfgmgr32|imm32|comctl32|comdlg32|mfplat|mfreadwrite|xinput|xaudio2|dbghelp|psapi|iphlpapi)")


def fingerprint(path):
    if not os.path.isdir(path):
        return sha256(path)
    return dol.fingerprint(path) if dol.is_game(path) else Files(path).fingerprint()


class Project:
    def __init__(self, root):
        self.root = root
        self.file = os.path.join(root, FILE)
        try:
            with open(self.file, encoding="utf-8") as f:
                self.cfg = json.load(f)
        except ValueError as e:
            raise Fail(f"{self.file} is not valid JSON: {e}")
        self.cache = os.path.join(root, ".recompadre")

    @staticmethod
    def find():
        d = os.environ.get("RECOMPADRE_PROJECT") or os.getcwd()
        d = os.path.abspath(d)
        while True:
            if os.path.isfile(os.path.join(d, FILE)):
                return Project(d)
            up = os.path.dirname(d)
            if up == d:
                raise Fail("no recompadre project here. Start one with: recompadre init PROGRAM")
            d = up

    @staticmethod
    def create(root):
        p = os.path.join(root, FILE)
        if os.path.exists(p):
            raise Fail(f"{p} already exists. Add another program with: recompadre add PROGRAM")
        atomic(p, json.dumps({"version": 1, "default": "", "targets": {}, "notes": [], "source": []}, indent=2) + "\n")
        return Project(root)

    def save(self, change):
        """apply change(cfg) to the newest file on disk, so two agents do not overwrite each other"""
        self._own()
        with Lock(os.path.join(self.cache, "project")):
            with open(self.file, encoding="utf-8") as f:
                self.cfg = json.load(f)
            change(self.cfg)
            atomic(self.file, json.dumps(self.cfg, indent=2) + "\n")

    def _own(self):
        """the project's own folder for the log. A link in a project from somebody else must not lead what we write to another place"""
        d = os.path.join(self.cache, "evidence")
        for p in (self.cache, d):
            if os.path.islink(p):
                raise Fail(f"{p} leads out of the project. Nothing was written")
        os.makedirs(d, exist_ok=True)
        ig = os.path.join(self.cache, ".gitignore")
        if not os.path.exists(ig):
            atomic(ig, "*\n")
        return d

    def add(self, path, name):
        from .plain import kind_of
        path = os.path.abspath(path)
        if kind_of(path)[0] == "strict":
            open_image(path)              # refuses a damaged file early
        name = name or re.sub(r"[^A-Za-z0-9_-]", "-", os.path.splitext(os.path.basename(path))[0]) or "app"
        if not NAME.fullmatch(name):
            raise Fail("a target name is letters, digits, - and _")
        if name in self.cfg["targets"]:
            raise Fail(f"target '{name}' already exists")
        try:
            rel = os.path.relpath(path, self.root)
        except ValueError:                # another drive on Windows
            rel = path
        t = {"path": (path if rel.startswith("..") else rel).replace("\\", "/"), "sha256": fingerprint(path), "names": {}, "facts": []}

        def ch(c):
            c["targets"][name] = t
            c["default"] = c["default"] or name
        self.save(ch)
        return name

    def target(self, name=None):
        name = name or self.cfg.get("default")
        t = self.cfg["targets"].get(name)
        if not t or not NAME.fullmatch(name):
            raise Fail(f"no target '{clean(str(name))}'. Known: {', '.join(map(clean, self.cfg['targets'])) or 'none'}")
        path = os.environ.get("RECOMPADRE_TARGET_" + name.upper().replace("-", "_")) or os.path.join(self.root, t["path"])
        if not os.path.exists(path):
            raise Fail(f"target '{name}' not found at {path}")
        if not re.fullmatch(r"[0-9a-f]{64}", str(t["sha256"])):
            raise Fail(f"target '{name}' has no valid SHA-256 in {FILE}")
        work = mine(os.path.join("work", t["sha256"][:32]))
        self._verify(name, path, t["sha256"], work)
        return name, path, t, work

    def _verify(self, name, path, want, work):
        st = os.stat(path)
        key = f"{os.path.abspath(path)}|" + ((dol.stamp(path) if dol.is_game(path) else Files.stamp_of(path)) if os.path.isdir(path) else f"{st.st_size}|{st.st_mtime_ns}")
        p = os.path.join(work, f"verified-{hashlib.sha256(os.path.abspath(path).encode()).hexdigest()[:16]}.json")
        try:
            with open(p) as f:
                if json.load(f)["key"] == key:
                    return
        except (OSError, ValueError, KeyError):
            pass
        got = fingerprint(path)
        if got != want:
            raise Fail(f"WRONG FILE for target '{name}'. Expected SHA-256 {want}, found {got}. Addresses, names and facts in this "
                       f"project belong to the expected file. If this is a new version, add it as its own target.")
        atomic(p, json.dumps({"key": key}))

    def dirs(self, kind):
        return [os.path.join(self.root, d) for d in self.cfg.get(kind, [])]

    # ---------------------------------------------------------------- evidence
    def log(self, entry):
        d = self._own()
        for name, line in ((time.strftime("%Y-%m-%d") + f"-{os.getpid() % 16:x}.jsonl", json.dumps(entry)), ("ids.txt", f"{entry['id']} {entry['at']}")):
            p = os.path.join(d, name)
            if os.path.islink(p):
                raise Fail(f"{p} leads out of the project. Nothing was written")
            with open(p, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def asked(self, eid):
        """when this exact answer was given before, or None. The log itself grows too large to search every time"""
        try:
            with open(os.path.join(self.cache, "evidence", "ids.txt"), encoding="utf-8", errors="replace") as f:
                t = f.read()
        except OSError:
            return None
        m = re.search(rf"^{re.escape(eid)} ([\d: -]{{10,19}})$", t, re.M)
        return m[1] if m else None

    def evidence(self, eid):
        d = os.path.join(self.cache, "evidence")
        for fn in sorted((x for x in os.listdir(d) if x.endswith(".jsonl")), reverse=True) if os.path.isdir(d) else []:
            with open(os.path.join(d, fn), encoding="utf-8") as f:
                for line in f:
                    if eid in line:
                        try:
                            j = json.loads(line)
                        except ValueError:
                            continue
                        if j["id"] == eid:
                            return j
        raise Fail(f"no evidence {eid} in this project")


class Notes:
    """finds addresses mentioned in the project's note folders; cached by file time"""
    TOK = re.compile(r"(?<![0-9A-Za-z])(?:0x|0X|(?:FUN|sub|DAT|LAB|loc|g|RVA)_)?0*([0-9a-fA-F]{4,16})(?![0-9A-Za-z])")
    EXT = (".md", ".txt", ".rst", ".json", ".csv")

    def __init__(self, project, img, work):
        self.roots = project.dirs("notes")
        self.root, self.img = project.root, img
        self.cache = os.path.join(work, f"notes-{hashlib.sha256(project.root.encode()).hexdigest()[:16]}.json")

    def _files(self):
        for r in self.roots:
            for dp, dn, fn in os.walk(r):
                dn[:] = [x for x in dn if not x.startswith(".")]
                for f in fn:
                    p = os.path.join(dp, f)
                    if f.lower().endswith(self.EXT) and os.path.getsize(p) < 5_000_000:
                        yield p

    def index(self):
        try:
            with open(self.cache, encoding="utf-8") as f:
                old = json.load(f)
        except (OSError, ValueError):
            old = {}
        new, changed = {}, False
        for p in self._files():
            st = os.stat(p)
            key = os.path.relpath(p, self.root).replace("\\", "/")
            tag = [st.st_mtime_ns, st.st_size]
            if key in old and old[key][0] == tag:
                new[key] = old[key]
                continue
            changed = True
            h = {}
            with open(p, encoding="utf-8", errors="replace") as f:
                for ln, line in enumerate(f, 1):
                    for m in self.TOK.finditer(line):
                        v = int(m[1], 16)
                        explicit = m[0][:2].lower() == "0x" or "_" in m[0]
                        if not explicit and not (v >= self.img.base and v < self.img.base + self.img.size):
                            continue
                        r = v - self.img.base if v >= self.img.base else v
                        if 0x1000 <= r < self.img.size:
                            q = h.setdefault(f"{r:x}", [])
                            if len(q) < 4 and ln not in q:
                                q.append(ln)
            new[key] = [tag, h]
        if changed or len(new) != len(old):
            atomic(self.cache, json.dumps(new))
        return new

    def find(self, lo, hi):
        """[(file, line, address)], newest file first, one row per file"""
        hits = []
        for f, (tag, h) in self.index().items():
            for k, lines in h.items():
                r = int(k, 16)
                if lo <= r < hi:
                    hits.append((-tag[0], f, lines[0], r))
        out, seen = [], set()
        for _, f, ln, r in sorted(hits):
            if f not in seen:
                seen.add(f)
                out.append((f, ln, r))
        return out
