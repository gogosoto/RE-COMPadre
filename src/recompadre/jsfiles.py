"""Finds the JavaScript in a file, folder, packed desktop app or extension. Nothing is unpacked to disk and no link is followed out of a folder."""
import hashlib
import io
import json
import os
import re
import struct
import zipfile

from .util import Fail, clean

BIG = 64 << 20                                                   # one file; larger ones are named and left out
ALL = 1 << 30                                                    # everything together
CODE = (".js", ".mjs", ".cjs", ".jsx")
PAGE = (".html", ".htm")
KEEP = CODE + PAGE + (".map", ".node", ".jsc", ".wasm")
FUSE = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
FUSES = ("run as plain Node.js", "cookies are encrypted", "NODE_OPTIONS is obeyed", "Node.js debugging switches are obeyed", "packed code is checked before it runs",
         "code is loaded from the packed file only", "its own start snapshot for the system side", "extra rights for pages opened from files", "WebAssembly trap handlers")


def unzip(z, n):
    """one packed file. A few KB can unpack to many GB, so there is a limit"""
    with z.open(n) as f:
        b = f.read(BIG + 1)
    if len(b) > BIG:
        raise ValueError(f"{clean(n)} is larger than {BIG >> 20} MB")
    return b


class Files:
    """list: [(path, size, read)], in order; notes: what was left out and why"""

    def __init__(self, path):
        self.path, self.list, self.notes, self.skipped, self.what, self.total, self.binaries = path, [], [], 0, "JavaScript", 0, []
        self.integrity = {"same": 0, "different": [], "none": 0}
        if os.path.isdir(path):
            self._folder(path)
        else:
            with open(path, "rb") as f:
                head = f.read(16)
            if path.lower().endswith(".asar"):
                self.what = "packed desktop app code"
                self._asar(path, "")
            elif head[:4] in (b"PK\3\4", b"Cr24"):
                self.what = "JavaScript archive"
                self._zip(path)
            else:
                self._add(os.path.basename(path), os.path.getsize(path), lambda: self._read(path))
                m = path + ".map"
                if os.path.isfile(m) and not os.path.islink(m):
                    self._add(os.path.basename(m), os.path.getsize(m), lambda: self._read(m))
        names = {n for n, _, _ in self.list}
        if "manifest.json" in names and b"manifest_version" in (self.get("manifest.json") or b""):
            self.what = "browser extension"

    @staticmethod
    def _read(p):
        with open(p, "rb") as f:
            return f.read(BIG + 1)

    def _add(self, name, size, read):
        n = name.replace("\\", "/")
        low = n.lower()
        base = low.rsplit("/", 1)[-1]
        if not (low.endswith(KEEP) or base in ("package.json", "manifest.json")):
            return
        if "/node_modules/" in "/" + low and not low.endswith(".node"):
            self.skipped += 1
            return
        if size > BIG or self.total + size > ALL:
            self.notes.append(f"{clean(n)} was not read: {size:,} bytes is over the limit")
            return
        self.total += size
        self.list.append((n, size, read))

    def get(self, name):
        for n, size, read in self.list:
            if n == name:
                b = read()
                return b[:size] if len(b) <= BIG else None
        return None

    def _folder(self, root):
        res = next((r for r in ("resources", "Contents/Resources", "Resources") if os.path.isfile(os.path.join(root, r, "app.asar")) or os.path.isdir(os.path.join(root, r, "app"))), None)
        if res:
            self.what = "Electron desktop app"
            r = os.path.join(root, res)
            for n in ("app.asar", "app"):
                p = os.path.join(r, n)
                if os.path.isfile(p):
                    self._asar(p, "")
                elif os.path.isdir(p):
                    self._walk(p, "")
            self.binaries = self._programs(root)
        else:
            self.what = "JavaScript folder"
            self._walk(root, "")

    def _programs(self, root):
        out = []
        for dp, dn, fn in os.walk(root):
            dn[:] = [d for d in dn if d not in ("resources", "locales", "node_modules") and not os.path.islink(os.path.join(dp, d))]
            out += [p for p in (os.path.join(dp, f) for f in fn) if not os.path.islink(p) and os.path.getsize(p) > 20 << 20]
        return sorted(out)

    def _walk(self, root, prefix):
        for dp, dn, fn in os.walk(root):
            for d in list(dn):
                if os.path.islink(os.path.join(dp, d)) or d in (".git", ".recompadre"):
                    dn.remove(d)
            dn.sort()
            for f in sorted(fn):
                p = os.path.join(dp, f)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                n = prefix + os.path.relpath(p, root).replace("\\", "/")
                if f.lower().endswith(".asar"):
                    self._asar(p, n + "/")
                else:
                    self._add(n, os.path.getsize(p), lambda p=p: self._read(p))

    def _asar(self, path, prefix):
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            h = f.read(16)
            if len(h) < 16:
                raise Fail("this packed file is too short")
            a, hs, _, n = struct.unpack("<4I", h)
            if a != 4 or n > hs or hs > min(size, 256 << 20):
                raise Fail("this is not a packed app file, or it is damaged")
            try:
                tree = json.loads(f.read(n))
            except (ValueError, RecursionError):
                raise Fail("the table of contents of this packed file is damaged")
        base, todo = 8 + hs, [("", tree)]

        def read(p, at, n):
            with open(p, "rb") as f:
                f.seek(at)
                return f.read(n)
        while todo:
            d, t = todo.pop()
            files = t.get("files") if isinstance(t, dict) else None
            for k, v in sorted(files.items()) if isinstance(files, dict) else ():
                if not isinstance(v, dict) or "/" in k or "\\" in k or k in ("..", ".", ""):
                    self.notes.append(f"an entry with an unsafe name was refused: {clean(str(k))[:80]}")
                    continue
                q = d + k
                if "files" in v:
                    todo.append((q + "/", v))
                elif "link" in v:
                    self.notes.append(f"a link was not followed: {clean(q)}")
                else:
                    try:
                        s, at = int(v.get("size", 0)), int(v.get("offset", 0))
                    except (TypeError, ValueError):
                        s = -1
                    if v.get("unpacked"):
                        p = os.path.join(path + ".unpacked", *q.split("/"))
                        if os.path.isfile(p) and os.path.realpath(p).startswith(os.path.realpath(path + ".unpacked") + os.sep):
                            self._add(prefix + q, os.path.getsize(p), lambda p=p: self._read(p))
                        continue
                    if s < 0 or at < 0 or base + at + s > size:
                        self.notes.append(f"{clean(q)} does not fit inside the packed file")
                        continue
                    before = len(self.list)
                    self._add(prefix + q, s, lambda at=base + at, s=s: read(path, at, s))
                    if len(self.list) > before:
                        want = (v.get("integrity") or {}).get("hash") if isinstance(v.get("integrity"), dict) else None
                        if not want:
                            self.integrity["none"] += 1
                        elif hashlib.sha256(read(path, base + at, s)).hexdigest() == want:
                            self.integrity["same"] += 1
                        else:
                            self.integrity["different"].append(q)
        self.list.sort(key=lambda x: x[0])

    def _zip(self, path):
        def read(n):
            with zipfile.ZipFile(path) as z, z.open(n) as f:
                return f.read(BIG + 1)
        try:
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if not i.is_dir():
                        if ".." in i.filename.replace("\\", "/").split("/"):
                            self.notes.append(f"an entry with an unsafe name was refused: {clean(i.filename)[:80]}")
                            continue
                        self._add(i.filename, i.file_size, lambda n=i.filename: read(n))
        except zipfile.BadZipFile:
            raise Fail("this is a damaged zip archive")

    def fingerprint(self):
        """one SHA-256 for a folder: the names and bytes of everything that is read"""
        h = hashlib.sha256()
        for n, size, read in self.list:
            h.update(f"{n}\0{size}\0".encode() + hashlib.sha256(read()).digest())
        return h.hexdigest()

    @staticmethod
    def stamp_of(path):
        """changes when a file in the folder does, without reading it"""
        h = hashlib.sha256()
        for dp, dn, fn in os.walk(path):
            dn.sort()
            for f in sorted(fn):
                p = os.path.join(dp, f)
                if f.lower().endswith(KEEP + (".asar", ".json")) and not os.path.islink(p):
                    st = os.stat(p)
                    h.update(f"{p}\0{st.st_size}\0{st.st_mtime_ns}\0".encode())
        return h.hexdigest()

    def fuses(self):
        """[(program, [(name, state)])]: the switches built into an Electron program"""
        out = []
        for p in self.binaries:
            with open(p, "rb") as f:
                keep, at = b"", -1
                while at < 0:
                    b = f.read(1 << 24)
                    if not b:
                        break
                    keep = keep[-64:] + b
                    at = keep.find(FUSE)
                if at < 0:
                    continue
                keep = keep[at:] + f.read(64)
            v, n = keep[len(FUSE)], min(keep[len(FUSE) + 1], 32)
            state = keep[len(FUSE) + 2:len(FUSE) + 2 + n]
            if v == 1:
                out.append((os.path.basename(p), [(FUSES[i] if i < len(FUSES) else f"switch {i}", {48: "off", 49: "on", 114: "removed", 144: "inherited"}.get(x, "unknown")) for i, x in enumerate(state)]))
        return out


def scripts(name, data):
    """[(name, text as bytes)] of the code in one file. A page can hold several"""
    if not name.lower().endswith(PAGE):
        return [(name, data)]
    out, low, at, i = [], data.lower(), 0, 0
    while (a := low.find(b"<script", at)) >= 0:
        b = low.find(b">", a)
        z = low.find(b"</script", b)
        if b < 0 or z < 0:
            break
        i, at = i + 1, z + 8
        t = re.search(rb"\btype\s*=\s*[\"']?([\w/+-]+)", low[a:min(b, a + 4000)])
        if data[b + 1:z].strip() and (not t or t[1] in (b"module", b"text/javascript", b"application/javascript")):
            out.append((f"{name}#{i}", data[b + 1:z]))
    return out


def map_address(b):
    """where the code says its source map is, or None"""
    at = b.rfind(b"sourceMappingURL=")
    m = re.match(rb"[^\s'\"]+", b[at + 17:]) if at > 2 and b[max(0, at - 6):at].strip()[-1:] in (b"#", b"@") else None
    return m[0] if m and len(b) - at - 17 - m.end() < 200 else None


def looks_like_js(path, head):
    """a text file whose ending says JavaScript"""
    return path.lower().endswith(CODE + PAGE) and b"\0" not in head


def in_zip(path):
    try:
        with zipfile.ZipFile(path) as z:
            return any(n.lower().endswith(CODE) for n in z.namelist())
    except (zipfile.BadZipFile, OSError, io.UnsupportedOperation):
        return False
