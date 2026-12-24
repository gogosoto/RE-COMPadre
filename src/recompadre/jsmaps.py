"""Source maps: they lead from squashed JavaScript back to the original files, lines and names."""
import base64
import bisect
import json
import os
import re

from . import jsfiles
from .jstree import Mod
from .util import clean


class Map:
    """a source map, version 3, flat or in sections"""
    B64 = {c: i for i, c in enumerate(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}

    def __init__(self, data):
        j = json.loads(data[4:] if data[:4] == b")]}'" else data)
        self.sources, self.names, self.content, self.rows, self.split = [], [], [], {}, {}
        if "sections" in j:
            for s in j["sections"]:
                self.part(s["map"], s["offset"]["line"], s["offset"]["column"])
        else:
            self.part(j, 0, 0)

    @staticmethod
    def tidy(s):
        s = re.sub(r"^webpack(-internal)?://[^/]*/", "", s.split("?")[0].replace("\\", "/"))
        s = re.sub(r"^(\w+://[^/]*)?/*", "", s)
        return clean("/".join(p for p in s.split("/") if p not in ("", ".", "..")))[:200] or "source"

    def part(self, j, l0, c0):
        so, no = len(self.sources), len(self.names)
        self.sources += [self.tidy(str(s)) for s in j["sources"]]
        self.names += [str(n)[:120] for n in j.get("names", [])]
        c = j.get("sourcesContent") or []
        self.content += [c[i] if i < len(c) and isinstance(c[i], str) else None for i in range(len(j["sources"]))]
        s = ln = cl = nm = 0
        dec = self.B64
        for g, line in enumerate(j["mappings"].encode().split(b";")):
            if not line:
                continue
            col, row = 0, self.rows.setdefault(g + l0, ([], []))
            for seg in line.split(b","):
                v, x, sh = [], 0, 0
                for ch in seg:
                    d = dec[ch]
                    x |= (d & 31) << sh
                    if d & 32:
                        sh += 5
                    else:
                        v.append(-(x >> 1) if x & 1 else x >> 1)
                        x = sh = 0
                if not v:
                    continue
                col += v[0]
                if len(v) >= 4:
                    s, ln, cl = s + v[1], ln + v[2], cl + v[3]
                    if len(v) > 4:
                        nm += v[4]
                    row[0].append(col + (c0 if g == 0 else 0))
                    row[1].append((s + so, ln, cl, nm + no if len(v) > 4 else None))

    def first(self, lo, hi):
        """the first mapped place between two places"""
        for ln in range(lo[0], hi[0] + 1):
            r = self.rows.get(ln)
            i = bisect.bisect_left(r[0], lo[1]) if r and ln == lo[0] else 0
            if r and i < len(r[0]) and (ln < hi[0] or r[0][i] < hi[1]) and r[1][i][0] < len(self.sources):
                return r[1][i]
        return None

    def named(self, hit, kind):
        """the name in the original text, where a function or class starts there"""
        if hit is None or not self.content[hit[0]]:
            return None
        if hit[0] not in self.split:
            self.split[hit[0]] = self.content[hit[0]].split("\n")
        ls = self.split[hit[0]]
        t = ls[hit[1]][hit[2]:] if hit[1] < len(ls) else ""
        m = re.match(r"(?:(?:static|async|get|set)\s+)*\*?([#\w$]+)\s*[(<]" if kind == "method_definition" else r"(?:export\s+|default\s+|async\s+)*(?:function\s*\*?|class)\s+([\w$]+)", t) or kind == "key" and re.match(r"([\w$]+)", t)
        return m[1] if m and m[1] not in ("extends", "constructor", "function", "class", "async", "export", "new", "return", "const", "let", "var", "this") else None

    def at(self, line, col, exact=False):
        """(source number, line, column, name number) for a place in the squashed file, or None"""
        r = self.rows.get(line)
        if not r:
            return None
        i = bisect.bisect_right(r[0], col) - 1
        if i < 0 or exact and r[0][i] != col:
            return None
        h = r[1][i]
        return h if h[0] < len(self.sources) and (h[3] is None or h[3] < len(self.names)) else None


def find(name, b, get):
    """the source map that a file names, carries inside or has beside it, or None"""
    m = jsfiles.map_address(b)
    if m and m.startswith(b"data:"):
        h, _, d = m.partition(b",")
        try:
            return base64.b64decode(d, validate=True) if h.endswith(b"base64") else None
        except ValueError:
            return None
    p = os.path.normpath(os.path.join(os.path.dirname(name), m.decode("utf-8", "replace"))).replace("\\", "/") if m else ""
    return get(p) or get(name + ".map")


def load(r):
    """read the source maps of everything the js.Reader r has read"""
    have = {n: read for n, _, read in r.files.list if n.lower().endswith(".map")}
    for ai, a in enumerate(r.assets):
        j = find(a["name"], a["b"], lambda p: have[p]() if p in have else None)
        if j:
            try:
                r.maps[ai] = Map(j)
            except (ValueError, TypeError, KeyError, IndexError, RecursionError):
                r.info["unknown"].append(f"the source map of {clean(a['name'])} is damaged")


def names(r):
    """original files and names from source maps"""
    out = []
    for ai, sm in r.maps.items():
        made = {}
        for i, f in enumerate(r.fns):
            if f.asset != ai or f.mod.fn == i and f.mod.how == "file":
                continue
            lo, hi = r.unit(ai, f.a), r.unit(ai, f.z)
            hit, end = sm.first(lo, hi), sm.at(*hi)
            if hit is None or f.mod.how == "file" and end and end[0] != hit[0] and r.fns[f.up or 0].up is None and sm.first(r.unit(ai, max(f.a, f.z - 2)), hi) is None:
                continue                                     # it holds several original files
            src = sm.sources[hit[0]]
            q = sm.at(*r.unit(ai, f.nat), exact=True) if f.nat is not None else None
            old = sm.named(sm.at(*lo, exact=True), f.node.type) or sm.named(q, "key")
            if old:
                out.append((i, old))
            elif q and q[3] is not None:
                out.append((i, sm.names[q[3]]))
            if f.mod.how != "file":
                if f.mod.fn == i:
                    f.mod.name = src
                continue
            if src not in made:
                made[src] = next((m for m in r.mods if m.asset == ai and m.name == src), None) or Mod(src, ai, f.a, f.z, "source map")
                if made[src] not in r.mods:
                    r.mods.append(made[src])
            f.mod = made[src]
        for (a, lo, hi), c in r.at_cls.items():
            old = sm.named(sm.at(*r.unit(ai, lo), exact=True), "class") if a == ai else None
            if old:
                r.classes[c].name = old
    return out
