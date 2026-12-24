"""Takes bundles apart: finds the original files that webpack, esbuild, Bun, Browserify, Metro, Parcel, Turbopack and AMD loaders packed into one.

r is the js.Reader that is walking the file. True means: it was a part of a bundle, and its files were handed to the reader."""
import re

from .jstree import FUNCS, Mod, literal, text

RUNNER = re.compile(rb"\[\w+\](?:\[0\])?(?:\.call)?\([^()]{0,60}\.exports\b")          # what every bundler's own loader does: table[id](module, module.exports, ...)
PATHID = re.compile(r"[./@\w-]*[/.][\w./@+-]*")


def module(r, ai, n, how, mid, scope, fi, roles, add, group, deps=None):
    """a function that holds one original file"""
    m = Mod(mid if PATHID.fullmatch(mid) and not mid.isdigit() else mid, ai, n.start_byte, n.end_byte, how, mid, group)
    m.deps = deps
    r.mods.append(m)
    r.group.setdefault(group, {})[mid] = m
    r.function(n, n.type, scope, fi, m, None, ai, r.assets[ai]["b"], add, roles, m)
    return m


def call(r, ai, b, ct, ak, scope, fi, mod, add):
    """modules that are handed to a loader one by one"""
    def names(a):
        return [literal(x) for x in a.named_children]
    if not ak:
        return False
    if ct == "__d" and len(ak) >= 2 and ak[0].type in FUNCS and literal(ak[1]) is not None:                      # Metro (React Native)
        deps = names(ak[2]) if len(ak) > 2 and ak[2].type == "array" else []
        module(r, ai, ak[0], "Metro", literal(ak[1]), scope, fi, ["global", "require", "importDefault", "importAll", "module", "exports", "deps"], add, "metro", deps)
        return True
    parcel = r.assets[ai]["parcel"]
    if parcel is not None and len(ak) == 2 and (ct.endswith(".register") or ct.encode() in parcel) and literal(ak[0]) is not None and ak[1].type in FUNCS:
        module(r, ai, ak[1], "Parcel", literal(ak[0]), scope, fi, ["module", "exports"], add, "parcel")
        return True
    if ct == "define" and ak[-1].type in FUNCS and len(ak) > 1 and any(a.type == "array" for a in ak) and literal(ak[0]) is not None and ak[0].type == "string":   # AMD
        deps = names(next(a for a in ak if a.type == "array"))
        module(r, ai, ak[-1], "AMD", literal(ak[0]), scope, fi, [x if x in ("require", "exports", "module") else ("dep", x) for x in deps], add, "amd", deps)
        return True
    if ct.endswith(".push") or ct.endswith("push"):
        a = ak[0]
        if a.type == "array" and re.search(rb"TURBOPACK", b[max(0, a.start_byte - 300):a.start_byte]):               # Turbopack: [script, id, fn, id, fn...] or [script, {id: fn}]
            kids, wait, any_ = a.named_children, [], False
            if len(kids) > 2 and literal(kids[0]) is not None and literal(kids[1]) is not None and kids[2].type in FUNCS:
                kids = kids[1:]                              # the first text is the script's own name
            for x in kids:
                if x.type in FUNCS and wait:
                    module(r, ai, x, "Turbopack", wait[0], scope, fi, ["turbo", "module", "exports"], add, "turbo")
                    for w in wait[1:]:
                        r.group["turbo"][w] = r.mods[-1]
                    wait, any_ = [], True
                elif x.type == "object":
                    for p in x.named_children:
                        if p.type == "pair" and p.child_by_field_name("value").type in FUNCS:
                            key = p.child_by_field_name("key")
                            module(r, ai, p.child_by_field_name("value"), "Turbopack", literal(key) or text(key), scope, fi, ["turbo", "module", "exports"], add, "turbo")
                            any_ = True
                elif literal(x) is not None:
                    wait.append(literal(x))
            return any_
    return False


def table(r, ai, b, n, scope, fi, mod, hint, add):
    """{12: function(module, exports, require) {...}, ...} or the same as a list"""
    rows, bare = [], n.type == "array"
    for j, c in enumerate(n.named_children):
        if c.type == "comment":
            continue
        if bare:
            rows.append((str(len(rows)), c))
        elif c.type == "pair":
            key = c.child_by_field_name("key")
            rows.append((literal(key) or text(key), c.child_by_field_name("value")))
        elif c.type == "method_definition":
            rows.append((literal(c.child_by_field_name("name")) or text(c.child_by_field_name("name")), c))
        else:
            return False
        if len(rows) == 1 and (rows[0][1] is None or rows[0][1].type not in FUNCS and rows[0][1].type not in ("array", "parenthesized_expression")):
            return False
    if not rows:
        return False
    pre = b[max(0, n.start_byte - 400):n.start_byte]
    # a list of [function, {name: id}]: Browserify, and Parcel 1
    if not bare and all(v.type == "array" and v.named_child_count >= 2 and v.named_children[0].type in FUNCS and v.named_children[1].type == "object" for _, v in rows):
        g = ("list", ai, n.start_byte)
        for key, v in rows:
            deps = {}
            for p in v.named_children[1].named_children:
                if p.type == "pair":
                    q = p.child_by_field_name("key")
                    deps[literal(q) or text(q)] = literal(p.child_by_field_name("value"))
            module(r, ai, v.named_children[0], "Browserify", key, scope, fi, ["require", "module", "exports"], add, g, deps)
        return True
    fs = [(k, v.named_children[0] if v.type == "parenthesized_expression" and v.named_child_count == 1 else v) for k, v in rows]
    if any(v.type not in FUNCS and not (bare and v.type == "comment") for _, v in fs):
        return False
    # __commonJS({"path"(exports, module) {...}}) of esbuild and Bun, with readable names
    if hint and hint[0] == "arg" and re.fullmatch(r"(__(commonJS|esm|commonJSMin|esmMin)\w*)", hint[1] or "") and len(fs) == 1:
        how = ["exports", "module"] if "commonJS" in hint[1] else []
        module(r, ai, fs[0][1], "esbuild", fs[0][0], scope, fi, how, add, ("es", ai))
        r.tables[ai, n.start_byte] = r.mods[-1]
        return True
    name = hint[1] if hint and hint[0] == "name" and hint[1] is not None else None
    loader = b"webpackJsonp" in pre or b"webpackChunk" in pre or re.search(rb"\.push\(\[\[[^\]]*\],\s*$", pre) or re.search(rb"exports\.modules\s*=\s*$", pre)
    if not loader and name is not None:
        loader = name.text in r.assets[ai]["tables"]
    if not loader and hint and hint[0] == "arg" and fi is not None:                                                 # !function(modules) {...}([...]), webpack 4
        loader = re.search(rb"\(\s*$", pre) and RUNNER.search(b[max(0, n.start_byte - 60000):n.start_byte])
    if not loader:
        return False
    for key, v in fs:
        module(r, ai, v, "webpack", key, scope, fi, ["module", "exports", "require"], add, "webpack")
    return True
