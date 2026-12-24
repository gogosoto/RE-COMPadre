"""What a JavaScript app is made of: windows, messages between page and system, pages and web addresses."""
import bisect
import re

from .jstree import FUNCS, literal, text
from .util import clean

SEND = {"ipcRenderer.send", "ipcRenderer.invoke", "ipcRenderer.sendSync", "ipcRenderer.postMessage"}
TAKE = {"ipcMain.on", "ipcMain.once", "ipcMain.handle", "ipcMain.handleOnce", "ipcMain.addListener"}
BACK = {"ipcRenderer.on", "ipcRenderer.once", "ipcRenderer.addListener"}
NET = re.compile(r"^(fetch|axios(::\w*|\.\w+)?|axios::default(\.\w+)?|WebSocket|EventSource|\*\.(sendBeacon|open|get|post|put|patch|delete|request|ajax)|navigator\.sendBeacon|XMLHttpRequest#open|(\$|jQuery)\.(ajax|get|post|getJSON)|importScripts)$")
URL = re.compile(r"^(https?|wss?)://[\w.\-\[\]${}:@]+")


def study(r, uses):
    """adds message steps to uses, and fills r.info. Only literal names are joined"""
    sends, takes, info, byfn = {}, {}, r.info, {}
    for u in uses:
        if u[2] == "call" and isinstance(u[3], int):
            byfn.setdefault(u[3], []).append(u)

    def names(node, scope, fi):
        """the literal texts an argument can be: itself, or what callers of a small wrapper pass in"""
        v = r.ev(node, scope)
        if v and v[0] == "str":
            return [(v[1], fi, None)]
        if node.type == "identifier":
            f = r.fns[scope.fn]
            while f.node.type == "arrow_function" and f.up is not None and text(node) not in f.scope.names:
                f = r.fns[f.up]
            ps = f.node.child_by_field_name("parameters")
            ps = ps.named_children if ps is not None else [f.node.child_by_field_name("parameter")]
            at = next((i for i, p in enumerate(ps) if p is not None and p.type == "identifier" and p.text == node.text), None)
            b = f.scope.names.get(text(node))
            if at is not None and b is not None and b.kind == "param" and not b.writes:
                out = []
                for u in byfn.get(r.at_fn.get((f.asset, f.a, f.z)), []):
                    a = u[5].named_children if u[5] is not None and u[5].type == "arguments" else []
                    w = r.ev(a[at], u[6]) if at < len(a) else None
                    if w and w[0] == "str":
                        out.append((w[1], u[0], u[1]))
                return out
        return []
    for u in list(uses):
        if u[2] not in ("call", "new") or not isinstance(u[3], str) or u[5] is None or u[5].type != "arguments":
            continue
        fi, at, kind, t, how, args, scope, v = u
        a = [x for x in args.named_children if x.type != "comment"]
        e = t[10:].removeprefix("remote.") if t.startswith("electron::") else ""
        if a and (e in SEND | TAKE | BACK or e == "BrowserWindow#webContents.send" or t == "*.send" and _tomain(u)):
            ch = names(a[0], scope, fi)
            if not ch:
                info["unknown"].append(f"the channel of {t} in function {fi} is worked out while running")
            for c, who, seen in ch:
                side = "page" if e in SEND | BACK else "system"
                d = takes if e in TAKE | BACK else sends
                f = r.ev(a[1], scope) if len(a) > 1 else None
                d.setdefault(("system" if e in TAKE or e in SEND else "page", c), []).append((who, at if seen is None else seen, f[1] if f and f[0] == "fn" else None, t, side))
        elif e == "contextBridge.exposeInMainWorld" and len(a) > 1:
            k, o = literal(a[0]), r.ev(a[1], scope)
            if k is None:
                info["unknown"].append("a name given to the page is worked out while running")
                continue
            fs = []
            if o and o[0] == "obj":
                for p in o[1].named_children:
                    q = p.child_by_field_name("key" if p.type == "pair" else "name")
                    n = text(p) if p.type == "shorthand_property_identifier" else text(q) if q is not None else None
                    if n:
                        g = r.member(o, n)
                        fs.append([n, g[1] if g and g[0] == "fn" else None])
            info["exposed"].append([k, fs, fi, at])
        elif e in ("BrowserWindow", "BrowserView", "WebContentsView") and kind == "new":
            o = a[0] if a else None
            o = r.ev(o, scope) if o is not None else None
            row = {}
            w = r.member(o, "webPreferences") if o and o[0] == "obj" else None
            if w and w[0] == "obj":
                for p in w[1].named_children:
                    if p.type == "pair":
                        x = p.child_by_field_name("value")
                        row[clean(text(p.child_by_field_name("key")))[:40]] = clean({"!0": "true", "!1": "false"}.get(text(x), text(x)))[:120]
            info["windows"].append([e, row, fi, at, bool(o and o[0] == "obj")])
        elif NET.match(t) and a:
            s = _joined(a[1] if t in ("*.open", "XMLHttpRequest#open", "*.request") and len(a) > 1 else a[0], r, scope)
            if s and (URL.match(s) or s[:1] == "/" or t in ("fetch", "WebSocket", "EventSource") or t.startswith("axios")):
                (info["addresses"] if not (t in ("*.get", "*.post", "*.put", "*.delete", "*.patch") and any(x.type in FUNCS for x in a[1:])) else info["pages"]).append([clean(s)[:200], t, fi, at])
    for (to, c), rows in sorted(sends.items()):
        got = takes.get((to, c), [])
        info["channels"].append([c, to, [[w, at, t] for w, at, _, t, _ in rows], [[w, at, h, t] for w, at, h, t, _ in got]])
        for w, at, _, _, _ in rows:
            for _, _, h, _, _ in got:
                if h is not None:
                    uses.append([w, at, "message", h, c, None, None, None])
    for (to, c), rows in sorted(takes.items()):
        if (to, c) not in sends:
            info["channels"].append([c, to, [], [[w, at, h, t] for w, at, h, t, _ in rows]])
    shown = {f"{k}.{n}": f for k, fs, _, _ in info["exposed"] for n, f in fs if f is not None}
    for u in uses:                                               # window.api.copy() in a page is the function the preload script exposed
        if u[2] == "call" and isinstance(u[3], str) and u[3] in shown:
            u[3], u[4] = shown[u[3]], "exposed to the page"
    seen = {(x[2], x[3]) for x in info["addresses"]}
    for u in uses:
        if u[2] == "string" and URL.match(u[3]) and (u[0], u[1]) not in seen:
            info["addresses"].append([clean(u[3])[:200], "text", u[0], u[1]])
    _pages(r, info)
    for n, size, read in r.files.list:
        if n.rsplit("/", 1)[-1] == "package.json" and "/" not in n:
            import json
            try:
                j = json.loads(read())
                info["start"].append(clean(str(j.get("main", "index.js")))[:200])
                info["title"] = clean(f"{j.get('productName') or j.get('name')} {j.get('version', '')}")[:120]
            except (ValueError, AttributeError):
                info["unknown"].append("package.json cannot be read")


def _tomain(u):
    """something.send(channel): only when the receiver is a window's webContents, or the event of a message handler"""
    callee = u[5].parent
    c = callee.child_by_field_name("function") if callee is not None else None
    o = c.child_by_field_name("object") if c is not None and c.type == "member_expression" else None
    return o is not None and re.search(r"(\.webContents|\.sender)$", text(o)[-40:]) is not None


def _joined(n, r, scope):
    """a literal address, with ${...} where something is filled in while running"""
    if n.type == "template_string":
        return "".join((_joined(c.named_children[0], r, scope) if c.named_child_count else None) or "${...}" if c.type == "template_substitution" else text(c) for c in n.named_children)
    if n.type == "binary_expression":
        a, b = _joined(n.child_by_field_name("left"), r, scope), _joined(n.child_by_field_name("right"), r, scope)
        return (a or "${...}") + (b or "${...}") if a or b else None
    v = r.ev(n, scope)
    return v[1] if v and v[0] == "str" else None


def _pages(r, info):
    """{path: "/cart", component: ...}: an object with a path and something to show for it"""
    for ai, a in enumerate(r.assets):
        order = sorted((i for i, f in enumerate(r.fns) if f.asset == ai), key=lambda i: (r.fns[i].a, -r.fns[i].z))
        for m in re.finditer(rb"""\bpath\s*:\s*(["'`])(/[^"'`\n]{0,120}|)\1""", a["b"]):
            n = a["tree"].root_node.named_descendant_for_byte_range(m.start(), m.end())
            while n is not None and n.type != "object":
                n = n.parent if n.end_byte - n.start_byte < 4000 else None
            if n is None:
                continue
            keys = {text(p.child_by_field_name("key")) if p.type == "pair" else text(p) for p in n.named_children if p.type in ("pair", "shorthand_property_identifier")}
            if keys & {"component", "element", "view", "children", "loader", "lazy", "Component", "render", "redirect", "handler", "loadChildren", "loadComponent", "page", "action", "name"}:
                info["pages"].append([clean(m[2].decode("utf-8", "replace")), "route", _owner(r, order, m.start()), m.start()])


def _owner(r, order, at):
    """the innermost function at a place; order: the functions of one file by where they start, outer ones first"""
    k = bisect.bisect_right(order, at, key=lambda i: r.fns[i].a) - 1
    i = order[k] if k >= 0 else None
    while i is not None and not r.fns[i].a <= at < r.fns[i].z:
        i = r.fns[i].up
    return i if i is not None else 0
