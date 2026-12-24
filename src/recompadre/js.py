"""Reads JavaScript: takes bundles apart, finds every function, and works out what each name refers to. It never runs the code.

A name counts as resolved only when it leads to one declaration that is never given another value. Everything else stays marked:
`*.save` is a method called save on something we cannot identify, `?x` is a variable whose value is not known."""
import bisect
import functools
import gc
import hashlib
import json
import os
import re

import tree_sitter_javascript
from tree_sitter import Language, Parser

from . import jsfiles
from .managed import Code, Method, Use
from .util import Fail, atomic, clean, roomy

LANG = Language(tree_sitter_javascript.language())
KIND = [LANG.node_kind_for_id(i) for i in range(LANG.node_kind_count)]
FUNCS = {"function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration"}
RUNNER = re.compile(rb"\[\w+\](?:\[0\])?(?:\.call)?\([^()]{0,60}\.exports\b")          # what every bundler's own loader does: table[id](module, module.exports, ...)
ROUTE = re.compile(r"/[\w:*.~()?/\[\]$+-]*")
PATHID = re.compile(r"[./@\w-]*[/.][\w./@+-]*")
HOLD = 400                                                       # a value longer than this is not a name


def parse(b):
    return Parser(LANG).parse(b)


class Scope:
    __slots__ = ("up", "names", "home", "fn")

    def __init__(self, up, home=None, fn=None):
        self.up, self.names, self.home, self.fn = up, {}, home or self, up.fn if fn is None else fn


class Bind:
    __slots__ = ("kind", "init", "later", "writes", "val", "at")

    def __init__(self, kind, init, at):
        self.kind, self.init, self.later, self.writes, self.val, self.at = kind, init, None, 0, 0, at    # val: 0 not worked out yet, 1 being worked out


class Fn:
    __slots__ = ("node", "scope", "name", "up", "mod", "asset", "cls", "nat", "roles", "a", "z", "named")


class Mod:
    """one original file: an asset, or a part of a bundle"""
    __slots__ = ("name", "asset", "a", "z", "how", "id", "props", "stars", "whole", "deps", "fn", "group", "cjs", "touched")

    def __init__(self, name, asset, a, z, how, id=None, group=None):
        self.name, self.asset, self.a, self.z, self.how, self.id, self.group = name, asset, a, z, how, id, group
        self.props, self.stars, self.whole, self.deps, self.fn, self.cjs, self.touched = {}, [], None, None, None, False, set()


class Cls:
    __slots__ = ("name", "body", "ext", "scope", "methods", "statics", "asset", "mod")


def text(n):
    return n.text.decode("utf-8", "replace")


def literal(n):
    """the value of a plain string, or None"""
    if n is None:
        return None
    if n.type == "string":
        t = text(n)[1:-1]
        return unescape(t) if "\\" in t else t
    if n.type == "template_string" and not any(c.type == "template_substitution" for c in n.named_children):
        return unescape(text(n)[1:-1])
    if n.type == "number":
        return text(n)
    return None


def unescape(t):
    def one(m):
        s = m[1]
        if s[0] in "ux" and len(s) > 1:
            v = int(re.sub(r"[ux{}]", "", s), 16)
            return chr(v) if v < 0x110000 else "?"
        return {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}.get(s, s)
    t = re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])", one, t)
    return t.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


class Reader:
    """the whole app"""

    def __init__(self, files):
        self.files, self.assets, self.fns, self.mods, self.classes = files, [], [], [], []
        self.calls, self.idents, self.strings, self.assigns, self.props, self.tables, self.errors = [], [], [], [], {}, {}, 0
        self.at_fn, self.at_cls, self.extra, self.group, self.byname, self.setprops = {}, {}, {}, {}, {}, set()
        self.maps, self.info = {}, {"start": [], "windows": [], "exposed": [], "channels": [], "native": [], "pages": [], "addresses": [], "unknown": []}
        for name, size, read in files.list:
            low = name.lower()
            if low.endswith(jsfiles.CODE + jsfiles.PAGE):
                for n, b in jsfiles.scripts(name, read()):
                    self.asset(n, b)
            elif low.endswith(".node"):
                self.info["native"].append(clean(name))

    # ------------------------------------------------------------------------ first pass: what is declared, called and written
    def asset(self, name, b):
        tree = parse(b)
        i, root = len(self.assets), tree.root_node
        self.assets.append({"name": name, "b": b, "tree": tree, "lines": None, "tables": {m[1] for m in re.finditer(rb"(?<![\w$.])([\w$]+)" + RUNNER.pattern, b)},
                            "parcel": {m[1] for m in re.finditer(rb"(?<![\w$.])([\w$]+)\s*=\s*[\w$.]+\.register\b", b)} if b"parcelRequire" in b else None})
        if root.has_error:
            self.errors += 1
        m = Mod(name, i, 0, len(b), "file")
        self.mods.append(m)
        self.byname[name] = m
        top = Scope.__new__(Scope)
        top.up, top.names, top.home, top.fn = None, {}, top, None
        f = self._fn(root, top, "", None, m, i)
        m.fn, top.fn = f, f
        try:
            self.walk(i, b, root, top, f, m)
        except RecursionError:
            self.errors += 1
            self.info["unknown"].append(f"{clean(name)} is nested too deep and was read only in part")

    def _fn(self, node, scope, name, up, mod, asset, nat=None):
        f = Fn()
        f.node, f.scope, f.name, f.up, f.mod, f.asset, f.cls, f.nat, f.roles, f.a, f.z, f.named = node, scope, name, up, mod, asset, None, nat, None, node.start_byte, node.end_byte, False
        f_i = len(self.fns)
        self.fns.append(f)
        self.at_fn[asset, f.a, f.z] = f_i
        return f_i

    def declare(self, scope, kind, n, init):
        s = scope.home if kind == "var" else scope
        k = text(n)
        b = s.names.get(k)
        if b is None:
            s.names[k] = Bind(kind, init, n.start_byte)
        elif init is not None:
            if b.init is None and b.kind == "var":
                b.init = init
            else:
                b.writes += 1

    def pattern(self, scope, kind, n, init, push):
        """names declared by a pattern such as {a, b: [c] = 1}"""
        t = n.type
        if t in ("identifier", "shorthand_property_identifier_pattern"):
            self.declare(scope, kind, n, init)
        elif t == "object_pattern":
            for c in n.named_children:
                if c.type == "shorthand_property_identifier_pattern":
                    self.declare(scope, kind, c, ("prop", init, text(c)) if init else None)
                elif c.type == "pair_pattern":
                    k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                    key = text(k) if k.type == "property_identifier" else literal(k)
                    if k.type == "computed_property_name":
                        push(k)
                    self.pattern(scope, kind, v, ("prop", init, key) if init and key else None, push)
                elif c.type == "object_assignment_pattern":
                    self.pattern(scope, kind, c.child_by_field_name("left"), None, push)
                    push(c.child_by_field_name("right"))
                else:
                    self.pattern(scope, kind, c, None, push)
        elif t in ("array_pattern", "rest_pattern"):
            for c in n.named_children:
                self.pattern(scope, kind, c, None, push)
        elif t == "assignment_pattern":
            self.pattern(scope, kind, n.child_by_field_name("left"), None, push)
            push(n.child_by_field_name("right"))
        elif t not in ("comment", "ERROR"):
            push(n)

    def written(self, scope, n, value, push):
        """the left side of an assignment"""
        t = n.type
        if t == "identifier":
            self.assigns.append((None, scope, text(n), value))
        elif t in ("object_pattern", "array_pattern", "rest_pattern"):
            for c in n.named_children:
                self.written(scope, c, None, push)
        elif t == "pair_pattern":
            self.written(scope, n.child_by_field_name("value"), None, push)
        elif t == "shorthand_property_identifier_pattern":
            self.assigns.append((None, scope, text(n), None))
        elif t in ("assignment_pattern", "object_assignment_pattern"):
            self.written(scope, n.child_by_field_name("left"), None, push)
            push(n.child_by_field_name("right"))
        elif t == "parenthesized_expression":
            for c in n.named_children:
                self.written(scope, c, value, push)
        else:
            push(n)

    def walk(self, ai, b, root, top, f0, m0):
        """visit every node once. An explicit stack, because squashed code can be nested thousands deep"""
        st = [(root, top, f0, m0, None)]
        pop, add, kinds = st.pop, st.append, KIND
        while st:
            n, scope, fi, mod, hint = pop()
            k = kinds[n.kind_id] if n.kind_id < len(kinds) else "ERROR"

            def push(c, h=None):
                add((c, scope, fi, mod, h))
            if k == "identifier":
                self.idents.append((n, scope, fi, mod))
                continue
            if k in ("string", "template_string"):
                self.strings.append((n, fi))
                if k == "template_string":
                    for c in n.named_children:
                        push(c)
                continue
            if k == "call_expression" or k == "new_expression":
                callee = n.child_by_field_name("function" if k[0] == "c" else "constructor")
                args = n.child_by_field_name("arguments")
                if callee is None:
                    continue
                if callee.type == "identifier" and callee.text in (b"await", b"yield"):          # await(x) is not a call; the grammar cannot always tell
                    push(args)
                    continue
                self.calls.append((n, callee, args, scope, fi, mod, k[0] == "n"))
                inner = callee
                while inner.type == "parenthesized_expression" and inner.named_child_count == 1:
                    inner = inner.named_children[0]
                ak = [] if args is None else [args] if args.type == "template_string" else [c for c in args.named_children if c.type != "comment"]
                if inner.type != "identifier":
                    push(inner, ("called", ak, scope) if inner.type in FUNCS else None)
                else:
                    self.idents.append((inner, scope, None, mod))
                ct = text(inner)[-60:] if inner.type != "call_expression" and inner.end_byte - inner.start_byte < 200 else ""
                if self.bundle_call(ai, b, ct, ak, scope, fi, mod, add):
                    continue
                ev = literal(ak[0]) if ak and ak[0].type in ("string", "template_string") else None
                sets = len(ak) == 4 and ak[1].type == "string" and ak[2].type == ak[3].type == "arrow_function"         # Parcel: export(exports, "name", () => value, v => value = v)
                for c in ak:
                    push(c, ("setter",) if sets and c == ak[3] else ("arg", ct, ev))
                continue
            if k in FUNCS:
                self.function(n, k, scope, fi, mod, hint, ai, b, add)
                continue
            if k in ("variable_declaration", "lexical_declaration"):
                kind = "var" if k[0] == "v" else "let"
                for c in n.named_children:
                    if c.type != "variable_declarator":
                        continue
                    nm, v = c.child_by_field_name("name"), c.child_by_field_name("value")
                    self.pattern(scope, kind, nm, ("node", v, scope) if v else None, push)
                    if v:
                        push(v, ("name", nm if nm.type == "identifier" else None))
                continue
            if k == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is None or right is None:
                    continue
                self.written(scope, left, ("node", right, scope), push)
                if left.type in ("member_expression", "subscript_expression"):
                    self.assigns.append((left, scope, fi, right))
                    push(right, ("name", left.child_by_field_name("property")))
                else:
                    push(right, ("name", left if left.type == "identifier" else None))
                continue
            if k in ("augmented_assignment_expression", "update_expression"):
                t = n.child_by_field_name("left" if k[0] == "a" else "argument")
                if t is not None:
                    self.written(scope, t, None, push)
                    if t.type in ("member_expression", "subscript_expression"):
                        self.assigns.append((t, scope, fi, None))
                    elif t.type == "identifier":
                        self.assigns.append((None, scope, text(t), None))
                if k[0] == "a":
                    push(n.child_by_field_name("right"))
                continue
            if k in ("class", "class_declaration"):
                self.cls(n, k, scope, fi, mod, hint, ai, push, add)
                continue
            if k == "statement_block" or k in ("for_statement", "switch_body"):
                s = Scope(scope, scope.home)
                for c in n.named_children:
                    add((c, s, fi, mod, None))
                continue
            if k == "for_in_statement":
                s = Scope(scope, scope.home)
                left, kd = n.child_by_field_name("left"), n.child_by_field_name("kind")
                if left is not None:
                    if kd is not None:
                        self.pattern(s, "var" if text(kd) == "var" else "let", left, None, push)
                    else:
                        self.written(scope, left, None, push)
                for f in ("right", "body"):
                    c = n.child_by_field_name(f)
                    if c is not None:
                        add((c, s, fi, mod, None))
                continue
            if k == "catch_clause":
                s = Scope(scope, scope.home)
                p = n.child_by_field_name("parameter")
                if p is not None:
                    self.pattern(s, "let", p, None, push)
                add((n.child_by_field_name("body"), s, fi, mod, None))
                continue
            if k == "object":
                if self.bundle_table(ai, b, n, scope, fi, mod, hint, add):
                    continue
                for c in n.named_children:
                    if c.type == "pair":
                        key, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                        if key.type == "computed_property_name":
                            push(key)
                        if v is not None:
                            push(v, ("name", key))
                    elif c.type == "shorthand_property_identifier":
                        self.idents.append((c, scope, fi, mod))
                    else:
                        push(c)
                continue
            if k == "array" and self.bundle_table(ai, b, n, scope, fi, mod, hint, add):
                continue
            if k == "import_statement":
                self.imports(n, scope, mod)
                continue
            if k == "export_statement":
                self.exports(n, scope, mod, push)
                continue
            if k in ("jsx_opening_element", "jsx_self_closing_element"):
                nm = n.child_by_field_name("name")
                if nm is not None and (nm.type == "member_expression" or text(nm)[:1].isupper()):
                    self.calls.append((n, nm, None, scope, fi, mod, "jsx"))
                for c in n.named_children:
                    if c != nm:
                        push(c)
                continue
            if k in ("comment", "property_identifier", "number", "regex", "private_property_identifier", "statement_identifier", "hash_bang_line"):
                continue
            only = hint if k in ("parenthesized_expression", "ternary_expression", "binary_expression", "sequence_expression", "await_expression") else None
            for c in n.named_children:
                push(c, only)

    def function(self, n, k, scope, fi, mod, hint, ai, b, add, roles=None, own=None):
        nm = n.child_by_field_name("name")
        name, nat, cls = text(nm) if nm is not None else "", nm.start_byte if nm is not None else None, None
        if not name and hint:
            if hint[0] == "name" and hint[1] is not None:
                h = hint[1]
                name, nat = literal(h) or text(h), h.start_byte
            elif hint[0] == "arg":
                w = re.sub(r"[^\w$]", "", re.split(r"[.\[(]", hint[1])[-1]) or "a_call"
                name = f"in_{w}" + ("_" + re.sub(r"[^\w-]+", "_", hint[2])[:30] if hint[2] else "")
            elif hint[0] == "class":
                name = text(hint[1]) if hint[1] is not None else ""
        if hint and hint[0] == "class":
            cls = hint[2]
        given = n.child_by_field_name("parameter") or n.child_by_field_name("parameters")
        if k == "arrow_function" and hint and (hint[0] == "setter" or name == "set") and given is not None:
            e = n.child_by_field_name("body")
            if e.type == "assignment_expression" and e.child_by_field_name("left").type == "identifier" and e.child_by_field_name("right").text == given.text.strip(b"()"):
                self._fn(n, scope, "set", fi, mod, ai)           # the setter of an export. If another file uses it, settle() sees that
                return
        if len(name) > 80 or "\n" in name:
            name = ""
        i = self._fn(n, None, name, fi, own or mod, ai, nat)
        f = self.fns[i]
        f.named = nm is not None
        f.cls = cls if cls is not None else self.fns[fi].cls if k == "arrow_function" else None
        if k in ("function_declaration", "generator_function_declaration") and nm is not None:
            self.declare(scope, "let", nm, ("fn", i))
        s = Scope(scope, None, i)
        s.home = s
        f.scope, f.roles = s, roles
        if own is not None:
            own.fn = i
        if k in ("function_expression", "generator_function") and nm is not None:
            o = Scope(scope, scope.home)
            o.names[name] = Bind("let", ("fn", i), nm.start_byte)
            s.up = o

        def push(c, h=None):
            add((c, s, i, own or mod, h))
        ps = n.child_by_field_name("parameters")
        one = n.child_by_field_name("parameter")
        given = hint[1] if hint and hint[0] == "called" and not any(a.type == "spread_element" for a in hint[1]) else []
        for j, p in enumerate([one] if one is not None else [c for c in ps.named_children if c.type != "comment"] if ps is not None else []):
            init = ("role", roles[j], own) if roles and j < len(roles) and roles[j] else ("node", given[j], hint[2]) if j < len(given) else None
            self.pattern(s, "param", p, init, push)
        body = n.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            for c in body.named_children:
                push(c)
        elif body is not None:
            push(body)
        if nm is not None and nm.type == "computed_property_name":
            add((nm, scope, fi, mod, None))

    def cls(self, n, k, scope, fi, mod, hint, ai, push, add):
        nm = n.child_by_field_name("name")
        c = Cls()
        c.name = text(nm) if nm is not None else text(hint[1]) if hint and hint[0] == "name" and hint[1] is not None else ""
        c.body, c.scope, c.asset, c.mod, c.methods, c.statics, c.ext = n.child_by_field_name("body"), scope, ai, mod, {}, {}, None
        ci = len(self.classes)
        self.classes.append(c)
        self.at_cls[ai, n.start_byte, n.end_byte] = ci
        s = Scope(scope, scope.home)
        if nm is not None:
            if k == "class_declaration":
                self.declare(scope, "let", nm, ("cls", ci))
            else:
                s.names[c.name] = Bind("let", ("cls", ci), nm.start_byte)
        for x in n.named_children:
            if x.type == "class_heritage":
                for y in x.named_children:
                    c.ext = ("node", y, scope)
                    push(y)
        for x in c.body.named_children if c.body is not None else ():
            static = any(y.type == "static" for y in x.children[:2])
            if x.type == "method_definition":
                key = text(x.child_by_field_name("name"))
                if not any(y.type in ("get", "set") for y in x.children[:3]):
                    (c.statics if static else c.methods)[key] = x
                add((x, s, fi, mod, ("class", x.child_by_field_name("name"), (ci, static))))
            elif x.type == "field_definition":
                p, v = x.child_by_field_name("property"), x.child_by_field_name("value")
                if v is not None:
                    if v.type in FUNCS:
                        (c.statics if static else c.methods)[text(p)] = v
                    add((v, s, fi, mod, ("class", p, (ci, static))))
            elif x.type != "comment":
                add((x, s, fi, mod, None))

    # ------------------------------------------------------------------------ ES modules
    def imports(self, n, scope, mod):
        src = literal(n.child_by_field_name("source"))
        if src is None:
            return
        self.strings.append((n.child_by_field_name("source"), mod.fn if mod.fn is not None else 0))
        for c in n.named_children:
            if c.type == "import_clause":
                for x in c.named_children:
                    if x.type == "identifier":
                        self.declare(scope, "let", x, ("from", mod, src, "default"))
                    elif x.type == "namespace_import":
                        self.declare(scope, "let", x.named_children[0], ("from", mod, src, None))
                    elif x.type == "named_imports":
                        for y in x.named_children:
                            if y.type == "import_specifier":
                                a, b = y.child_by_field_name("name"), y.child_by_field_name("alias")
                                self.declare(scope, "let", b if b is not None else a, ("from", mod, src, literal(a) or text(a)))

    def exports(self, n, scope, mod, push):
        src, d, v = literal(n.child_by_field_name("source")), n.child_by_field_name("declaration"), n.child_by_field_name("value")
        if d is not None:
            push(d)
            names = [d.child_by_field_name("name")] if d.child_by_field_name("name") is not None else []
            default = any(c.type == "default" for c in n.children)
            if default:
                mod.props["default"] = ("node", names[0] if names else d, scope)
            else:
                todo = names or [c.child_by_field_name("name") for c in d.named_children if c.type == "variable_declarator"]
                while todo:
                    x = todo.pop()
                    if x.type in ("identifier", "shorthand_property_identifier_pattern"):
                        mod.props[text(x)] = ("name", text(x), scope)
                    elif x.type == "pair_pattern":
                        todo.append(x.child_by_field_name("value"))
                    else:
                        todo += x.named_children
        if v is not None:
            push(v, None)
            mod.props["default"] = ("node", v, scope)
        for c in n.named_children:
            if c.type == "export_clause":
                for x in c.named_children:
                    if x.type == "export_specifier":
                        a, b = x.child_by_field_name("name"), x.child_by_field_name("alias")
                        k = literal(a) or text(a)
                        mod.props[(literal(b) or text(b)) if b is not None else k] = ("from", mod, src, k) if src is not None else ("name", k, scope)
            elif c.type == "namespace_export":
                mod.props[text(c.named_children[0])] = ("from", mod, src, None)
        if src is not None and any(c.type == "*" for c in n.children):
            mod.stars.append(src)

    # ------------------------------------------------------------------------ bundles
    def module(self, ai, n, how, mid, scope, fi, roles, add, group, deps=None):
        """a function that holds one original file"""
        m = Mod(mid if PATHID.fullmatch(mid) and not mid.isdigit() else mid, ai, n.start_byte, n.end_byte, how, mid, group)
        m.deps = deps
        self.mods.append(m)
        self.group.setdefault(group, {})[mid] = m
        self.function(n, n.type, scope, fi, m, None, ai, self.assets[ai]["b"], add, roles, m)
        return m

    def bundle_call(self, ai, b, ct, ak, scope, fi, mod, add):
        """modules that are handed to a loader one by one"""
        def names(a):
            return [literal(x) for x in a.named_children]
        if not ak:
            return False
        if ct == "__d" and len(ak) >= 2 and ak[0].type in FUNCS and literal(ak[1]) is not None:                      # Metro (React Native)
            deps = names(ak[2]) if len(ak) > 2 and ak[2].type == "array" else []
            self.module(ai, ak[0], "Metro", literal(ak[1]), scope, fi, ["global", "require", "importDefault", "importAll", "module", "exports", "deps"], add, "metro", deps)
            return True
        parcel = self.assets[ai]["parcel"]
        if parcel is not None and len(ak) == 2 and (ct.endswith(".register") or ct.encode() in parcel) and literal(ak[0]) is not None and ak[1].type in FUNCS:
            self.module(ai, ak[1], "Parcel", literal(ak[0]), scope, fi, ["module", "exports"], add, "parcel")
            return True
        if ct == "define" and ak[-1].type in FUNCS and len(ak) > 1 and any(a.type == "array" for a in ak) and literal(ak[0]) is not None and ak[0].type == "string":   # AMD
            deps = names(next(a for a in ak if a.type == "array"))
            self.module(ai, ak[-1], "AMD", literal(ak[0]), scope, fi, [x if x in ("require", "exports", "module") else ("dep", x) for x in deps], add, "amd", deps)
            return True
        if ct.endswith(".push") or ct.endswith("push"):
            a = ak[0]
            if a.type == "array" and re.search(rb"TURBOPACK", b[max(0, a.start_byte - 300):a.start_byte]):               # Turbopack: [script, id, fn, id, fn...] or [script, {id: fn}]
                kids, wait, any_ = a.named_children, [], False
                if len(kids) > 2 and literal(kids[0]) is not None and literal(kids[1]) is not None and kids[2].type in FUNCS:
                    kids = kids[1:]                              # the first text is the script's own name
                for x in kids:
                    if x.type in FUNCS and wait:
                        self.module(ai, x, "Turbopack", wait[0], scope, fi, ["turbo", "module", "exports"], add, "turbo")
                        for w in wait[1:]:
                            self.group["turbo"][w] = self.mods[-1]
                        wait, any_ = [], True
                    elif x.type == "object":
                        for p in x.named_children:
                            if p.type == "pair" and p.child_by_field_name("value").type in FUNCS:
                                key = p.child_by_field_name("key")
                                self.module(ai, p.child_by_field_name("value"), "Turbopack", literal(key) or text(key), scope, fi, ["turbo", "module", "exports"], add, "turbo")
                                any_ = True
                    elif literal(x) is not None:
                        wait.append(literal(x))
                return any_
        return False

    def bundle_table(self, ai, b, n, scope, fi, mod, hint, add):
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
                self.module(ai, v.named_children[0], "Browserify", key, scope, fi, ["require", "module", "exports"], add, g, deps)
            return True
        fs = [(k, v.named_children[0] if v.type == "parenthesized_expression" and v.named_child_count == 1 else v) for k, v in rows]
        if any(v.type not in FUNCS and not (bare and v.type == "comment") for _, v in fs):
            return False
        # __commonJS({"path"(exports, module) {...}}) of esbuild and Bun, with readable names
        if hint and hint[0] == "arg" and re.fullmatch(r"(__(commonJS|esm|commonJSMin|esmMin)\w*)", hint[1] or "") and len(fs) == 1:
            how = ["exports", "module"] if "commonJS" in hint[1] else []
            self.module(ai, fs[0][1], "esbuild", fs[0][0], scope, fi, how, add, ("es", ai))
            self.tables[ai, n.start_byte] = self.mods[-1]
            return True
        name = hint[1] if hint and hint[0] == "name" and hint[1] is not None else None
        loader = b"webpackJsonp" in pre or b"webpackChunk" in pre or re.search(rb"\.push\(\[\[[^\]]*\],\s*$", pre) or re.search(rb"exports\.modules\s*=\s*$", pre)
        if not loader and name is not None:
            loader = name.text in self.assets[ai]["tables"]
        if not loader and hint and hint[0] == "arg" and fi is not None:                                                 # !function(modules) {...}([...]), webpack 4
            loader = re.search(rb"\(\s*$", pre) and RUNNER.search(b[max(0, n.start_byte - 60000):n.start_byte])
        if not loader:
            return False
        for key, v in fs:
            self.module(ai, v, "webpack", key, scope, fi, ["module", "exports", "require"], add, "webpack")
        return True

    # ------------------------------------------------------------------------ second pass: what does a name stand for?
    def find(self, scope, name):
        while scope is not None:
            b = scope.names.get(name)
            if b is not None:
                return b
            scope = scope.up
        return None

    def settle(self):
        """count writes, then fill in what every module exports"""
        sets = []
        for a in self.assigns:
            if a[0] is None:
                b = self.find(a[1], a[2])
                if b is not None:
                    b.writes += 1
                    b.later = a[3]
            else:
                sets.append(a)
        self.wrappers()
        for left, scope, fi, right in sets:
            o, p = self.ev(left.child_by_field_name("object"), scope), left.child_by_field_name("property") or left.child_by_field_name("index")
            if p is None:
                continue
            k = text(p) if p.type in ("property_identifier", "private_property_identifier") else literal(p)
            v = ("node", right, scope) if right is not None else None
            if o and k and o[0] == "exports":
                if v:
                    o[1].props.setdefault(k, v)
                    o[1].cjs = True
            elif o and k == "exports" and o[0] == "module":
                o[1].whole = v if o[1].whole is None else o[1].whole
            elif o and o[0] in ("mod", "interop") and k:
                o[1].touched.add(k)
            elif o and o[0] in ("obj", "fn", "cls", "proto") and k:
                key = (o[0], o[1] if o[0] != "obj" else (o[1].start_byte, o[1].end_byte, o[3]), k)
                self.extra[key] = v if key not in self.extra else None
        for n, callee, args, scope, fi, mod, new in self.calls:
            if args is None or args.type != "arguments" or new:
                continue
            ak = args.named_children
            if len(ak) == 3 and ak[2].type == "object" and text(callee).endswith("defineProperty") and literal(ak[1]) is not None:
                o = self.ev(ak[0], scope)
                if o and o[0] == "exports" and literal(ak[1]) != "__esModule":
                    g = self.getter(ak[2], scope)
                    if g:
                        o[1].props.setdefault(literal(ak[1]), g)
            elif len(ak) == 2 and ak[1].type == "object" or len(ak) in (3, 4) and ak[1].type == "string" and ak[2].type in FUNCS:
                f = self.ev(callee, scope)
                helper = f and (f[0] == "req" and f[2] in ("d", "__export", "s") or f[0] == "fn" and b"get:" in self.src(f[1])[:400] and b"enumerable" in self.src(f[1])[:400])
                if helper:
                    o = self.ev(ak[0], scope)
                    rows = [(text(p.child_by_field_name("key")) if p.child_by_field_name("key").type == "property_identifier" else literal(p.child_by_field_name("key")), p.child_by_field_name("value"))
                            for p in ak[1].named_children if p.type == "pair"] if len(ak) == 2 else [(literal(ak[1]), ak[2])]
                    for k, v in rows:
                        r = self.returned(v, scope) if v is not None and v.type in FUNCS else None
                        if r and o and k:
                            if o[0] == "exports":
                                o[1].props.setdefault(k, r)
                            elif o[0] == "obj":
                                self.extra.setdefault(("obj", (o[1].start_byte, o[1].end_byte, o[3]), k), r)
            elif len(ak) in (1, 2) and ak[0].type == "array" and callee.type == "member_expression":                    # Turbopack: ctx.s(["name", () => value, ...])
                f = self.ev(callee, scope)
                if f and f[0] == "turbo" and f[2] in ("s", "esm"):
                    k = None
                    for x in ak[0].named_children:
                        if x.type == "string":
                            k = literal(x)
                        elif x.type in FUNCS and k:
                            r = self.returned(x, scope)
                            if r:
                                f[1].props.setdefault(k, r)
                            k = None
        for b in self.allbinds():                                # values worked out before the exports were known may be incomplete
            b.val = 0

    def allbinds(self):
        seen = set()
        for f in self.fns:
            s = f.scope
            while s is not None and id(s) not in seen:
                seen.add(id(s))
                yield from s.names.values()
                s = s.up
        for _, scope, _, _ in self.idents:
            s = scope
            while s is not None and id(s) not in seen:
                seen.add(id(s))
                yield from s.names.values()
                s = s.up

    def wrappers(self):
        """squashed esbuild and Bun bundles: name = helper((exports, module) => {...}), where helper builds {exports: {}} on first use"""
        kinds = {}
        for n, callee, args, scope, fi, mod, new in self.calls:
            if new or callee.type != "identifier" or args is None or args.named_child_count != 1:
                continue
            a = args.named_children[0]
            if (n.start_byte, "t") in kinds or a.type not in FUNCS and not (a.type == "object" and self.tables.get((self._asset(fi), a.start_byte))):
                continue
            b = self.find(scope, text(callee))
            if b is None or b.writes or not b.init or b.init[0] not in ("node", "fn"):
                continue
            if id(b) not in kinds:
                x = b.init[1] if b.init[0] == "node" else self.fns[b.init[1]].node
                t = x.text if x.end_byte - x.start_byte < 900 else b""
                kinds[id(b)] = "cjs" if re.search(rb"exports\s*:\s*\{\s*\}", t) and re.search(rb"\.exports\s*,", t) else "esm" if x.type in FUNCS and re.fullmatch(rb"\(?\(?(\w+)\s*,\s*(\w+)\)?\s*=>\s*\(?\)?\s*=>.{0,120}\1\s*=\s*0.{0,80}", t, re.S) else ""
            how = kinds[id(b)]
            if not how:
                continue
            ai = self._asset(fi)
            if a.type == "object":
                m = self.tables[ai, a.start_byte]
            else:
                i = self.at_fn.get((ai, a.start_byte, a.end_byte))
                m = Mod(f"L{self.line(ai, a.start_byte)[0]}C{self.line(ai, a.start_byte)[1]}", ai, a.start_byte, a.end_byte, "esbuild", str(a.start_byte), ("es", ai))
                self.mods.append(m)
                f = self.fns[i]
                old, m.fn = f.mod, i
                f.name = ""
                self.move(i, old, m)
                ps = f.node.child_by_field_name("parameters")
                if how == "cjs" and ps is not None:
                    for p, r in zip(ps.named_children, ("exports", "module")):
                        if p.type == "identifier":
                            f.scope.names[text(p)].init = ("role", r, m)
            self.tables[ai, n.start_byte, n.end_byte] = (how, m)

    def move(self, i, old, new):
        """a function and everything inside it now belong to another module"""
        f = self.fns[i]
        lo, hi = f.a, f.z
        for j in range(i, len(self.fns)):
            g = self.fns[j]
            if g.asset == f.asset and lo <= g.a and g.z <= hi and g.mod is old:
                g.mod = new
        for c in self.classes:
            if c.asset == f.asset and c.mod is old and c.body is not None and lo <= c.body.start_byte < hi:
                c.mod = new

    def _asset(self, fi):
        return self.fns[fi].asset

    def src(self, i):
        f = self.fns[i]
        return self.assets[f.asset]["b"][f.a:f.z]

    def getter(self, obj, scope):
        for p in obj.named_children:
            if p.type == "pair":
                k, v = text(p.child_by_field_name("key")), p.child_by_field_name("value")
                if k == "value":
                    return ("node", v, scope)
                if k == "get" and v.type in FUNCS:
                    return self.returned(v, scope)
            elif p.type == "method_definition" and text(p.child_by_field_name("name")) == "get":
                return self.returned(p, scope)
        return None

    def returned(self, fn, scope):
        """what a one-line function gives back"""
        b = fn.child_by_field_name("body")
        i = next((self.at_fn[k] for k in ((a, fn.start_byte, fn.end_byte) for a in (self.fns[scope.fn].asset,)) if k in self.at_fn), None)
        s = self.fns[i].scope if i is not None else scope
        if b is None:
            return None
        if b.type != "statement_block":
            return ("node", b, s)
        r = [c for c in b.named_children if c.type != "comment"]
        if len(r) == 1 and r[0].type == "return_statement" and r[0].named_child_count:
            return ("node", r[0].named_children[0], s)
        return None

    def value(self, b, deep=0):
        """the one value of a declared name, or None"""
        if b.val not in (0, 1):
            return b.val[0]
        if b.val == 1:
            return None
        b.val = 1
        src = b.init if b.writes == 0 else b.later if b.writes == 1 and b.init is None and b.kind != "param" else None
        v = self.source(src, deep + 1)
        b.val = (v,)
        return v

    def source(self, x, deep=0):
        if x is None or deep > 40:
            return None
        k = x[0]
        if k == "node":
            return self.ev(x[1], x[2], deep)
        if k in ("fn", "cls"):
            return x
        if k == "name":
            b = self.find(x[2], x[1])
            return self.value(b, deep) if b else ("glob", x[1])
        if k == "prop":
            return self.member(self.source(x[1], deep + 1), x[2], deep + 1)
        if k == "from":
            m = self.locate(x[1], x[2])
            return m if x[3] is None else self.member(m, x[3], deep + 1)
        if k == "role":
            r, m = x[1], x[2]
            if isinstance(r, tuple):
                return self.locate(m, r[1])
            return {"module": ("module", m), "exports": ("exports", m), "require": ("require", m), "importDefault": ("require", m), "importAll": ("require", m), "deps": ("deps", m), "turbo": ("turbo", m, None)}.get(r)
        return None

    def locate(self, m, spec):
        """which module does this text name, seen from module m?"""
        if spec is None:
            return None
        spec = str(spec)
        g = self.group.get(m.group) if m.group else None
        if g:
            t = m.deps.get(spec, spec) if isinstance(m.deps, dict) else spec
            if t in g:
                return ("mod", g[t])
            if m.how == "webpack":
                return ("mod?", spec)
        if spec[:1] == ".":
            base = m.name.split("#")[0].rsplit("/", 1)[0] + "/" if "/" in m.name else ""
            p = os.path.normpath(base + spec).replace("\\", "/")
            for t in (p, *(p + e for e in (".js", ".mjs", ".cjs", ".jsx", "/index.js", "/index.mjs", "/index.cjs"))):
                if t in self.byname:
                    return ("mod", self.byname[t])
            return ("glob", p + "::")
        if spec.startswith("/") and spec[1:] in self.byname:
            return ("mod", self.byname[spec[1:]])
        return ("glob", (spec[5:] if spec.startswith("node:") else spec) + "::")

    def exported(self, m, k, deep=0, seen=()):
        if deep > 40 or m in seen:
            return None
        if k in m.touched:                                       # another file gives it a new value
            return ("glob", f"{self.modname(m)}::{k}")
        if k in m.props:
            return self.source(m.props[k], deep + 1) or ("glob", f"{self.modname(m)}::{k}")
        if m.whole is not None:
            w = self.source(m.whole, deep + 1)
            if k == "default" and not (w and w[0] == "obj"):
                return w
            r = self.member(w, k, deep + 1) if w else None
            if r or k == "default":
                return r or ("mod", m)
        if k == "default" and m.cjs:
            return ("mod", m)
        for s in m.stars:
            o = self.locate(m, s)
            if o and o[0] == "mod":
                r = self.exported(o[1], k, deep + 1, seen + (m,))
                if r and r[0] != "glob":
                    return r
        return ("glob", f"{self.modname(m)}::{k}")

    def member(self, o, k, deep=0):
        if o is None or k is None or deep > 40:
            return None
        t = o[0]
        if t == "mod":
            return self.exported(o[1], k, deep)
        if t == "interop":                                       # what bundlers wrap around an import: .default and .a lead back to the module itself
            m = o[1]
            if k in ("default", "a"):
                return self.exported(m, "default", deep) if "default" in m.props else ("mod", m)
            return self.exported(m, k, deep)
        if t == "mod?":
            return ("glob", f"module {o[1]}::{k}")
        if t == "module":
            return ("exports", o[1]) if k == "exports" else None
        if t == "exports":
            return self.exported(o[1], k, deep)
        if t == "require":
            return ("req", o[1], k)
        if t == "turbo":
            return ("turbo", o[1], k)
        if t in ("glob", "inst"):
            g = o[1] if o[1].endswith("::") else o[1] + ("." if t == "glob" else "#")
            if t == "glob" and g in ("window.", "globalThis.", "self.", "global."):
                return ("glob", k)
            return ("glob", g + k) if len(g) < 200 else None
        if t == "obj":
            key = ("obj", (o[1].start_byte, o[1].end_byte, o[3]), k)
            if key in self.extra:                                # given a value later; if it also had one from the start, either is possible
                had = any(text(q) == k for p in o[1].named_children for q in [p if p.type == "shorthand_property_identifier" else p.child_by_field_name("key" if p.type == "pair" else "name")] if q is not None)
                return None if had else self.source(self.extra[key], deep + 1)
            for p in o[1].named_children:
                if p.type == "pair":
                    q = p.child_by_field_name("key")
                    if (text(q) if q.type == "property_identifier" else literal(q)) == k:
                        return self.ev(p.child_by_field_name("value"), o[2], deep + 1)
                elif p.type == "shorthand_property_identifier" and text(p) == k:
                    b = self.find(o[2], k)
                    return self.value(b, deep) if b else ("glob", k)
                elif p.type == "method_definition" and text(p.child_by_field_name("name")) == k and not any(c.type in ("get", "set") for c in p.children[:2]):
                    i = self.at_fn.get((o[3], p.start_byte, p.end_byte))
                    return ("fn", i) if i is not None else None
            return None
        if t == "cls":
            if k == "prototype":
                return ("proto", o[1])
            return self.lookup(o[1], k, True, deep)
        if t in ("this", "thiscls"):
            return self.lookup(o[1], k, t == "thiscls", deep)
        if t == "super":
            return self.lookup(o[1], k, o[2], deep)
        if t == "new":
            return self.lookup(o[1], k, False, deep)
        if t == "fn":
            if k in ("call", "apply", "bind"):
                return ("bound", o[1], k)
            key = ("fn", o[1], k)
            return self.source(self.extra[key], deep + 1) if key in self.extra else ("protofn", o[1]) if k == "prototype" else None
        return None

    def lookup(self, ci, k, static, deep=0):
        """a method of a class or of the classes it extends"""
        seen = set()
        while ci is not None and ci not in seen:
            seen.add(ci)
            c = self.classes[ci]
            x = (c.statics if static else c.methods).get(k)
            if x is not None:
                if ("proto" if not static else "cls", ci, k) in self.extra:
                    return None
                i = self.at_fn.get((c.asset, x.start_byte, x.end_byte))
                return ("fn", i) if i is not None else None
            e = self.source(c.ext, deep + 1) if c.ext else None
            if e and e[0] == "glob":
                return ("glob", f"{e[1]}#{k}")
            ci = e[1] if e and e[0] == "cls" else None
        return None

    def ev(self, n, scope, deep=0):
        """what an expression stands for: a tuple whose first item is the kind, or None when it cannot be known"""
        if n is None or deep > 40:
            return None
        t = n.type
        if t == "identifier" or t == "shorthand_property_identifier":
            k = text(n)
            b = self.find(scope, k)
            if b is not None:
                return self.value(b, deep)
            m = self.fns[scope.fn].mod
            if k in ("exports", "module", "require"):
                return (k, m)
            return ("glob", k)
        if t in ("member_expression", "subscript_expression"):
            o = self.ev(n.child_by_field_name("object"), scope, deep + 1)
            p = n.child_by_field_name("property") if t[0] == "m" else n.child_by_field_name("index")
            k = (text(p) if t[0] == "m" else literal(p)) if p is not None else None
            if o and o[0] == "deps" and k and k.isdigit() and isinstance(o[1].deps, list) and int(k) < len(o[1].deps):
                return ("id", o[1].deps[int(k)])
            return self.member(o, k, deep + 1)
        if t == "parenthesized_expression":
            c = [x for x in n.named_children if x.type != "comment"]
            return self.ev(c[0], scope, deep + 1) if len(c) == 1 else None
        if t == "sequence_expression":
            return self.ev(n.named_children[-1], scope, deep + 1)
        if t == "assignment_expression":
            return self.ev(n.child_by_field_name("right"), scope, deep + 1)
        if t == "this":
            c = self.fns[scope.fn].cls
            return (("thiscls" if c[1] else "this"), c[0]) if c else None
        if t == "super":
            c = self.fns[scope.fn].cls
            e = self.source(self.classes[c[0]].ext, deep + 1) if c and self.classes[c[0]].ext else None
            return ("super", e[1], c[1]) if e and e[0] == "cls" else ("glob", e[1] + "#") if e and e[0] == "glob" else None
        if t in ("string", "template_string", "number"):
            v = literal(n)
            return ("str", v) if v is not None else None
        ai = self.fns[scope.fn].asset
        if t in FUNCS:
            i = self.at_fn.get((ai, n.start_byte, n.end_byte))
            return ("fn", i) if i is not None else None
        if t in ("class", "class_declaration"):
            i = self.at_cls.get((ai, n.start_byte, n.end_byte))
            return ("cls", i) if i is not None else None
        if t == "object":
            return ("obj", n, scope, ai)
        if t == "new_expression":
            c = self.ev(n.child_by_field_name("constructor"), scope, deep + 1)
            return ("new", c[1]) if c and c[0] == "cls" else ("inst", c[1]) if c and c[0] == "glob" else None
        if t == "await_expression":
            r = self.ev(n.named_children[0], scope, deep + 1) if n.named_child_count else None
            return r if r and r[0] in ("mod", "mod?", "interop") or r and r[0] == "glob" and r[1].endswith("::") else None
        if t == "call_expression":
            return self.result(n, scope, ai, deep)
        return None

    def result(self, n, scope, ai, deep):
        """what a call gives back, where that is certain"""
        w = self.tables.get((ai, n.start_byte, n.end_byte))
        if w:
            return ("wrap", w[1])
        c, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        a = [x for x in args.named_children if x.type != "comment"] if args is not None and args.type == "arguments" else []
        if c.type == "import":
            return self.locate(self.fns[scope.fn].mod, literal(a[0])) if a and literal(a[0]) is not None else None
        f = self.ev(c, scope, deep + 1)
        if not f and "parcel" in self.group and c.type == "identifier" and len(a) == 1 and literal(a[0]) in self.group["parcel"]:
            b = self.find(scope, text(c))
            if b is not None and b.init and b.init[0] == "node" and b"parcelRequire" in b.init[1].text[:200]:
                return ("mod", self.group["parcel"][literal(a[0])])
        if not f:
            return None
        k = f[0]
        if k == "wrap":
            return ("mod", f[1])
        if k == "require" and a:
            v = self.ev(a[0], scope, deep + 1)
            return self.locate(f[1], v[1]) if v and v[0] in ("str", "id") and v[1] is not None else None
        if k == "req" and a:                                     # webpack's helpers: require.n(module), require.t(...)
            v = self.ev(a[0], scope, deep + 1)
            return ("interop", v[1]) if f[2] == "n" and v and v[0] == "mod" else v if f[2] in ("bind",) else None
        if k == "turbo" and a:
            v = self.ev(a[0], scope, deep + 1)
            return self.locate(f[1], v[1]) if f[2] in ("r", "i") and v and v[0] == "str" else None
        if k == "loader" and a:
            v = self.ev(a[0], scope, deep + 1)
            m = self.group.get("webpack", {}).get(v[1]) if v and v[0] == "str" else None
            return ("mod", m) if m else None
        if k == "interop":
            return self.member(f, "default", deep + 1)
        if k == "bound" and f[2] == "bind":
            return ("fn", f[1])
        if k == "fn":
            t = self.src(f[1])
            if len(t) < 900 and a:
                if RUNNER.search(t) and b"exports" in t:         # the bundle's own loader, used directly by the start code
                    v = self.ev(a[0], scope, deep + 1)
                    m = self.group.get("webpack", {}).get(v[1]) if v and v[0] == "str" else None
                    return ("mod", m) if m else None
                if b"__esModule" in t or b"default" in t and b"enumerable" in t:
                    v = self.ev(a[0], scope, deep + 1)
                    if v and v[0] == "mod":
                        return ("interop", v[1])
                    if v and v[0] == "glob" and v[1].endswith("::"):
                        return v
                    if v and v[0] == "obj":                      # __toCommonJS(names)
                        return v
            return None
        if k == "glob" and f[1] in ("Object.freeze", "Object.seal") and a:
            return self.ev(a[0], scope, deep + 1)
        return None

    # ------------------------------------------------------------------------ names and places
    def line(self, ai, at):
        """(line, column), both counted from 1, column in characters"""
        a = self.assets[ai]
        if a["lines"] is None:
            a["lines"] = [0] + [m.end() for m in re.finditer(rb"\n", a["b"])]
        i = bisect.bisect_right(a["lines"], at) - 1
        return i + 1, len(a["b"][a["lines"][i]:at].decode("utf-8", "replace")) + 1

    def modname(self, m):
        return clean(m.name)

    def naming(self):
        """give each function the best name that the code itself proves: its own, or the name it is exported under"""
        better = {}
        for m in self.mods:
            whole = self.source(m.whole) if m.whole else None
            rows = dict(m.props)
            if whole and whole[0] == "obj":
                for p in whole[1].named_children:
                    if p.type in ("pair", "method_definition"):
                        q = p.child_by_field_name("key" if p.type == "pair" else "name")
                        k = text(q) if q.type == "property_identifier" else literal(q)
                        if k:
                            rows.setdefault(k, ("node", p.child_by_field_name("value") if p.type == "pair" else p, whole[2]))
                    elif p.type == "shorthand_property_identifier":
                        rows.setdefault(text(p), ("name", text(p), whole[2]))
                for (t, key, k), v in self.extra.items():
                    if t == "obj" and key == (whole[1].start_byte, whole[1].end_byte, whole[3]):
                        rows.setdefault(k, v)
            for k, v in rows.items():
                r = self.source(v)
                if r and r[0] in ("fn", "cls") and k != "default":
                    old = better.get(r)
                    if old is None or len(k) > len(old):
                        better[r] = k
        for (t, i), k in better.items():
            o = self.fns[i] if t == "fn" else self.classes[i]
            if len(k) > len(o.name) or o.name.startswith("in_"):
                o.name = k
        for i, x in self.orig_names():
            self.fns[i].name = x
        full, used = [], {}
        for i, f in enumerate(self.fns):
            if f.mod.fn == i:
                n = "(module)"
            else:
                n = re.sub(r"\s+", " ", f.name) or "(unnamed)"
                if f.cls and f.node.type != "arrow_function" or f.cls and f.up is not None and self.fns[f.up].cls != f.cls:
                    n = (self.classes[f.cls[0]].name or "(class)") + "." + n
            n = f"{self.modname(f.mod)}::{clean(n)}"
            used.setdefault(n, []).append(i)
            full.append(n)
        for n, who in used.items():
            if len(who) > 1:
                for i in who:
                    full[i] = f"{n}@{self.spot(self.fns[i].asset, self.fns[i].a)}"
        self.full = full

    def spot(self, ai, at):
        r = self.line(ai, at)
        return f"{r[0]}:{r[1]}"

    # ------------------------------------------------------------------------ source maps
    def sourcemaps(self):
        have = {n: (s, r) for n, s, r in self.files.list if n.lower().endswith(".map")}
        for ai, a in enumerate(self.assets):
            b, j = a["b"], None
            m = jsfiles.map_address(b)
            n = a["name"]
            if m and m.startswith(b"data:"):
                import base64
                try:
                    h, _, d = m.partition(b",")
                    j = base64.b64decode(d, validate=True) if h.endswith(b"base64") else None
                except ValueError:
                    j = None
            else:
                rel = os.path.normpath(os.path.join(os.path.dirname(n), m.decode("utf-8", "replace"))).replace("\\", "/") if m else ""
                hit = have.get(rel) or have.get(n + ".map")
                j = hit[1]() if hit else None
            if j:
                try:
                    self.maps[ai] = Map(j)
                except (ValueError, TypeError, KeyError, IndexError, RecursionError):
                    self.info["unknown"].append(f"the source map of {clean(n)} is damaged")

    def orig_names(self):
        """original files and names from source maps"""
        names = []
        for ai, sm in self.maps.items():
            made = {}
            for i, f in enumerate(self.fns):
                if f.asset != ai or f.mod.fn == i and f.mod.how == "file":
                    continue
                lo, hi = self.unit(ai, f.a), self.unit(ai, f.z)
                hit, end = sm.first(lo, hi), sm.at(*hi)
                if hit is None or f.mod.how == "file" and end and end[0] != hit[0] and self.fns[f.up or 0].up is None and sm.first(self.unit(ai, max(f.a, f.z - 2)), hi) is None:
                    continue                                     # it holds several original files
                src = sm.sources[hit[0]]
                q = sm.at(*self.unit(ai, f.nat), exact=True) if f.nat is not None else None
                old = sm.named(sm.at(*lo, exact=True), f.node.type) or sm.named(q, "key")
                if old:
                    names.append((i, old))
                elif q and q[3] is not None:
                    names.append((i, sm.names[q[3]]))
                if f.mod.how != "file":
                    if f.mod.fn == i:
                        f.mod.name = src
                    continue
                if src not in made:
                    made[src] = next((m for m in self.mods if m.asset == ai and m.name == src), None) or Mod(src, ai, f.a, f.z, "source map")
                    if made[src] not in self.mods:
                        self.mods.append(made[src])
                f.mod = made[src]
            for (a, lo, hi), c in self.at_cls.items():
                old = sm.named(sm.at(*self.unit(ai, lo), exact=True), "class") if a == ai else None
                if old:
                    self.classes[c].name = old
        return names

    def unit(self, ai, at):
        """(line, column) counted from 0 in UTF-16 units, as source maps do"""
        ln, _ = self.line(ai, at)
        a = self.assets[ai]
        s = a["b"][a["lines"][ln - 1]:at]
        return ln - 1, len(s) if s.isascii() else len(s.decode("utf-8", "replace").encode("utf-16-le")) // 2

    # ------------------------------------------------------------------------ the finished model
    def finish(self):
        self.settle()
        uses, out = [], []
        for n, callee, args, scope, fi, mod, new in self.calls:
            inner = callee
            while inner.type == "parenthesized_expression" and inner.named_child_count == 1:
                inner = inner.named_children[0]
            if inner.type == "sequence_expression":
                inner = inner.named_children[-1]
            at = args.start_byte if args is not None else n.start_byte
            if inner.type == "import":
                v, how = self.result(n, scope, self._asset(fi), 0), "import"
            elif (w := self.ev(n, scope)) and w[0] in ("mod", "interop") and w[1].fn is not None and (g := self.ev(inner, scope) or w[1].group == "parcel" and ("require",)) and g[0] in ("require", "loader", "wrap", "turbo", "fn") and self.loads(g, args):
                v, how = ("fn", w[1].fn), "loads"
            else:
                v, how = self.ev(inner, scope), "jsx" if new == "jsx" else "new" if new else ""
            uses.append([fi, at, "new" if new is True else "call", self.target(v, inner, new), how, args, scope, v])
        for n, scope, fi, mod in self.idents:
            if fi is None:
                continue
            b = self.find(scope, text(n))
            v = self.value(b) if b else None
            if v and v[0] == "fn":
                uses.append([fi, n.start_byte, "lambda", v[1], "", None, None, v])
        for n, callee, args, scope, fi, mod, new in self.calls:
            for a in args.named_children if args is not None and args.type == "arguments" else ():
                if a.type in FUNCS:
                    i = self.at_fn.get((self._asset(fi), a.start_byte, a.end_byte))
                    if i is not None and self.fns[i].mod.fn != i:
                        uses.append([fi, a.start_byte, "lambda", i, "", None, None, ("fn", i)])
                elif a.type in ("member_expression",):
                    v = self.ev(a, scope)
                    if v and v[0] == "fn":
                        uses.append([fi, a.start_byte, "lambda", v[1], "", None, None, v])
        for left, scope, fi, right in (a for a in self.assigns if a[0] is not None):
            o = self.ev(left, scope)
            p = left.child_by_field_name("property") or left.child_by_field_name("index")
            k = (text(p) if p.type != "string" else literal(p)) if p is not None else None
            if k and len(k) < 80:
                uses.append([fi, left.start_byte, "write", o[1] if o and o[0] == "glob" else "*." + k if left.type[0] == "m" or p.type == "string" else "*[...]", "", None, None, None])
        for n, fi in self.strings:
            v = literal(n) if n.type == "string" else "${}".join(unescape(text(c)) for c in n.named_children if c.type in ("string_fragment", "escape_sequence")) if n.type == "template_string" else None
            if n.type == "template_string":
                v = "".join("${...}" if c.type == "template_substitution" else unescape(text(c)) for c in n.named_children)
            if v and v not in ("use strict",):
                uses.append([fi, n.start_byte, "string", v[:HOLD], "", None, None, None])
        from . import jsapp
        jsapp.study(self, uses)
        self.sourcemaps()
        self.naming()
        for u in uses:
            t = u[3]
            out.append(Use(u[0], u[1], u[2], self.full[t] if isinstance(t, int) else t if u[2] == "string" else clean(t), u[4]))
        out.sort(key=lambda u: (u.method, u.at))
        return out

    def loads(self, g, args):
        """is this call the bundle's own loader, and not a helper around it?"""
        return g[0] != "fn" or bool(RUNNER.search(self.src(g[1])[:900]))

    def target(self, v, node, new):
        """the text or function number that a call goes to"""
        if v:
            k = v[0]
            if k in ("fn", "bound"):
                return v[1]
            if k in ("cls", "super"):
                r = self.lookup(v[1], "constructor", False)      # a class without one uses its parent's
                return r[1] if r and r[0] == "fn" else f"{self.modname(self.classes[v[1]].mod)}::{self.classes[v[1]].name or '(class)'}"
            if k == "glob":
                return v[1].rstrip(":#")
            if k == "inst":
                return v[1]
            if k in ("mod", "interop", "wrap"):
                w = self.source(v[1].whole) if v[1].whole and k == "mod" else self.member(v, "default") if k == "interop" else None
                if w and w[0] in ("fn", "cls"):
                    return self.target(w, node, new)
                return f"(loads {self.modname(v[1])})" if k == "wrap" else self.modname(v[1]) + "::default"
            if k == "mod?":
                return f"module {v[1]}"
            if k == "require":
                return "require"
            if k == "req":
                return f"require.{v[2]}"
            if k == "turbo":
                return f"context.{v[2]}"
        if node.type == "member_expression":
            return "*." + text(node.child_by_field_name("property"))[:80]
        if node.type == "subscript_expression":
            return "*[...]"
        if node.type == "super":
            return "super"
        if node.type == "identifier":
            return "?" + text(node)[:80]
        if node.type in FUNCS:
            return "?function"
        return "?" + node.type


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


# ---------------------------------------------------------------------------- the model that the commands use
class Js(Code):
    """methods and uses, like Android and Java code, plus places in files"""

    def __init__(self, files, j):
        super().__init__()
        self.files, self.j = files, j
        self.methods = [Method(f"{j['assets'][f[0]]}:{f[4]}", f[3], (f[0], f[1], f[2])) for f in j["fns"]]
        self.uses = [Use(*u) for u in j["uses"]]
        self.bad = j["errors"]
        self._b, self._lines = {}, {}
        self.of, self.to = {}, {}
        for u in self.uses:
            self.of.setdefault(u.method, []).append(u)
            self.to.setdefault(u.target, []).append(u)
        self.by_name = {m.name: i for i, m in enumerate(self.methods)}
        self.by_id = {m.id: i for i, m in enumerate(self.methods)}
        self.written = {}

    def bytes(self, ai):
        if ai not in self._b:
            n = self.j["assets"][ai]
            b = self.files.get(n.split("#")[0]) if not self.files.get(n) else self.files.get(n)
            for k, t in jsfiles.scripts(n.split("#")[0], b or b""):
                if k == n:
                    b = t
            self._b[ai] = b
        return self._b[ai]

    def where(self, i, at):
        """file:line:column of a place in method i"""
        ai = self.methods[i].code[0]
        if ai not in self._lines:
            self._lines[ai] = [0] + [m.end() for m in re.finditer(rb"\n", self.bytes(ai))]
        t = self._lines[ai]
        k = bisect.bisect_right(t, at) - 1
        return k + 1, len(self.bytes(ai)[t[k]:at].decode("utf-8", "replace")) + 1

    def inner(self, asset, line, col):
        """the innermost function at a place in a file"""
        ai = next((i for i, n in enumerate(self.j["assets"]) if n == asset), None)
        if ai is None:
            return None
        self.where(next(i for i, m in enumerate(self.methods) if m.code[0] == ai), 0)
        t = self._lines[ai]
        if not 1 <= line <= len(t):
            return None
        s = self.bytes(ai)[t[line - 1]:t[line] if line < len(t) else None].decode("utf-8", "replace")
        at = t[line - 1] + len(s[:max(0, col - 1)].encode())
        best = None
        for i, m in enumerate(self.methods):
            a, lo, hi = m.code
            if a == ai and lo <= at < hi and (best is None or hi - lo <= best[1]):
                best = (i, hi - lo)
        return best and best[0]


def _tool():
    d = os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    for f in ("js.py", "jsapp.py", "jsfiles.py"):
        with open(os.path.join(d, f), "rb") as fh:
            h.update(fh.read())
    return h.hexdigest()[:12]


@functools.lru_cache(maxsize=4)
def load(path, sha):
    """read once; kept in the user's own folder, because a project from somebody else could bring made-up results"""
    from .live import _mine
    files = jsfiles.Files(path)
    p = _mine(f"js-{sha[:32]}-{_tool()}.json")
    try:
        with open(p, encoding="utf-8") as f:
            return Js(files, json.load(f))
    except (OSError, ValueError):
        pass
    tidy = gc.isenabled()
    gc.disable()                                                 # millions of small objects, all still in use: looking for garbage takes a third of the time
    try:
        r = roomy(Reader, files)
        if not r.assets:
            raise Fail("no JavaScript was found in it" + (f" ({r.files.skipped} files in node_modules were not read)" if r.files.skipped else ""))
        uses = roomy(r.finish)
    except RecursionError:
        raise Fail("this code is nested too deep to be read")
    finally:
        if tidy:
            gc.enable()
    j = {"assets": [a["name"] for a in r.assets], "errors": r.errors, "info": r.info,
         "fns": [[f.asset, f.a, f.z, r.full[i], r.spot(f.asset, f.a), -1 if f.up is None else f.up] for i, f in enumerate(r.fns)],
         "mods": [[r.modname(m), m.asset, m.a, m.z, m.how, -1 if m.fn is None else m.fn] for m in r.mods], "uses": [list(u) for u in uses], "maps": sorted(r.maps)}
    atomic(p, json.dumps(j))
    return Js(files, j)
