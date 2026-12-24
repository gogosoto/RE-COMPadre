"""The pieces that the JavaScript reader is built from: the syntax tree, plain values, and what a name, a function or a file is."""
import re

import tree_sitter_javascript
from tree_sitter import Language, Parser

LANG = Language(tree_sitter_javascript.language())
KIND = [LANG.node_kind_for_id(i) for i in range(LANG.node_kind_count)]
FUNCS = {"function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration"}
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
