"""Lays squashed JavaScript out so a person can read it, and a second reader that checks nothing was lost.

The second reader is a plain tokenizer. It knows nothing of the syntax tree that js.py uses, so the two can disagree, and then the reader is told."""
import re
from collections import Counter

from .jstree import FUNCS, parse, text
from .util import clean

WORDS = set("await break case catch class const continue debugger default delete do else export extends finally for function if import in instanceof let new of return static super switch this throw try typeof var void while with yield async get set".split())
NOCALL = set("if for while switch catch with function return typeof void in of instanceof new delete throw case do else await yield".split())
TOKEN = re.compile(rb"""(?P<space>\s+|\#!.*|<!--.*)|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|(?P<string>"(?:[^"\\\n]|\\[\s\S])*"|'(?:[^'\\\n]|\\[\s\S])*')
|(?P<number>(?:0[xXbBoO][\da-fA-F_]+|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?)n?)|(?P<name>[#@]?(?:[A-Za-z_$\x80-\xff]|\\u[\da-fA-F{}]+)(?:[\w$\x80-\xff]|\\u[\da-fA-F{}]+)*)
|(?P<op>\.\.\.|=>|>>>=|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=|===|!==|\*\*|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\+=|-=|\*=|%=|&=|\|=|\^=|<<|>>|[-{}()\[\];,<>+*%&|^!~?:=.@])""", re.X)
REGEX = re.compile(rb"/(?![/*])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")


class Lost(Exception):
    pass


def scan(b, at=0, end=None, until=None):
    """[(kind, place, bytes)]; a template string is given whole and followed by the tokens inside it"""
    out, end, heads, deep = [], len(b) if end is None else end, [], 0
    after = None                                                 # the bracket that closed last: did it belong to if, while or for?
    while at < end:
        c = b[at]
        prev = out[-1] if out else None
        if c == 0x60:
            p, inner = at + 1, []
            while p < end and b[p] != 0x60:
                if b[p] == 0x5C:
                    p += 2
                elif b[p:p + 2] == b"${":
                    t, p = scan(b, p + 2, end, True)
                    inner += [("hole", p, b""), *t]
                else:
                    p += 1
            out.append(("template", at, b[at:p + 1]))
            out += [(k, a, x) if k != "string" else ("string", a, x) for k, a, x in inner]
            out.append(("endtemplate", p, b""))
            at = p + 1
            continue
        if c == 0x2F and b[at + 1:at + 2] not in (b"/", b"*"):
            value = prev and (prev[0] in ("number", "string", "endtemplate", "regex") or prev[0] == "name" and (prev[2].decode("latin1") not in WORDS or prev[2] in (b"this", b"super") or len(out) > 1 and out[-2][2] in (b".", b"?."))
                              or prev[2] in (b"]", b"}", b"++", b"--") or prev[2] == b")" and not after)
            m = None if value else REGEX.match(b, at)
            if m:
                out.append(("regex", at, m[0]))
                at = m.end()
            else:
                n = 2 if b[at + 1:at + 2] == b"=" else 1
                out.append(("op", at, b[at:at + n]))
                at += n
            continue
        m = TOKEN.match(b, at)
        if not m:
            raise Lost(f"unknown character at {at}")
        k, t = m.lastgroup, m[0]
        if k == "op":
            if t == b"(":
                heads.append(bool(prev and prev[0] == "name" and prev[2] in (b"if", b"while", b"for", b"with") and not (len(out) > 1 and out[-2][2] in (b".", b"?."))))
            elif t == b")":
                after = heads.pop() if heads else None
            elif t == b"{":
                deep += 1
            elif t == b"}":
                if until and not deep:
                    return out, at + 1
                deep -= 1
        if k not in ("space", "comment"):
            out.append((k, at, t))
        at = m.end()
    return (out, at) if until else out


def calls(ts):
    """places of the opening bracket of every call, worked out from tokens alone"""
    out, st, shut, opens = set(), [], {}, {}
    for i, (k, at, t) in enumerate(ts):
        if k == "op" and t in (b"(", b"{"):
            st.append(i)
        elif k == "op" and t in (b")", b"}") and st:
            opens[i] = st[-1]
            shut[st.pop()] = i

    def ends_function(i):
        """does this } end a function that is a value, as in function(){...}(1)?"""
        o = opens.get(i)
        p = opens.get(o - 1) if o else None
        if o and not p:                                          # new class extends A {...}(1)
            c = next((c for c in range(o - 1, max(-1, o - 12), -1) if ts[c][2] in (b"class", b";", b"{", b"}")), 0)
            return c > 0 and ts[c][2] == b"class" and ts[c - 1][2] not in (b";", b"}", b"{", b")")
        if not p:
            return False
        f = p - 1
        while f > 0 and ts[f][2] != b"function" and (ts[f][0] == "name" or ts[f][2] == b"*") and p - f < 3:
            f -= 1
        if ts[f][2] != b"function":
            return False
        f -= f > 0 and ts[f - 1][2] == b"async"
        return f > 0 and ts[f - 1][2] not in (b";", b"}", b"{", b")") or p == 1
    for i, (k, at, t) in enumerate(ts):
        if k == "template" or k == "op" and t == b"(":
            p = ts[i - 1] if i else None
            if p is None:
                continue
            dot = i > 1 and ts[i - 2][2] in (b".", b"?.") and ts[i - 2][0] == "op"
            name = p[0] == "name" and (dot or p[2].decode("latin1") not in NOCALL or p[2] == b"of" and i > 1 and ts[i - 2][2] not in (b"]", b"}") and (ts[i - 2][0] != "name" or ts[i - 2][2].decode("latin1") in NOCALL))
            if not (name or p[0] in ("endtemplate",) or p[0] == "op" and p[2] in (b")", b"]", b"}", b"?.")):
                continue
            if k == "template":
                if name and p[2].decode("latin1") in WORDS and p[2] != b"super" and not dot or p[2] == b"}":
                    continue
                out.add(at)
                continue
            n = ts[shut[i] + 1] if i in shut and shut[i] + 1 < len(ts) else None
            if n and n[2] in (b"{", b"=>") and n[0] == "op":
                continue                                         # a method or function being defined, or (a) => ...
            if p[2] == b"}" and not ends_function(i - 1):
                continue
            if p[0] == "op" and p[2] == b")" and _head(ts, opens.get(i - 1)):
                continue
            if p[2] in (b"*", b"async") and not dot:
                continue
            out.add(at)
    return out


GIVES = {b"=", b"+=", b"-=", b"*=", b"/=", b"%=", b"**=", b"<<=", b">>=", b">>>=", b"&=", b"|=", b"^=", b"&&=", b"||=", b"??="}
DOTS = (b".", b"?.")


def writes(ts, starts):
    """where fields get a value, worked out from tokens alone: (places not in starts, places in starts where nothing is given)"""
    at, st, opens = {}, [], {}
    for i, (k, a, t) in enumerate(ts):
        at.setdefault(a, i)
        if k == "op" and t in (b"(", b"[", b"{") or k == "template":
            st.append(i)
        elif st and (k == "op" and t in (b")", b"]", b"}") or k == "endtemplate"):
            opens[i] = st.pop()
    shut = {o: i for i, o in opens.items()}

    def value(i):
        """can the token before i end a value? Then [ after it reaches into that value, and does not start a list"""
        k, _, t = ts[i]
        return (k in ("string", "endtemplate", "regex") or k == "name" and (t.decode("latin1") not in WORDS or t in (b"this", b"super") or i and ts[i - 1][2] in DOTS)
                or t == b"]" or t == b"?." or t == b")" and not _head(ts, opens.get(i)))

    def end(i):
        """the last token of a chain such as this.a[b].c(d).e"""
        while ts[i][2] == b"new" and i + 1 < len(ts):
            i += 1
        i = shut.get(i, i)
        while i + 1 < len(ts):
            t = ts[i + 1][2]
            if ts[i + 1][0] == "op" and t in DOTS:
                i = shut.get(i + 2, i + 2)
            elif ts[i + 1][0] == "op" and t in (b"[", b"(") or ts[i + 1][0] == "template":
                i = shut.get(i + 1, i + 1)
            else:
                break
        return min(i, len(ts) - 1)

    def field(i):
        k, _, t = ts[i]
        return k == "name" and i and ts[i - 1][2] in DOTS and ts[i - 1][0] == "op" or k == "op" and t == b"]" and opens.get(i, 0) > 0 and value(opens[i] - 1)
    found = set()
    for i, (k, a, t) in enumerate(ts):
        if k != "op" or not i:
            continue
        if t in GIVES and field(i - 1):
            found.add(i - 1)
        elif t in (b"++", b"--"):
            if i + 1 < len(ts) and not field(i - 1) and (ts[i + 1][0] == "name" and ts[i + 1][2].decode("latin1") not in NOCALL or ts[i + 1][2] == b"("):
                e = end(i + 1)
                if field(e):
                    found.add(e)
            elif field(i - 1):
                found.add(i - 1)
    mine = {end(at[a]): a for a in starts if a in at}
    after = lambda i: ts[i + 1][2] if i + 1 < len(ts) else b""                      # noqa: E731
    return ([ts[i][1] for i in found - mine.keys()],
            [a for a in starts if a not in at] + [a for i, a in mine.items() if i not in found and after(i) not in (b",", b"}", b"]", b")", b"=", b"of", b"in")])


def _head(ts, o):
    """is this the opening bracket of if (...), while (...), for (...)?"""
    return o and ts[o - 1][0] == "name" and ts[o - 1][2] in (b"if", b"while", b"for", b"with", b"switch", b"catch") and not (o > 1 and ts[o - 2][2] in (b".", b"?."))


# ---------------------------------------------------------------------------- the readable form
TIGHT = {"member_expression", "subscript_expression", "template_string", "regex", "string", "computed_property_name"}


class Printer:
    def __init__(self, src, base, notes, fold=None):
        self.src = src
        self.out, self.line, self.at, self.ind, self.base, self.notes, self.fold = [], [], None, 0, base, notes, fold
        self.legend = []

    def put(self, t, n=None):
        if n is not None:
            p = n.start_byte + self.base
            if self.at is None:
                self.at = p
        self.line.append(t)

    def note(self, n):
        k = self.notes.get(n.start_byte + self.base)
        if k and k not in self.legend:
            self.legend.append(k)

    def nl(self):
        t = "".join(self.line).strip()
        if t:
            self.out.append((self.at, "    " * self.ind + t, "; ".join(self.legend)))
            self.legend = []
        self.line, self.at = [], None

    # ------------------------------------------------------------ statements
    def body(self, n):
        """a statement that hangs under if, for or while: always inside braces"""
        self.put(" {")
        self.nl()
        self.ind += 1
        for c in n.named_children if n.type == "statement_block" else [n]:
            self.S(c)
        self.ind -= 1
        self.put("}")

    def S(self, n):
        t = n.type
        if t == "comment":
            self.nl()
            if len(text(n)) < 400:
                for x in text(n).split("\n"):
                    self.put(clean(x.strip()), n)
                    self.nl()
        elif t == "empty_statement":
            return
        elif t == "expression_statement":
            e = [c for c in n.named_children if c.type != "comment"]
            self.X(e[0] if e else n)
        elif t == "statement_block":
            self.put("{", n)
            self.nl()
            self.ind += 1
            for c in n.named_children:
                self.S(c)
            self.ind -= 1
            self.put("}")
            self.nl()
        elif t in ("variable_declaration", "lexical_declaration"):
            kind = text(n.children[0])
            for c in n.named_children:
                if c.type == "variable_declarator":
                    self.put(kind + " ", c)
                    self.E(c)
                    self.put(";")
                    self.nl()
                else:
                    self.S(c)
        elif t in ("return_statement", "throw_statement") and n.named_child_count and n.named_children[0].type == "sequence_expression":
            xs = flat(n.named_children[0])
            for x in xs[:-1]:
                self.X(x)
            self.put(t.split("_")[0] + " ", xs[-1])
            self.E(xs[-1])
            self.put(";")
            self.nl()
        elif t == "if_statement":
            self.IF(n)
            self.nl()
        elif t in ("while_statement", "for_statement", "for_in_statement", "with_statement"):
            b = n.child_by_field_name("body")
            for c in n.children:
                if c != b:
                    self.piece(c)
            self.body(b)
            self.nl()
        elif t == "do_statement":
            self.put("do", n)
            self.body(n.child_by_field_name("body"))
            self.put(" while ")
            self.E(n.child_by_field_name("condition"))
            self.put(";")
            self.nl()
        elif t == "labeled_statement":
            self.put(text(n.child_by_field_name("label")) + ":", n)
            self.nl()
            self.S(n.child_by_field_name("body"))
        elif t == "switch_statement":
            self.put("switch ", n)
            self.E(n.child_by_field_name("value"))
            self.put(" {")
            self.nl()
            for c in n.child_by_field_name("body").named_children:
                if c.type == "comment":
                    continue
                v = c.child_by_field_name("value")
                self.put("case " if v is not None else "default", c)
                if v is not None:
                    self.E(v)
                self.put(":")
                self.nl()
                self.ind += 1
                for x in c.named_children:
                    if x != v:
                        self.S(x)
                self.ind -= 1
            self.put("}")
            self.nl()
        elif t == "try_statement":
            self.put("try", n)
            self.body(n.child_by_field_name("body"))
            h, f = n.child_by_field_name("handler"), n.child_by_field_name("finalizer")
            if h is not None:
                p = h.child_by_field_name("parameter")
                self.put(" catch")
                if p is not None:
                    self.put(" (")
                    self.E(p)
                    self.put(")")
                self.body(h.child_by_field_name("body"))
            if f is not None:
                self.put(" finally")
                self.body(f.child_by_field_name("body"))
            self.nl()
        elif t in FUNCS or t in ("class_declaration", "class"):
            self.E(n)
            self.nl()
        else:
            self.E(n)
            if not "".join(self.line).endswith((";", "}")):
                self.put(";")
            self.nl()

    def X(self, e):
        """an expression used as a statement: a,b,c and a&&b and a?b:c are spelled out"""
        t = e.type
        if t == "sequence_expression":
            for x in flat(e):
                self.X(x)
        elif t == "parenthesized_expression" and e.named_child_count == 1 and e.named_children[0].type in ("sequence_expression", "assignment_expression", "ternary_expression"):
            self.X(e.named_children[0])
        elif t == "binary_expression" and text(e.child_by_field_name("operator")) in ("&&", "||"):
            no = text(e.child_by_field_name("operator")) == "||"
            self.put("if (!(" if no else "if (", e)
            self.E(e.child_by_field_name("left"))
            self.put("))" if no else ")")
            self.branch(e.child_by_field_name("right"))
            self.nl()
        elif t == "ternary_expression":
            self.put("if (", e)
            self.E(e.child_by_field_name("condition"))
            self.put(")")
            self.branch(e.child_by_field_name("consequence"))
            self.put(" else")
            self.branch(e.child_by_field_name("alternative"))
            self.nl()
        elif re.match(rb"(async\s+)?function\b|class\b|\{", self.src[e.start_byte:e.start_byte + 24]):       # at the start of a line these would be read as a declaration
            self.put("(", e)
            self.E(e)
            self.put(");")
            self.nl()
        else:
            self.E(e)
            self.put(";")
            self.nl()

    def branch(self, e):
        self.put(" {")
        self.nl()
        self.ind += 1
        self.X(e)
        self.ind -= 1
        self.put("}")

    def IF(self, n):
        self.put("if ", n)
        self.E(n.child_by_field_name("condition"))
        self.body(n.child_by_field_name("consequence"))
        a = n.child_by_field_name("alternative")
        if a is not None:
            x = [c for c in a.named_children if c.type != "comment"]
            self.put(" else")
            if x and x[0].type == "if_statement":
                self.put(" ")
                self.IF(x[0])
            else:
                self.body(x[0] if x else a)

    def piece(self, c):
        t = text(c) if not c.named_child_count else None
        if t in ("for", "while", "with"):
            self.put(t + " ", c)
        elif t in ("of", "in", "const", "let", "var") and not c.is_named:
            self.put((" " if t in ("of", "in") else "") + t + " ", c)
        elif t == ";" or t == ")":
            self.put(t)
        else:
            self.E(c)
        if t is None and c.type in ("lexical_declaration", "variable_declaration", "expression_statement") or t == ";":
            self.put(" ")

    # ------------------------------------------------------------ expressions
    def many(self, n, a, z, kids=None):
        """a bracketed list: on one line when it is short"""
        kids = [c for c in (n.named_children if kids is None else kids)]
        if not kids:
            self.put(a + z, n)
            return
        size = n.end_byte - n.start_byte
        wide = size > 90 and len(kids) > (2 if a == "(" else 1) and a != "(" or any(c.type == "comment" for c in kids) or a == "{" and any(c.type == "method_definition" for c in kids)
        self.put(a + ("" if wide or a != "{" else " "), n)
        if wide:
            self.nl()
            self.ind += 1
        holes = a == "[" and n.type in ("array", "array_pattern") and len([c for c in n.children if c.type == ","]) >= len(kids)
        if holes:                                                # [, a]: the empty places count
            for c in n.children[1:-1]:
                self.put(", ") if c.type == "," else self.E(c)
        else:
            for i, c in enumerate(kids):
                self.E(c)
                if c.type != "comment" and i < len(kids) - 1:
                    self.put("," if wide else ", ")
                if wide:
                    self.nl()
        if wide:
            self.ind -= 1
        self.put(z if wide or a != "{" else " " + z)

    def E(self, n):
        t = n.type
        self.note(n)
        if t == "unary_expression":
            x = text(n) if n.end_byte - n.start_byte < 8 else ""
            if x in ("!0", "!1", "void 0"):
                self.put({"!0": "true", "!1": "false", "void 0": "undefined"}[x], n)
                return
            o = text(n.child_by_field_name("operator"))
            self.put(o + (" " if o.isalpha() else ""), n)
            a = n.child_by_field_name("argument")
            if a.type in ("unary_expression", "update_expression") and self.src[a.start_byte:a.start_byte + 1].decode("latin1") == o[-1] and o in "+-":
                self.put(" ")
            self.E(a)
        elif t in ("binary_expression", "assignment_expression", "augmented_assignment_expression"):
            o = n.child_by_field_name("operator")
            chain, x = [n], n.child_by_field_name("left")
            while t == "binary_expression" and x is not None and x.type == t:                   # a + b + c + ... can be thousands deep
                chain.append(x)
                x = x.child_by_field_name("left")
            self.E(x)
            for y in reversed(chain):
                o = y.child_by_field_name("operator")
                self.put(f" {text(o) if o is not None else '='} ")
                self.E(y.child_by_field_name("right"))
        elif t == "ternary_expression":
            self.E(n.child_by_field_name("condition"))
            self.put(" ? ")
            self.E(n.child_by_field_name("consequence"))
            self.put(" : ")
            self.E(n.child_by_field_name("alternative"))
        elif t == "sequence_expression":
            for i, x in enumerate(flat(n)):
                self.put(", " if i else "")
                self.E(x)
        elif t == "variable_declarator":
            self.E(n.child_by_field_name("name"))
            v = n.child_by_field_name("value")
            if v is not None:
                self.put(" = ")
                self.E(v)
        elif t in FUNCS:
            self.F(n)
        elif t in ("class", "class_declaration"):
            for c in n.children:
                if c.type == "class_body":
                    self.put(" {")
                    self.nl()
                    self.ind += 1
                    for x in c.named_children:
                        self.S(x) if x.type == "comment" else self.E(x)
                        if x.type == "field_definition":
                            self.put(";")
                        self.nl()
                    self.ind -= 1
                    self.put("}")
                else:
                    self.put(" " if c.type != "class" else "")
                    self.E(c) if c.named_child_count else self.put(text(c), c)
        elif t == "class_heritage":
            self.put("extends ")
            self.E(n.named_children[0])
        elif t in ("arguments", "formal_parameters"):
            self.many(n, "(", ")")
        elif t in ("object", "object_pattern"):
            self.many(n, "{", "}")
        elif t in ("array", "array_pattern"):
            self.many(n, "[", "]")
        elif t in ("pair", "pair_pattern"):
            self.E(n.child_by_field_name("key"))
            self.put(": ")
            self.E(n.child_by_field_name("value"))
        elif t in ("assignment_pattern", "object_assignment_pattern"):
            self.E(n.child_by_field_name("left"))
            self.put(" = ")
            self.E(n.child_by_field_name("right"))
        elif t == "statement_block":
            self.body(n)
        elif t in ("string", "template_string", "regex", "number", "identifier", "property_identifier") or not n.child_count:
            x = text(n)
            self.put(x, n)
        else:                                                    # everything else: the same words, with a space where two would run together
            last = ""
            for c in n.children:
                x = self.src[c.start_byte:c.start_byte + 1].decode("latin1")
                if last and (re.match(r"[\w$]", last) and re.match(r"[\w$#\"'`{\[(!+\-~/@]", x) and last_word(self.line) in WORDS and t not in TIGHT | {"call_expression"} or re.match(r"[\w$]", last) and re.match(r"[\w$]", x)):
                    self.put(" ")
                if c.type == "comment":
                    continue
                self.E(c)
                last = self.src[c.end_byte - 1:c.end_byte].decode("latin1")

    def F(self, n):
        b = n.child_by_field_name("body")
        for c in n.children:
            if c == b:
                continue
            x = text(c) if not c.named_child_count else ""
            if c.type == "=>":
                self.put(" =>")
            elif x in ("async", "static", "get", "set", "function") and not c.is_named:
                self.put(x + (" " if x != "function" or n.child_by_field_name("name") is not None else ""), c)
            elif c.type == "comment":
                continue
            else:
                self.E(c)
        if self.fold and b is not None and self.fold(n):
            self.put(" { ... }")
            self.legend.append(f"{b.end_byte - b.start_byte:,} bytes, folded")
            return
        if b is None:
            return
        if b.type == "statement_block":
            self.body(b)
        else:
            self.put(" ")
            self.E(b)


def last_word(line):
    m = re.search(r"([A-Za-z]+)$", line[-1]) if line else None
    return m[1] if m else ""


def flat(n):
    out, st = [], [n]
    while st:
        x = st.pop()
        if x.type == "sequence_expression":
            st += [c for c in reversed(x.named_children) if c.type != "comment"]
        else:
            out.append(x)
    return out


def tidy(src, notes=None, base=0, method=False, fold=None):
    """[(place in the file, line, what its squashed names stand for)]"""
    pre = b"({" if method else b"("
    w = pre + src + (b"})" if method else b")") if method or re.match(rb"(async\s*)?(function|class|\(|[\w$]+\s*=>)", src) else src
    pre = pre if w is not src else b""
    root = parse(w).root_node
    p = Printer(w, base - len(pre), notes or {}, fold)
    if pre:
        n = root.named_children[0].named_children[0].named_children[0]
        while method and n.type != "method_definition":
            n = n.named_children[0]
        if fold:
            p.fold = lambda x: x.start_byte != n.start_byte and fold(x)
        p.E(n)
        p.nl()
    else:
        for c in root.named_children:
            p.S(c)
    return p.out


def has_jsx(src):
    """HTML-like tags inside code. Only the syntax reader understands them, so such a function is shown as it is and not cross-checked"""
    if b"</" not in src and b"/>" not in src:
        return False
    st = [parse(b"({" + src + b"})" if not re.match(rb"(async\s*)?(function|class|\()", src) else b"(" + src + b")").root_node]
    while st:
        n = st.pop()
        if n.type[:4] == "jsx_":
            return True
        st += n.named_children
    return False


SOFT = {b"(", b")", b"{", b"}", b";", b",", b"&&", b"||", b"?", b":", b"!", b"[", b"]"}


def check(lines, src):
    """what the readable form lost or added: [text]"""
    try:
        a, b = scan(src), scan("\n".join(x[1] for x in lines).encode())
    except Lost as e:
        return [str(e)]

    def count(ts):
        c, i = Counter(), 0
        while i < len(ts):
            k, _, t = ts[i]
            nx = ts[i + 1][2] if i + 1 < len(ts) else b""
            if t == b"!" and nx in (b"0", b"1") or t == b"void" and nx == b"0":
                c["true" if nx == b"0" and t == b"!" else "false" if t == b"!" else "undefined"] += 1
                i += 2
                continue
            if t in (b"true", b"false", b"undefined"):
                c[t.decode()] += 1
            elif k == "name" and t in (b"if", b"else", b"var", b"let", b"const") or k == "endtemplate" or k == "op" and t in SOFT:
                pass
            elif k != "hole":
                c[t] += 1
            i += 1
        return c
    x, y = count(a), count(b)
    x["calls"], y["calls"] = len(calls(a)), len(calls(b))
    return [f"{clean((k if isinstance(k, str) else k.decode('utf-8', 'replace'))[:40])}: {x[k]} before, {y[k]} after" for k in x.keys() | y.keys() if x[k] != y[k]]
