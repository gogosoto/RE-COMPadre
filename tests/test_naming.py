"""Names and plain C. The program is written out by hand, so every expected name is known."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from recompadre import naming  # noqa: E402
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402
from test_wii import ask, hand, opened  # noqa: E402

A, D = 0x80004000, 0x80005000


def program():
    """two classes, CChild made from CBase, with their class tables; one function has a message with its own name in it"""
    code = [0x48000011, 0x4E800020, 0, 0,                 # 00 start
            0x38600001, 0x4E800020,                       # 10 CBase entry 0
            0x38600002, 0x4E800020,                       # 18 CBase entry 1
            0x38600003, 0x4E800020,                       # 20 CChild entry 0
            0x3C608000, 0x38635040, 0x4E800020,           # 28 CChild entry 1: takes the address of its message
            0x38600005, 0x4E800020]                       # 34 CChild entry 2
    w = lambda *v: struct.pack(f">{len(v)}I", *v)                                  # noqa: E731
    data = b"CBase\0\0\0" + b"CChild\0\0" + w(D, 0) + w(D + 8, D + 0x20) + w(D + 0x10, 0, 0, 0) + w(D + 0x10, 0, A + 0x10, A + 0x18)
    data += b"CChild::run - called on NULL object\0".ljust(0x28, b"\0") + w(D + 0x18, 0, A + 0x20, A + 0x28, A + 0x34)
    return hand(code, data)


def test_names_come_from_class_tables_and_messages(tmp_path):
    old = os.getcwd()
    try:
        s = opened(tmp_path, program())
        n = naming.Names(s)
        got = {f - A: v[:2] for f, v in n.names.items()}
        assert got[0x28] == ("CChild::run", "message")                              # its own message says so
        assert got[0x18] == ("CBase::run", "entry")                                 # the same entry of the class it comes from is the same function
        assert got[0x10] == ("CBase::virtual0", "class") and got[0x20] == ("CChild::virtual0", "class") and got[0x34] == ("CChild::virtual2", "class")
        assert 0 not in got                                                         # nothing says what the start function is called
        assert n.file(A + 0x28) == "CChild/run.c" and n.file(A) == "unnamed/8000/sub_80004000.c"
        ask("save", tmp_path / "out")
        t = (tmp_path / "out" / "code" / "CChild" / "run.c").read_text()
        assert "// Name: from the program itself, its own message says so" in t and '"CChild::run - called on NULL object"' in t
        names = (tmp_path / "out" / "names.tsv").read_text()
        assert f"{A + 0x28:X}\tCChild::run\tsure\t" in names and f"{A + 0x10:X}\tCBase::virtual0\tclass\t" in names
        assert "## CChild" in (tmp_path / "out" / "INDEX.md").read_text()
        # a name the person saved wins over one we found
        ask("name", f"{A + 0x10:X}", "CBase::destroy", "--why", "read it")
        assert naming.Names(Session(Project.find())).names[A + 0x10][:2] == ("CBase::destroy", "yours")
    finally:
        os.chdir(old)


def test_a_text_inside_a_longer_run_survives_the_kept_list(tmp_path):
    """the names are worked out once and kept. A text that starts one byte into a run of letters must still be there the second time"""
    old = os.getcwd()
    try:
        # the function reads a pointer, and the pointer leads one byte into the run "xThe only text here"
        opened(tmp_path, hand([0x48000011, 0x4E800020, 0, 0, 0x3C608000, 0x80635000, 0x4E800020], struct.pack(">I", D + 0x11) + bytes(12) + b"xThe only text here\0".ljust(0x20, b"\0")))
        for folder in ("first", "second"):                                         # the second save reads the kept names
            assert "saved to" in ask("save", tmp_path / folder)
            (file,) = (tmp_path / folder / "code").rglob("about_*.c")
            assert '// Text it uses: "The only text here"' in file.read_text()
    finally:
        os.chdir(old)


def test_plain_c_keeps_the_meaning(tmp_path):
    old = os.getcwd()
    try:
        s = opened(tmp_path, program())
        n = naming.Names(s)
        one = lambda t, f=A: n.code([t], f)[0]                                       # noqa: E731
        assert one("    uint32_t v1 = *(uint32_t*)(ppc32_r3 + 0x10);") == "    u32 v1 = arg1->field_10;"
        assert one("    uint32_t v1 = *(uint32_t*)(ppc32_r3 + 0x10);", A + 0x10) == "    u32 v1 = self->field_10;"       # a class function works on its object
        assert one("    *(uint8_t*)(*(uint32_t*)(v1 + 4) + 0x80) = 1;") == "    v1->field_4->byte_80 = 1;"
        assert one("    x = *(uint32_t*)(v1 + v2);") == "    x = *(u32*)(v1 + v2);"                                   # not a fixed place inside v1: left as it is
        assert one("    x = *(uint32_t*)(ppc32_r1 - 0x18) + *(uint32_t*)(ppc32_r1 + 8);") == "    x = local_18 + stack_8;"
        assert one("    v = ((uint32_t (*)())(*(uint32_t*)(*(uint32_t*)(v1 + 4) + 0x38) & 0xfffffffc))(v1, 0) /* arguments inferred */;") == "    v = v1->virtual12(0);"
        assert one("    v = ((uint32_t (*)())(*(uint32_t*)(v2 + 8)))(v1);") == "    v = CALL(v2->field_8)(v1);"
        assert one(f"    sub_{A + 0x28:x}(0x{D + 0x40:x}, 0xfffffff6, 0x64, 0x12345678);") == '    CChild::run("CChild::run - called on NULL object", -10, 100, 0x12345678);'
        assert one("    if ((v4 & __shift_left32(1, v5 & 0x3f)) != 0) {") == "    if ((v4 & (1 << (v5 & 0x3f))) != 0) {"   # a mask stays in hex
        assert one('    log("*(uint32_t*)(x + 4) is 0x10");') == '    log("*(uint32_t*)(x + 4) is 0x10");'                # text inside quotes is never touched
        assert one("    asm { stmw r26, 8(r1) }") == "    asm { stmw r26, 8(r1) }"
        assert n.code(["// assumes: ppc32_sysv at 3 calls with inferred arguments; saves of ppc32_r1 not shown", "x"], A)[0] == "// The arguments of 3 call(s) below are worked out, not certain."
        # the code of another function, which the second engine ran on into, is cut; the block our own code opened is closed
        body, cut = n.cut(A + 0x10, [(None, "void f() {"), (A + 0x10, "    if (a) {"), (A + 0x14, "        b();"), (A + 0x20, "        other();"), (A + 0x24, "        if (c) {"),
                                     (None, "        }"), (None, "    }"), (A + 0x14, "    d();"), (None, "}")])
        assert cut and body == ["void f() {", "    if (a) {", "        b();", "        return CChild::virtual0(...);   // it jumps there and does not come back", "    }", "    d();", "}"]
        assert n.cut(A + 0x10, [(None, "void f() {"), (A + 0x10, "    b();"), (None, "}")]) == (["void f() {", "    b();", "}"], False)
    finally:
        os.chdir(old)


def test_a_name_from_the_program_cannot_leave_the_folder(tmp_path):
    old = os.getcwd()
    try:
        n = naming.Names(opened(tmp_path, program()))
        for name, want in (("..::run", "_/run.c"), ("a::..", "a/_.c"), ("../../x", "named/_.._x.c"), ("con::nul", "con_/nul_.c"), ("A::b/c\\d", "A/b_c_d.c")):
            n.names[A] = (name, "symbol", "")
            assert n.file(A) == want, name
    finally:
        os.chdir(old)


def test_a_text_becomes_a_name_only_when_it_says_enough():
    assert naming.slug("AccusationFailedInnocent") == "AccusationFailedInnocent"
    assert naming.slug("Could not find clue with id %d") == "could_not_find_clue_with"
    assert naming.slug("none") is None and naming.slug("%s %d") is None and naming.slug("OK") is None


def test_a_save_that_was_cut_off_goes_on_where_it_stopped(tmp_path, monkeypatch):
    """the second run writes only what is missing, and the folder is the same as one from a save that was never cut"""
    old = os.getcwd()
    try:
        opened(tmp_path, program())
        real, asked = naming.Names.code, []

        def stop_at_the_fourth(self, code, f):
            if len(asked) == 3:
                raise KeyboardInterrupt
            asked.append(f)
            return real(self, code, f)
        monkeypatch.setattr(naming.Names, "code", stop_at_the_fourth)
        try:
            ask("save", tmp_path / "cut")
            raise AssertionError("the save was not cut")
        except KeyboardInterrupt:
            pass
        monkeypatch.setattr(naming.Names, "code", lambda self, code, f: asked.append(f) or real(self, code, f))
        assert "already has something in it" in ask("save", tmp_path)                 # any other folder with something in it is still refused
        t = ask("save", tmp_path / "cut")
        assert "going on with the save that was cut off: 3 of 6" in t and "saved to" in t
        assert len(asked) == len(set(asked)) == 6                                    # no function is written twice
        ask("save", tmp_path / "whole")
        tree = lambda d: {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}     # noqa: E731
        assert tree(tmp_path / "cut") == tree(tmp_path / "whole") and len(tree(tmp_path / "whole")) == 12
        assert "already has something in it" in ask("save", tmp_path / "cut")          # finished: nothing is left to go on with
    finally:
        os.chdir(old)
