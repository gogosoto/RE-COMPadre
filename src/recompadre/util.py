"""Small helpers shared by every module."""
import json
import os
import re
import sys
import threading
import time

if os.name == "nt":
    import msvcrt
else:
    import fcntl

STEER = re.compile("[\0-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]")


class Fail(Exception):
    """An error the user should read. Printed as one line, exit code 2."""


def clean(s):
    """names inside a program are untrusted: keep them printable and on one line"""
    return re.sub(r"[^\x20-\x7e]", "?", s)


def quoted(s, most=160):
    """text from a program between quotes: other alphabets stay readable, but nothing that steers a terminal or hides the order of the letters"""
    t = json.dumps(s[:most], ensure_ascii=False)
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in t)


def printable(t):
    """an answer as it may be shown: nothing in it can steer a terminal, turn the order of the letters around or carry text nobody sees"""
    return STEER.sub(lambda m: f"\\u{ord(m[0]):04x}", t.replace("\r\n", "\n"))


def units(b):
    """the length of UTF-8 text in UTF-16 units, as browsers and source maps count columns"""
    return len(b) if b.isascii() else len(b.decode("utf-8", "replace").encode("utf-16-le")) // 2


DEEP = {"lock": threading.Lock(), "users": 0, "limit": 0}


def roomy(f, *a, **k):
    """run f with room for code that is nested very deep. Older Pythons keep calls on the thread's own stack, 1 MB on some systems, and would crash"""
    out = []

    def run():
        try:
            out.append((True, f(*a, **k)))
        except BaseException as e:                               # handed on to the caller below
            out.append((False, e))
    with DEEP["lock"]:                                           # the limit is shared: it goes back when the last one is done
        if not DEEP["users"]:
            DEEP["limit"] = sys.getrecursionlimit()
            sys.setrecursionlimit(max(DEEP["limit"], 9000))
        DEEP["users"] += 1
    try:
        with DEEP["lock"]:
            size = threading.stack_size(200 << 20)               # Windows takes less than 256 MB
            try:
                t = threading.Thread(target=run)
                t.start()
            finally:
                threading.stack_size(size)
        t.join()
    finally:
        with DEEP["lock"]:
            DEEP["users"] -= 1
            if not DEEP["users"]:
                sys.setrecursionlimit(DEEP["limit"])
    if out[0][0]:
        return out[0][1]
    raise out[0][1]


def atomic(path, data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    for _ in range(30):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:          # Windows: someone is reading the old file
            time.sleep(0.1)
    raise Fail(f"could not replace {path}")


class Lock:
    """Cross-process lock, so two agents never build the same index at once. The system itself opens it when its holder ends, however it ends"""

    def __init__(self, path, wait=1800):
        self.p, self.wait = path + ".lock", wait

    def __enter__(self):
        t, told = time.time(), False
        self.f = open(self.p, "a+b")
        while True:
            try:
                if os.name == "nt":
                    self.f.seek(0)
                    msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except (BlockingIOError, PermissionError):
                if time.time() - t > self.wait:
                    self.f.close()
                    raise Fail(f"another recompadre has held {self.p} for {self.wait // 60} minutes")
                if not told and time.time() - t > 2:
                    told = True
                    print("recompadre: waiting for another recompadre that is working on the same thing...", file=sys.stderr, flush=True)
                time.sleep(0.1)
            except OSError as e:
                self.f.close()
                raise Fail(f"this folder cannot be locked: {e}")

    def __exit__(self, *a):
        if os.name == "nt":
            self.f.seek(0)
            msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
        self.f.close()


def short(n):
    """?Method@Class@@... -> Class::Method; other names unchanged"""
    m = re.match(r"^\?\?([01])(\w+)@@", n)
    if m:
        return f"{m[2]}::{'~' if m[1] == '1' else ''}{m[2]}"
    m = re.match(r"^\?(\w+)@((?:\w+@)+)@", n)
    if m:
        return "::".join(reversed(m[2].strip("@").split("@"))) + "::" + m[1]
    return n
