"""Small helpers shared by every module."""
import json
import os
import re
import sys
import threading
import time


class Fail(Exception):
    """An error the user should read. Printed as one line, exit code 2."""


def clean(s):
    """names inside a program are untrusted: keep them printable and on one line"""
    return re.sub(r"[^\x20-\x7e]", "?", s)


def quoted(s, most=160):
    """text from a program between quotes: other alphabets stay readable, but nothing that steers a terminal or hides the order of the letters"""
    t = json.dumps(s[:most], ensure_ascii=False)
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in t)


def roomy(f, *a, **k):
    """run f with room for code that is nested very deep. Older Pythons keep calls on the thread's own stack, 1 MB on some systems, and would crash"""
    out = []

    def run():
        try:
            out.append((True, f(*a, **k)))
        except BaseException as e:                               # handed on to the caller below
            out.append((False, e))
    limit, size = sys.getrecursionlimit(), threading.stack_size(200 << 20)            # Windows takes less than 256 MB
    try:
        sys.setrecursionlimit(max(limit, 9000))
        t = threading.Thread(target=run)
        t.start()
    finally:
        threading.stack_size(size)
    t.join()
    sys.setrecursionlimit(limit)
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
    """Cross-process lock, so two agents never build the same index at once."""

    def __init__(self, path, wait=1800, stale=3600):
        self.p, self.wait, self.stale = path + ".lock", wait, stale

    def __enter__(self):
        t = time.time()
        while True:
            try:
                fd = os.open(self.p, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                return self
            except (FileExistsError, PermissionError):
                try:
                    if time.time() - os.stat(self.p).st_mtime > self.stale:
                        os.replace(self.p, self.p + ".stale")
                        continue
                except OSError:
                    pass
                if time.time() - t > self.wait:
                    raise Fail(f"another recompadre has held {self.p} for {self.wait // 60} minutes")
                time.sleep(0.3)

    def __exit__(self, *a):
        try:
            os.remove(self.p)
        except OSError:
            pass


def short(n):
    """?Method@Class@@... -> Class::Method; other names unchanged"""
    m = re.match(r"^\?\?([01])(\w+)@@", n)
    if m:
        return f"{m[2]}::{'~' if m[1] == '1' else ''}{m[2]}"
    m = re.match(r"^\?(\w+)@((?:\w+@)+)@", n)
    if m:
        return "::".join(reversed(m[2].strip("@").split("@"))) + "::" + m[1]
    return n
