"""Compares our Android and Java reader with referees it shares no code with: Androguard and javap.

    pip install androguard==4.1.3
    python benchmarks/app_referees.py app.apk library.jar ...
"""
import collections
import os
import re
import subprocess
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from recompadre import managed  # noqa: E402


def android(path):
    """uses at exact places: (method number, offset, kind)"""
    from androguard.core.dex import DEX
    from loguru import logger
    logger.remove()
    ours, ref = collections.Counter(), collections.Counter()
    c = managed.load(path, "dex")
    for u in c.uses:
        ours[c.methods[u.method].id, u.at, u.kind] += 1
    with zipfile.ZipFile(path) as z:
        for part in [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)]:
            for m in DEX(z.read(part)).get_encoded_methods():
                at = 0
                for i in m.get_instructions() if m.get_code() else ():
                    n = i.get_name()
                    k = ("call" if n.startswith("invoke") and "custom" not in n else "string" if n.startswith("const-string") else "new" if n == "new-instance"
                         else "read" if re.match("[is]get", n) else "write" if re.match("[is]put", n) else None)
                    if k:
                        ref[f"{part[7:-4] or 1}:{m.get_method_idx()}", at // 2, k] += 1
                    at += i.get_length()
    return ours, ref


def java(path):
    """totals per kind"""
    ours, ref = collections.Counter(u.kind for u in managed.load(path, "java").uses if u.kind != "lambda"), collections.Counter()
    with zipfile.ZipFile(path) as z:
        names = [n[:-6] for n in z.namelist() if n.endswith(".class")]
    text = subprocess.run(["javap", "-c", "-p", "-cp", path, *names], capture_output=True, text=True).stdout
    for m in re.finditer(r"^\s+\d+: (\S+)(.*)$", text, re.M):
        k = {"getfield": "read", "getstatic": "read", "putfield": "write", "putstatic": "write", "new": "new"}.get(m[1])
        if m[1].startswith("invoke") and m[1] != "invokedynamic":
            k = "call"
        elif m[1] in ("ldc", "ldc_w") and "// String" in m[2]:
            k = "string"
        if k:
            ref[k] += 1
    return ours, ref


for p in sys.argv[1:]:
    a, b = java(p) if p.endswith(".jar") else android(p)
    print(f"{os.path.basename(p)}: referee {sum(b.values()):,}, ours {sum(a.values()):,}, only referee {sum((b - a).values()):,}, only ours {sum((a - b).values()):,}")
