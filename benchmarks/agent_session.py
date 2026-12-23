"""Asks REA and RE-COMPadre the same questions over MCP, the way an AI agent would, and measures time and reply size.

    python benchmarks/agent_session.py PROGRAM CODE_RVA DATA_RVA

"warm" rows are the median over 20 other functions, asked after the first answers, so one-time setup is not in them.

Needs REA (npm install rea-agents), GHIDRA_INSTALL_DIR and JAVA_HOME for REA, and a recompadre project for PROGRAM in this folder.
"""
import json
import os
import subprocess
import sys
import time


class Client:
    def __init__(self, cmd):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.i = 0
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}})
        self.p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.p.stdin.flush()

    def ask(self, method, params):
        self.i += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.i, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                sys.exit("the server closed")
            j = json.loads(line)
            if j.get("id") == self.i:
                return j

    def tool(self, name, **a):
        t = time.time()
        r = self.ask("tools/call", {"name": name, "arguments": a}).get("result", {})
        text = "".join(c.get("text", "") for c in r.get("content", []))
        return time.time() - t, len(text), text, r.get("isError")


def main():
    exe, code, data = os.path.abspath(sys.argv[1]), int(sys.argv[2], 16), int(sys.argv[3], 16)
    from recompadre.elf import open_image
    im = open_image(exe)
    base = 0x100000 if im.kind == "Linux" and im.base == 0 else im.base       # where Ghidra loads it
    A = lambda r: hex(base + r)
    import random
    from recompadre.project import Project
    from recompadre.session import Session
    s = Session(Project.find())
    more = [a for a, b, p in zip(s.ix.fstart, s.ix.fend, s.ix.fparent) if a == p and 60 < b - a < 3000]
    more = random.Random(1).sample(more, min(20, len(more)))
    res = {}
    for name, cmd, first, qs in (
        ("REA", ["npx", "--no-install", "rea", "mcp"], ("open_binary", {"path": exe, "provider_id": "ghidra"}),
         [("decompile", "procedure_pseudo_code", {"procedure": A(code)}), ("who uses this data", "xrefs", {"address": A(data)}), ("who calls this", "procedure_callers", {"procedure": A(code)})]),
        ("RE-COMPadre", [sys.executable, "-m", "recompadre", "mcp"], ("status", {}),
         [("decompile", "dec", {"address": f"{code:X}"}), ("who uses this data", "xrefs", {"address": f"{data:X}"}), ("who calls this", "callers", {"address": f"{code:X}"})])):
        c = Client(cmd)
        tools = c.ask("tools/list", {})["result"]["tools"]
        out = [("tool list", 0, len(json.dumps(tools)), f"{len(tools)} tools", None)]
        out.append(("open",) + c.tool(first[0], **first[1]))
        out += [(q,) + c.tool(t, **a) for q, t, a in qs]
        time.sleep(20)                          # both get the same pause; RE-COMPadre uses it to work ahead
        for q, t, a in qs:                      # the same kind of question about other functions, now that everything is warm
            if q != "who uses this data":
                k, v = next(iter(a.items()))
                r = [c.tool(t, **{k: A(x) if name == "REA" else f"{x:X}"}) for x in more]
                ok = sorted(x[0] for x in r if not x[3])
                if ok:
                    out.append((f"{q}, warm", ok[len(ok) // 2], sorted(x[1] for x in r if not x[3])[len(ok) // 2], f"{len(ok)} of {len(more)} answered", None))
        res[name] = out
        c.p.kill()
    for name, rows in res.items():
        print("==", name)
        for q, t, n, text, err in rows:
            print(f"{q:20} {t:7.2f} s {n:8,} characters{'  ERROR' if err else ''}")
    if "--show" in sys.argv:
        for name, rows in res.items():
            for q, t, n, text, err in rows[1:]:
                print(f"\n#### {name}: {q}\n{text[:2500]}")


if __name__ == "__main__":
    main()
