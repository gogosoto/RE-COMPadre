"""Builds known.exe with zig's C compiler (pip install ziglang)."""
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))


def build(out):
    subprocess.run([sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-windows-gnu", "-O2", "-mavx2", "-s",
                    "-o", out, os.path.join(HERE, "known.c")], check=True)
    return out


if __name__ == "__main__":
    print(build(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "known.exe")))
