"""Builds known.exe with zig's C compiler (pip install ziglang)."""
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))


def build(out, *flags, target="x86_64-windows-gnu", source="known.c"):
    extra = ["-fPIC", "-rdynamic"] if "linux" in target else []
    subprocess.run([sys.executable, "-m", "ziglang", "cc", "-target", target, "-O2", *(["-mavx2"] if "x86" in target else ["-DPLAIN"]), "-s", *extra, *flags,
                    "-o", out, os.path.join(HERE, source)], check=True)
    return out


if __name__ == "__main__":
    print(build(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "known.exe"), *sys.argv[2:]))
