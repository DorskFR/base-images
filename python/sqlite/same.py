#!/usr/bin/env python3
"""same.py OLD NEW: fail unless both libsqlite3 files have the same compile options and exported functions."""

import ctypes
import subprocess
import sys


def options(path):
    lib = ctypes.CDLL(path)
    lib.sqlite3_compileoption_get.restype = ctypes.c_char_p
    found, n = set(), 0
    while (name := lib.sqlite3_compileoption_get(n)) is not None:
        found.add(name.decode())
        n += 1
    return {o for o in found if not o.startswith("COMPILER=")}


def exports(path):
    out = subprocess.run(["nm", "-D", "--defined-only", path], check=True, capture_output=True, text=True).stdout
    return {line.split()[-1] for line in out.splitlines()}


def main():
    old, new = sys.argv[1:]
    bad = False
    for what, read in (("option", options), ("symbol", exports)):
        a, b = read(old), read(new)
        for name in sorted(a - b):
            print(f"{what} missing: {name}")
        for name in sorted(b - a):
            print(f"{what} added: {name}")
        print(f"{len(b)} {what}s")
        bad |= a != b
    return bad


if __name__ == "__main__":
    sys.exit(main())
