#!/usr/bin/env python3
import argparse
import json
import posixpath
import struct
import subprocess
import sys
import tarfile
from fnmatch import fnmatchcase

MUSL_LOADER = "ld-musl-x86_64.so.1"
MUSL_LIBC = {"libc.so", "libc.musl-x86_64.so.1", MUSL_LOADER}
GLIBC_DIRS = ["/lib64", "/usr/lib64", "/lib", "/usr/lib", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"]
MUSL_DIRS = ["/lib", "/usr/local/lib", "/usr/lib"]
TEXT_FILES = ("/lib/apk/db/installed", "/etc/ld.so.conf", "/etc/ld-musl-x86_64.path")


def parse_elf(data):
    if data[4:6] != b"\x02\x01" or len(data) < 64:
        return {"needed": [], "soname": None, "runpath": [], "rpath": [], "interp": None}
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    loads, dynamic, interp = [], None, None
    for i in range(phnum):
        ptype, _, off, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if ptype == 1:
            loads.append((vaddr, filesz, off))
        elif ptype == 2:
            dynamic = (off, filesz)
        elif ptype == 3:
            interp = data[off:off + filesz].split(b"\0")[0].decode()
    tags = []
    if dynamic:
        off, size = dynamic
        for pos in range(off, off + size - 15, 16):
            tag, val = struct.unpack_from("<qQ", data, pos)
            if tag == 0:
                break
            tags.append((tag, val))
    strtab = next((v for t, v in tags if t == 5), None)
    base = next((strtab - va + off for va, sz, off in loads if strtab is not None and va <= strtab < va + sz), None)

    def s(val):
        return data[base + val:data.index(b"\0", base + val)].decode()

    vals = {t: [s(v) for tag, v in tags if tag == t] for t in (1, 14, 15, 29)} if base is not None else {}
    return {
        "needed": vals.get(1, []),
        "soname": (vals.get(14) or [None])[0],
        "rpath": [d for r in vals.get(15, []) for d in r.split(":") if d],
        "runpath": [d for r in vals.get(29, []) for d in r.split(":") if d],
        "interp": interp,
    }


class Image:
    def __init__(self):
        self.links, self.elf, self.text = {}, {}, {}
        self.dpkg_status, self.dpkg_sums = {}, {}

    def resolve(self, path, hops=40):
        parts, cur = [p for p in path.split("/") if p not in ("", ".")], "/"
        while parts:
            part = parts.pop(0)
            if part == "..":
                cur = posixpath.dirname(cur)
                continue
            nxt = posixpath.join(cur, part)
            if nxt in self.links:
                hops -= 1
                if hops < 0:
                    return None
                target = self.links[nxt]
                parts = [p for p in target.split("/") if p not in ("", ".")] + parts
                cur = "/" if target.startswith("/") else cur
            else:
                cur = nxt
        return cur

    def entry(self, path):
        return posixpath.join(self.resolve(posixpath.dirname(path)) or "/", posixpath.basename(path))

    def elf_at(self, path):
        real = self.resolve(path)
        return self.elf.get(real) if real else None

    def packages(self):
        pkgs, owner, name = {}, {}, None
        if "/lib/apk/db/installed" in self.text:
            d = ""
            for line in self.text["/lib/apk/db/installed"].splitlines():
                key, _, val = line.partition(":")
                if key == "P":
                    name = val
                elif key == "V":
                    pkgs[name] = val
                elif key == "F":
                    d = val
                elif key == "R":
                    owner["/" + posixpath.join(d, val)] = name
        for stem, text in self.dpkg_status.items():
            fields = dict(l.split(": ", 1) for l in text.splitlines() if ": " in l and not l.startswith(" "))
            pkgs[fields.get("Package", stem)] = fields.get("Version", "")
            for line in self.dpkg_sums.get(stem, "").splitlines():
                owner["/" + line.split(None, 1)[1].strip().lstrip("/")] = fields.get("Package", stem)
        return pkgs, {self.entry(p): n for p, n in owner.items()}

    def search_dirs(self, info, origin):
        def expand(dirs):
            return [d.replace("${ORIGIN}", origin).replace("$ORIGIN", origin) for d in dirs]
        if any(posixpath.basename(p) == MUSL_LOADER for p in self.elf):
            path = self.text.get("/etc/ld-musl-x86_64.path")
            default = path.replace("\n", ":").split(":") if path is not None else MUSL_DIRS
            return True, expand(info["rpath"] + info["runpath"]) + [d for d in default if d]
        conf = [l.strip() for l in self.text.get("/etc/ld.so.conf", "").splitlines() if l.strip().startswith("/")]
        return False, expand(info["runpath"] or info["rpath"]) + conf + GLIBC_DIRS

    def find(self, soname, dirs):
        for d in dirs:
            if self.elf_at(posixpath.join(d, soname)) is not None:
                return self.resolve(posixpath.join(d, soname))
        return None


def scan(tar):
    img = Image()
    for m in tar:
        path = posixpath.normpath("/" + m.name)
        if m.issym():
            img.links[path] = m.linkname
        elif m.islnk():
            target = posixpath.normpath("/" + m.linkname)
            if target in img.elf:
                img.elf[path] = img.elf[target]
        elif m.isfile():
            f = tar.extractfile(m)
            head = f.read(4)
            if head == b"\x7fELF":
                img.elf[path] = parse_elf(head + f.read())
            elif path in TEXT_FILES or path.startswith("/var/lib/dpkg/status.d/"):
                text = (head + f.read()).decode(errors="replace")
                if path in TEXT_FILES:
                    img.text[path] = text
                elif path.endswith(".md5sums"):
                    img.dpkg_sums[posixpath.basename(path)[:-8]] = text
                else:
                    img.dpkg_status[posixpath.basename(path)] = text
    return img


def matches(pattern, path):
    pp, sp = pattern.strip("/").split("/"), path.strip("/").split("/")
    return len(pp) == len(sp) and all(fnmatchcase(s, p) for p, s in zip(pp, sp))


def check(img, lines):
    patterns = [l for l in lines if not l.startswith("missing ")]
    waivers = [tuple(l.split()[1:3]) for l in lines if l.startswith("missing ")]
    pkgs, owner = img.packages()
    owned = {}
    candidates = list(img.elf) + [p for p in img.links if img.elf_at(p) is not None]
    unowned = []
    for p in sorted(candidates):
        name = owner.get(img.entry(p)) or owner.get(img.resolve(p))
        if name:
            owned.setdefault(name, []).append(p)
        else:
            unowned.append(p)
    needed, missing = {}, []
    for p in unowned:
        if p in img.links:
            continue
        info = img.elf[p]
        musl, dirs = img.search_dirs(info, posixpath.dirname(p))
        if info["interp"] and img.elf_at(info["interp"]) is None:
            missing.append((p, info["interp"]))
        needed[p] = {}
        for so in info["needed"]:
            where = img.find(MUSL_LOADER, MUSL_DIRS) if musl and so in MUSL_LIBC else img.find(so, dirs)
            needed[p][so] = where
            if where is None:
                missing.append((p, so))
    return {
        "packages": pkgs,
        "owned": owned,
        "unowned_elf": unowned,
        "needed": needed,
        "unexpected": [p for p in unowned if not any(matches(pat, p) for pat in patterns)],
        "stale": [pat for pat in patterns if not any(matches(pat, p) for p in unowned)]
        + [f"missing {g} {n}" for g, n in waivers if not any(matches(g, p) and n == so for p, so in missing)],
        "missing": [f"{p}: {so} not found" for p, so in missing
                    if not any(matches(g, p) and n == so for g, n in waivers)],
    }


def export(ref):
    cid = subprocess.run(["docker", "create", ref, "/inventory"], check=True, capture_output=True,
                         text=True).stdout.strip()
    try:
        proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            img = scan(tar)
        if proc.wait():
            sys.exit(f"docker export {ref} failed")
        return img
    finally:
        subprocess.run(["docker", "rm", cid], check=True, capture_output=True)


def load_allowlist(path):
    with open(path) as f:
        return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]


def report(ref, img, res):
    print(f"image: {ref}")
    print(f"packages: {len(res['packages'])}")
    for name, paths in sorted(res["owned"].items()):
        print(f"  {name} {res['packages'].get(name, '')}: {len(paths)} ELF")
    print(f"unowned ELF: {len(res['unowned_elf'])}")
    for p in res["unowned_elf"]:
        needed = ", ".join(f"{so} => {where or 'NOT FOUND'}" for so, where in res["needed"].get(p, {}).items())
        print(f"  {p} -> {img.resolve(p)}" if p in img.links else f"  {p}" + (f"  [{needed}]" if needed else ""))
    for key in ("unexpected", "stale", "missing"):
        if res[key]:
            print(f"{key}:")
            for item in res[key]:
                print(f"  {item}")
    ok = not (res["unexpected"] or res["stale"] or res["missing"])
    print("OK" if ok else "FAIL")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("allowlist")
    ap.add_argument("--json")
    args = ap.parse_args()
    patterns = load_allowlist(args.allowlist)
    img = export(args.image)
    res = check(img, patterns)
    ok = report(args.image, img, res)
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"image": args.image, **{k: res[k] for k in
                       ("packages", "unowned_elf", "unexpected", "stale", "missing")}}, f, indent=2)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
