import io
import os
import struct
import sys
import tarfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import inventory  # noqa: E402


def elf(needed=(), soname=None, runpath=None, interp=None):
    strtab = b"\0"
    offsets = {}
    for s in [*needed, soname, runpath]:
        if s and s not in offsets:
            offsets[s] = len(strtab)
            strtab += s.encode() + b"\0"
    nph = 3
    interp_off = 64 + 56 * nph
    interp_b = (interp.encode() + b"\0") if interp else b""
    str_off = interp_off + len(interp_b)
    dyn_off = str_off + len(strtab)
    tags = [(1, offsets[n]) for n in needed] + [(5, str_off)]
    if soname:
        tags.append((14, offsets[soname]))
    if runpath:
        tags.append((29, offsets[runpath]))
    dyn = b"".join(struct.pack("<qQ", t, v) for t, v in tags + [(0, 0)])
    size = dyn_off + len(dyn)
    head = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, nph, 64, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, size, size, 0x1000)
    ph += struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn), len(dyn), 8)
    ph += struct.pack("<IIQQQQQQ", 3 if interp else 4, 4, interp_off, interp_off, interp_off, len(interp_b), len(interp_b), 1)
    return head + ph + interp_b + strtab + dyn


def image(files, links=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name.lstrip("/"))
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(name.lstrip("/"))
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r|") as tar:
        return inventory.scan(tar)


MUSL = "/lib/ld-musl-x86_64.so.1"
APK = b"""P:musl
V:1.2.6-r7
F:lib
R:ld-musl-x86_64.so.1

P:busybox
V:1.38.0-r9
F:bin
R:busybox
"""


def alpine(extra=None, links=()):
    files = {
        "/lib/apk/db/installed": APK,
        MUSL: elf(soname="libc.musl-x86_64.so.1"),
        "/bin/busybox": elf(["libc.musl-x86_64.so.1"], interp=MUSL),
        "/etc/motd": b"hello",
    }
    return image({**files, **(extra or {})}, [("/bin/ls", "/bin/busybox"), *links])


class ParseElfTest(unittest.TestCase):
    def test_dynamic_section(self):
        info = inventory.parse_elf(elf(["liba.so.1", "libb.so.2"], "libx.so.1", "$ORIGIN/../lib", MUSL))
        self.assertEqual(info["needed"], ["liba.so.1", "libb.so.2"])
        self.assertEqual(info["soname"], "libx.so.1")
        self.assertEqual(info["runpath"], ["$ORIGIN/../lib"])
        self.assertEqual(info["interp"], MUSL)

    def test_static_or_foreign_class(self):
        self.assertEqual(inventory.parse_elf(b"\x7fELF\x01\x01" + b"\0" * 58)["needed"], [])


class MatchTest(unittest.TestCase):
    def test_star_stays_in_segment(self):
        self.assertTrue(inventory.matches("/usr/local/lib/*.so", "/usr/local/lib/a.so"))
        self.assertFalse(inventory.matches("/usr/local/lib/*.so", "/usr/local/lib/x/a.so"))
        self.assertFalse(inventory.matches("/usr/local/lib/*", "/usr/local/libx/a.so"))


class CheckTest(unittest.TestCase):
    def test_package_owned_and_symlinks_to_owned(self):
        res = inventory.check(alpine(), [])
        self.assertEqual(res["packages"], {"musl": "1.2.6-r7", "busybox": "1.38.0-r9"})
        self.assertEqual(res["owned"]["busybox"], ["/bin/busybox", "/bin/ls"])
        self.assertEqual(res["unowned_elf"], [])
        self.assertFalse(res["unexpected"] or res["stale"] or res["missing"])

    def test_unowned_allowed_and_musl_libc(self):
        img = alpine({"/usr/local/bin/node": elf(["libc.musl-x86_64.so.1"], interp=MUSL)},
                     [("/usr/local/bin/nodejs", "node")])
        res = inventory.check(img, ["/usr/local/bin/node*"])
        self.assertEqual(res["unowned_elf"], ["/usr/local/bin/node", "/usr/local/bin/nodejs"])
        self.assertEqual(res["needed"]["/usr/local/bin/node"], {"libc.musl-x86_64.so.1": MUSL})
        self.assertFalse(res["unexpected"] or res["stale"] or res["missing"])

    def test_unexpected_stale_and_missing(self):
        img = alpine({"/usr/local/lib/libextra.so.1": elf(["libc.so.6"])})
        res = inventory.check(img, ["/usr/local/bin/node"])
        self.assertEqual(res["unexpected"], ["/usr/local/lib/libextra.so.1"])
        self.assertEqual(res["stale"], ["/usr/local/bin/node"])
        self.assertEqual(res["missing"], ["/usr/local/lib/libextra.so.1: libc.so.6 not found"])

    def test_missing_waiver_and_stale_waiver(self):
        img = alpine({"/usr/local/lib/m/_tk.so": elf(["libtk8.6.so"])})
        lines = ["/usr/local/lib/m/*.so", "missing /usr/local/lib/m/_tk*.so libtk8.6.so",
                 "missing /usr/local/lib/m/_tk*.so libtcl8.6.so"]
        res = inventory.check(img, lines)
        self.assertEqual(res["missing"], [])
        self.assertEqual(res["stale"], ["missing /usr/local/lib/m/_tk*.so libtcl8.6.so"])

    def test_missing_interpreter(self):
        img = image({"/app": elf(interp="/lib64/ld-linux-x86-64.so.2")})
        self.assertEqual(inventory.check(img, ["/app"])["missing"], ["/app: /lib64/ld-linux-x86-64.so.2 not found"])

    def test_glibc_dirs_runpath_and_ld_so_conf(self):
        ld = "/lib64/ld-linux-x86-64.so.2"
        img = image({
            ld: elf(),
            "/lib64/libc.so.6": elf([ld.rsplit("/", 1)[1]]),
            "/usr/local/lib/libz.so.1.4": elf(["libc.so.6"]),
            "/opt/app/lib/libapp.so": elf(["libc.so.6"]),
            "/opt/app/bin/app": elf(["libapp.so", "libz.so.1", "libc.so.6"], runpath="$ORIGIN/../lib", interp=ld),
            "/etc/ld.so.conf": b"/usr/local/lib\n",
        }, [("/usr/local/lib/libz.so.1", "libz.so.1.4")])
        res = inventory.check(img, ["/lib64/*", "/usr/local/lib/libz.so*", "/opt/app/*/*"])
        self.assertEqual(res["needed"]["/opt/app/bin/app"], {
            "libapp.so": "/opt/app/lib/libapp.so", "libz.so.1": "/usr/local/lib/libz.so.1.4",
            "libc.so.6": "/lib64/libc.so.6"})
        self.assertFalse(res["unexpected"] or res["stale"] or res["missing"])

    def test_dpkg_ownership_through_merged_usr(self):
        img = image({
            "/var/lib/dpkg/status.d/libc6": b"Package: libc6\nVersion: 2.41-12\n",
            "/var/lib/dpkg/status.d/libc6.md5sums": b"0123  lib/x86_64-linux-gnu/libc.so.6\n",
            "/usr/lib/x86_64-linux-gnu/libc.so.6": elf(),
            "/usr/bin/stray": elf(["libc.so.6"]),
        }, [("/lib", "usr/lib")])
        res = inventory.check(img, [])
        self.assertEqual(res["packages"], {"libc6": "2.41-12"})
        self.assertEqual(res["owned"], {"libc6": ["/usr/lib/x86_64-linux-gnu/libc.so.6"]})
        self.assertEqual(res["unexpected"], ["/usr/bin/stray"])
        self.assertEqual(res["missing"], [])


if __name__ == "__main__":
    unittest.main()
