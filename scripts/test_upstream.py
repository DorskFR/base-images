import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
import bump  # noqa: E402
import upstream  # noqa: E402

GNU_LISTING = """
<a href="glibc-2.42.tar.xz">glibc-2.42.tar.xz</a>
<a href="glibc-2.44.tar.xz">glibc-2.44.tar.xz</a> <a href="glibc-2.44.tar.xz.sig">sig</a>
<a href="glibc-2.45.tar.xz">glibc-2.45.tar.xz</a>
<a href="glibc-2.45.tar.gz">glibc-2.45.tar.gz</a>
<a href="glibc-ports-2.46.tar.xz">ports</a>
<a href="xglibc-2.99.tar.xz">other</a>
"""
GCC_LISTING = '<a href="gcc-15.3.0/">x</a> <a href="gcc-16.2.0/">x</a> <a href="gcc-16.3.0/">x</a> <a href="gcc-17.1.0/">x</a>'
TZ_LISTING = '<a href="tzdata2026f.tar.gz">x</a><a href="tzdata2026g.tar.gz">x</a><a href="tzdb-2026h.tar.lz">x</a>'
SQLITE_PAGE = """<!--
PRODUCT,VERSION,RELATIVE-URL,SIZE-IN-BYTES,SHA3-HASH
PRODUCT,3.55.0,2026/sqlite-src-3550000.zip,1,aaaa
PRODUCT,3.55.0,2026/sqlite-autoconf-3550000.tar.gz,1,bbbb
PRODUCT,3.55.0,2026/sqlite-doc-3550000.zip,1,cccc
-->"""
SOURCES = (
    "# layer\tname\tversion\tnvd\turl\tsha256\n"
    "glibc\tglibc\t2.44\tcpe:gnu:glibc\thttps://ftp.gnu.org/gnu/glibc/glibc-2.44.tar.xz\t" + "a" * 64 + "\n"
    "python\tzlib\t1.4\tcpe:zlib:zlib\thttps://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.xz\t" + "b" * 64 + "\n"
)
ACTION = """runs:
  steps:
    - env:
        TRIVY_VERSION: 0.77.0
        TRIVY_SHA256: {a}
        COSIGN_VERSION: 3.1.6
        COSIGN_SHA256: {b}
""".format(a="a" * 64, b="b" * 64)


def gh_release(tag, assets=(), prerelease=False, draft=False):
    return {
        "tag_name": tag,
        "prerelease": prerelease,
        "draft": draft,
        "assets": [{"name": n, "browser_download_url": u, "digest": d} for n, u, d in assets],
    }


class Versions(unittest.TestCase):
    def lt(self, a, b):
        self.assertLess(upstream.key(a), upstream.key(b), f"{a} < {b}")

    def test_ordering(self):
        self.lt("3.15.0rc1", "3.15.0")
        self.lt("3.15.0a8", "3.15.0b1")
        self.lt("3.15.0b4", "3.15.0rc1")
        self.lt("3.14.9", "3.14.10")
        self.lt("2026f", "2026g")
        self.lt("2026", "2026a")
        self.lt("2025z", "2026a")
        self.lt("2026-11-05", "2026-12-03")
        self.lt("13.0.19.1", "13.1.15.0")
        self.lt("1.4", "1.4.1")
        self.assertEqual(upstream.key("1.5"), upstream.key("1.5.0"))

    def test_tags(self):
        self.assertEqual(upstream.tag_version("R_2_11_0"), "2.11.0")
        self.assertEqual(upstream.tag_version("n13.0.19.1"), "13.0.19.1")
        self.assertEqual(upstream.tag_version("openssl-3.5.10"), "3.5.10")
        self.assertEqual(upstream.tag_version("v1.4"), "1.4")
        self.lt(upstream.tag_version("R_2_9_0"), upstream.tag_version("R_2_11_0"))

    def test_prerelease(self):
        for v in ["3.15.0rc1", "3.15.0a8", "3.15.0b2", "4.1.0-beta2", "5.7.2beta", "5.7.1alpha", "1.0dev", "1.0.dev3"]:
            self.assertTrue(upstream.is_pre(v), v)
        for v in ["2026f", "3.15.0", "2026-12-03", "13.0.19.1", "1.1.1w"]:
            self.assertFalse(upstream.is_pre(v), v)
        self.assertTrue(upstream.is_pre("latest"))

    def test_pick_track(self):
        openssl = ["3.5.9", "3.5.10", "3.6.5", "4.1.1", "3.5.11-beta1"]
        self.assertEqual(upstream.pick(openssl, "3.5.9", 2), "3.5.10")
        self.assertEqual(upstream.pick(["15.3.0", "16.3.0", "17.1.0"], "16.2.0", 1), "16.3.0")
        self.assertEqual(upstream.pick(["3.14.11", "3.15.3", "3.14.12rc1"], "3.14.10", 2), "3.14.11")
        self.assertEqual(upstream.pick(["2.43", "2.45", "3.0"], "2.44", 0), "3.0")
        self.assertIsNone(upstream.pick(["4.0.0"], "3.5.10", 2))

    def test_newer(self):
        self.assertTrue(upstream.newer("3.15.0", "3.15.0rc1"))
        self.assertFalse(upstream.newer("3.14.11", "3.14.11"))
        self.assertFalse(upstream.newer(None, "1.0"))


class Urls(unittest.TestCase):
    def test_derive(self):
        d = upstream.derive_url
        self.assertEqual(
            d("https://github.com/libexpat/libexpat/releases/download/R_2_11_0/expat-2.11.0.tar.xz", "2.11.0", "2.12.1", "R_2_11_0", "R_2_12_1"),
            "https://github.com/libexpat/libexpat/releases/download/R_2_12_1/expat-2.12.1.tar.xz",
        )
        self.assertEqual(
            d("https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.xz", "1.4", "1.4.1", "v1.4", "v1.4.1"),
            "https://github.com/madler/zlib/releases/download/v1.4.1/zlib-1.4.1.tar.xz",
        )
        self.assertEqual(
            d("https://github.com/espeak-ng/espeak-ng/archive/refs/tags/1.52.0.tar.gz", "1.52.0", "1.53.0", "1.52.0", "1.53.0"),
            "https://github.com/espeak-ng/espeak-ng/archive/refs/tags/1.53.0.tar.gz",
        )
        self.assertEqual(
            d("https://ftp.gnu.org/gnu/gcc/gcc-16.2.0/gcc-16.2.0.tar.xz", "16.2.0", "16.3.0"),
            "https://ftp.gnu.org/gnu/gcc/gcc-16.3.0/gcc-16.3.0.tar.xz",
        )

    def test_url_tag(self):
        self.assertEqual(upstream.url_tag("https://github.com/FFmpeg/nv-codec-headers/releases/download/n13.0.19.1/x.tar.gz"), "n13.0.19.1")
        self.assertEqual(upstream.url_tag("https://github.com/espeak-ng/espeak-ng/archive/refs/tags/1.52.0.tar.gz"), "1.52.0")


class Listings(unittest.TestCase):
    def versions(self, name, url, version, html):
        return upstream.listed_versions(html, upstream.page_pattern(upstream.PAGES[name], url, version))

    def test_glibc(self):
        found = self.versions("glibc", "https://ftp.gnu.org/gnu/glibc/glibc-2.44.tar.xz", "2.44", GNU_LISTING)
        self.assertEqual(found, {"2.42", "2.44", "2.45"})

    def test_gcc_directories(self):
        found = self.versions("gcc", "https://ftp.gnu.org/gnu/gcc/gcc-16.2.0/gcc-16.2.0.tar.xz", "16.2.0", GCC_LISTING)
        self.assertEqual(upstream.pick(found, "16.2.0", upstream.TRACK["gcc"]), "16.3.0")

    def test_tzdata(self):
        found = self.versions("tzdata", "https://data.iana.org/time-zones/releases/tzdata2026f.tar.gz", "2026f", TZ_LISTING)
        self.assertEqual(found, {"2026f", "2026g"})

    def test_cacert_basename(self):
        html = '<a href="/ca/cacert-2026-12-03.pem">x</a> cacert-2026-11-05.pem cacert-2026-12-03.pem.sha256'
        found = self.versions("cacert", "https://curl.se/ca/cacert-2026-11-05.pem", "2026-11-05", html)
        self.assertEqual(found, {"2026-11-05", "2026-12-03"})

    def test_latest_page(self):
        with mock.patch.object(upstream, "get", return_value=GNU_LISTING.encode()):
            rel = upstream.latest("glibc", "2.44", "https://ftp.gnu.org/gnu/glibc/glibc-2.44.tar.xz")
        self.assertEqual((rel.version, rel.url), ("2.45", "https://ftp.gnu.org/gnu/glibc/glibc-2.45.tar.xz"))

    def test_sqlite(self):
        rel = upstream.latest_sqlite("3.54.1", "https://sqlite.org/2026/sqlite-autoconf-3540100.tar.gz", SQLITE_PAGE)
        self.assertEqual(rel.version, "3.55.0")
        self.assertEqual(rel.url, "https://sqlite.org/2026/sqlite-autoconf-3550000.tar.gz")
        self.assertEqual(rel.digest, ("sha3-256", "bbbb"))
        self.assertEqual(upstream.sqlite_code("3.54.1"), "3540100")

    def test_python_releases(self):
        data = [
            {"name": "Python 3.14.11", "pre_release": False, "resource_uri": "https://x/release/1170/"},
            {"name": "Python 3.15.0rc3", "pre_release": True, "resource_uri": "https://x/release/1161/"},
            {"name": "Python install manager 25.0", "pre_release": False, "resource_uri": "https://x/release/9/"},
        ]
        self.assertEqual(upstream.python_releases(data), {"3.14.11": "1170"})


class GitHub(unittest.TestCase):
    def test_latest_release_and_digest(self):
        base = "https://github.com/libexpat/libexpat/releases/download"
        releases = [
            gh_release("R_2_12_0", [("expat-2.12.0.tar.xz", f"{base}/R_2_12_0/expat-2.12.0.tar.xz", "sha256:" + "c" * 64)]),
            gh_release("R_2_13_0", prerelease=True),
            gh_release("R_2_11_0", [("expat-2.11.0.tar.xz", f"{base}/R_2_11_0/expat-2.11.0.tar.xz", None)]),
        ]
        with mock.patch.object(upstream, "get_json", return_value=releases):
            rel = upstream.latest("expat", "2.11.0", f"{base}/R_2_11_0/expat-2.11.0.tar.xz")
        self.assertEqual(rel.version, "2.12.0")
        self.assertEqual(rel.url, f"{base}/R_2_12_0/expat-2.12.0.tar.xz")
        self.assertEqual(rel.digest, ("sha256", "c" * 64))

    def test_missing_asset_refused(self):
        releases = [gh_release("v5.8.5", [("xz-5.8.5-windows.zip", "https://x/xz-5.8.5-windows.zip", None)])]
        url = "https://github.com/tukaani-project/xz/releases/download/v5.8.4/xz-5.8.4.tar.xz"
        with mock.patch.object(upstream, "get_json", return_value=releases), self.assertRaises(upstream.UpstreamError):
            upstream.latest("xz", "5.8.4", url)


class Rewrites(unittest.TestCase):
    def test_sources(self):
        url = "https://github.com/madler/zlib/releases/download/v1.4.1/zlib-1.4.1.tar.xz"
        out = upstream.rewrite_sources(SOURCES, "zlib", "1.4.1", url, "d" * 64)
        lines = out.splitlines()
        self.assertEqual(lines[:2], SOURCES.splitlines()[:2])
        self.assertEqual(lines[2].split("\t"), ["python", "zlib", "1.4.1", "cpe:zlib:zlib", url, "d" * 64])
        with self.assertRaises(upstream.UpstreamError):
            upstream.rewrite_sources(SOURCES, "nope", "1", url, "d" * 64)

    def test_read_sources(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sources.tsv"
            p.write_text(SOURCES)
            rows = upstream.read_sources(p)
        self.assertEqual([r["name"] for r in rows], ["glibc", "zlib"])

    def test_tools(self):
        self.assertEqual(upstream.read_tools(ACTION), {"TRIVY": ("0.77.0", "a" * 64), "COSIGN": ("3.1.6", "b" * 64)})
        out = upstream.rewrite_tool(ACTION, "TRIVY", "0.78.0", "e" * 64)
        self.assertEqual(upstream.read_tools(out), {"TRIVY": ("0.78.0", "e" * 64), "COSIGN": ("3.1.6", "b" * 64)})

    def test_checksums(self):
        text = f"{'f' * 64}  cosign-linux-amd64\n{'0' * 64}  cosign-linux-arm64\n"
        self.assertEqual(upstream.checksum_for(text, "cosign-linux-amd64"), "f" * 64)
        with self.assertRaises(upstream.UpstreamError):
            upstream.checksum_for(text, "trivy")

    def test_verify(self):
        rel = upstream.Release("1", "u", ("sha256", "a" * 64))
        self.assertEqual(bump.verify(rel, {"sha256": "a" * 64}), "a" * 64)
        with self.assertRaises(upstream.UpstreamError):
            bump.verify(rel, {"sha256": "b" * 64})


class Dockerfiles(unittest.TestCase):
    def test_pins(self):
        text = (
            "FROM debian:trixie-slim@sha256:" + "1" * 64 + " AS builder\n"
            "FROM builder AS fetch\n"
            "FROM --platform=linux/amd64 gcr.io/distroless/static-debian13:nonroot@sha256:" + "2" * 64 + "\n"
        )
        self.assertEqual(
            upstream.pins(text),
            [("debian", "trixie-slim", "sha256:" + "1" * 64), ("gcr.io/distroless/static-debian13", "nonroot", "sha256:" + "2" * 64)],
        )

    def test_registry(self):
        self.assertEqual(upstream.registry("node"), ("registry-1.docker.io", "library/node"))
        self.assertEqual(upstream.registry("bitnami/redis"), ("registry-1.docker.io", "bitnami/redis"))
        self.assertEqual(upstream.registry("ghcr.io/selkies-project/x"), ("ghcr.io", "selkies-project/x"))

    def test_bump_keeps_tag(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Dockerfile"
            p.write_text("FROM node:26-alpine3.24@sha256:" + "1" * 64 + "\nUSER 65532\n")
            changes = []
            with mock.patch.object(upstream, "remote_digest", return_value="sha256:" + "9" * 64):
                errors = list(bump.bump_digests([p], changes))
            self.assertEqual(errors, [])
            self.assertEqual(p.read_text(), "FROM node:26-alpine3.24@sha256:" + "9" * 64 + "\nUSER 65532\n")
            self.assertEqual(len(changes), 1)


if __name__ == "__main__":
    unittest.main()
