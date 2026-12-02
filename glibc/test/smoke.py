import bz2
import ctypes
import ctypes.util
import decimal
import hashlib
import json
import lzma
import os
import pwd
import re
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import zlib
import zoneinfo
from datetime import datetime, timezone
from xml.parsers import expat

assert os.getuid() == 65532 and pwd.getpwuid(65532).pw_name == "nonroot"
assert not os.path.exists("/bin/sh"), "no shell"
assert not os.path.exists("/usr/local/bin/sqlite3"), "sqlite3 CLI must not ship"

ctx = ssl.create_default_context()
assert ctx.cert_store_stats()["x509_ca"] > 100, ctx.cert_store_stats()
assert ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5"), ssl.OPENSSL_VERSION

import _decimal  # noqa: E402,F401

assert decimal.Decimal(1) / decimal.Decimal(7) > 0
assert hashlib.sha3_256(b"x").hexdigest()
assert bz2.decompress(bz2.compress(b"x")) == b"x"
assert lzma.decompress(lzma.compress(b"x")) == b"x"
assert zlib.decompress(zlib.compress(b"x")) == b"x"
expat.ParserCreate().Parse("<a/>", True)
assert sqlite3.connect(":memory:").execute("select json('[1]')").fetchone() == ("[1]",)
assert ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6").getpid() == os.getpid()
assert datetime.fromtimestamp(0, zoneinfo.ZoneInfo("Asia/Tokyo")).hour == 9
assert datetime.now(timezone.utc).tzinfo

sbom = json.load(open("/usr/share/base-images/sbom.cdx.json"))
names = {c["name"] for c in sbom["components"]}
assert {"glibc", "gcc", "python", "openssl"} <= names, names

if "--ffmpeg" in sys.argv:
    assert "ffmpeg" in names
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "a.m4a")
        subprocess.run(
            ["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "sine=d=1", "-c:a", "aac", out],
            check=True,
        )
        probe = subprocess.run(
            ["ffprobe", "-v", "error", "-show_entries", "stream=codec_name", "-of", "json", out],
            check=True, capture_output=True, text=True,
        )
        assert json.loads(probe.stdout)["streams"][0]["codec_name"] == "aac"
    sonames = [f for f in os.listdir("/usr/local/lib") if re.fullmatch(r"libavcodec\.so\.\d+", f)]
    ctypes.CDLL(sonames[0])

print("ok", sys.version.split()[0], ssl.OPENSSL_VERSION, sqlite3.sqlite_version)
