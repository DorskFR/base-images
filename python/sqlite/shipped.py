#!/usr/bin/env python3
"""Fail when the image has the sqlite-libs package the fixes are for, but not the library built with them.

SQLite ends its source id in "alt1" when a source file differs from the release.
"""

import pathlib
import re
import sqlite3
import sys

here = pathlib.Path(__file__).parent
wanted = re.search(r"^PACKAGE=(.+)$", (here / "source.env").read_text(), re.M)[1]
installed = re.search(r"^P:sqlite-libs\nV:(.+)$", pathlib.Path("/lib/apk/db/installed").read_text(), re.M)[1]
source = sqlite3.connect(":memory:").execute("select sqlite_source_id()").fetchone()[0]
print(f"sqlite-libs {installed}, source {source}")
if installed != wanted:
    print(f"::warning::Alpine ships sqlite-libs {installed}: python/sqlite and its patches, for {wanted}, can go")
elif not source.endswith("alt1"):
    sys.exit("libsqlite3 is Alpine's own, without the fixes")
