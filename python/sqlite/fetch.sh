#!/bin/sh
# fetch.sh DIR [patched]: the pinned SQLite source in DIR, with the fixes when asked for. SOURCE names another source.env.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "${SOURCE:-$here/source.env}"
mkdir -p "$1"
cd "$1"
wget -q -O sqlite.zip "$SQLITE_URL"
echo "$SQLITE_SHA256  sqlite.zip" | sha256sum -c -
unzip -q sqlite.zip
mv sqlite-src-*/* .
[ "${2:-}" = patched ] || exit 0
for cve in CVE-2026-154740 CVE-2026-154739; do
  patch -p1 -F0 -i "$here/../../$PATCHES/$cve.patch"
done
