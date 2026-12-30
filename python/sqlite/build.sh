#!/bin/sh
# build.sh OUT: Alpine's libsqlite3 with the fixes, under OUT. Nothing when Alpine ships another version than the one assessed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/source.env"
mkdir -p "$1"
installed=$(apk list --installed sqlite-libs 2>/dev/null | sed -n 's/^sqlite-libs-\([^ ]*\) .*/\1/p')
if [ "$installed" != "$PACKAGE" ]; then
  echo "sqlite-libs is $installed, the fixes are for $PACKAGE: the package stays as Alpine ships it"
  exit 0
fi
lib=$(readlink -f /usr/lib/libsqlite3.so.0)
apk add --no-cache build-base patch
"$here/fetch.sh" /build patched
cd /build
# As in Alpine's APKBUILD (main/sqlite, 3.24-stable), without the shell.
export CFLAGS="-O2 -fstack-clash-protection -Wformat -Werror=format-security \
  -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_SECURE_DELETE \
  -DSQLITE_ENABLE_UNLOCK_NOTIFY -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_USE_URI \
  -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_SOUNDEX -DSQLITE_MAX_VARIABLE_NUMBER=250000"
export LDFLAGS="-Wl,--as-needed,-O1,--sort-common"
./configure --prefix=/usr --disable-tcl --disable-readline --enable-threadsafe --enable-session \
  --enable-fts3 --enable-fts4 --enable-fts5 --soname=legacy
make -j"$(nproc)" libsqlite3.so
strip --strip-unneeded libsqlite3.so
mkdir -p "$1$(dirname "$lib")"
cp libsqlite3.so "$1$lib"
python3 "$here/same.py" "$lib" "$1$lib"
