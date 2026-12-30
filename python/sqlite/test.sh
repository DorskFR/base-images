#!/bin/sh
# test.sh plain|patched [SOURCE.env]: upstream's test cases for the two fixes, under the address sanitizer.
# The release must overflow where the advisories say, the patched source must pass. Needs a glibc system with tcl-dev.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
[ -z "${2:-}" ] || export SOURCE=$(realpath "$2")
"$here/fetch.sh" "$work" "$1"
cd "$work"
cp "$here"/test/*.test ext/fts5/test/
commit=2e21a28e8d6f579abceae3e995797a866e83356e
wget -q -O ext/fts5/test/fts5corruptD.test "https://raw.githubusercontent.com/sqlite/sqlite/$commit/ext/fts5/test/fts5corruptD.test"
echo "eca1da0ff3437bb7fe29ea86e942486e74cc893421362e29ae06ddd41ce94e4f  ext/fts5/test/fts5corruptD.test" | sha256sum -c -
export ASAN_OPTIONS=detect_leaks=0
./configure --enable-fts5 CFLAGS="-O1 -g -fsanitize=address -fno-omit-frame-pointer" LDFLAGS=-fsanitize=address > build.log 2>&1 \
  && make -j"$(nproc)" testfixture >> build.log 2>&1 || { tail -30 build.log; exit 1; }

# check SOURCE TEST FUNCTION
check() {
  if ./testfixture "ext/fts5/test/$2.test" > out.log 2>&1; then passed=yes; else passed=no; fi
  if [ "$1" = patched ]; then
    [ $passed = yes ] || { tail -40 out.log; echo "$2 fails with the fixes"; exit 1; }
  else
    grep -q "ERROR: AddressSanitizer: heap-buffer-overflow" out.log && grep -q " in $3 " out.log \
      || { tail -40 out.log; echo "$2 shows no overflow in $3 without the fix"; exit 1; }
  fi
  grep -E "ERROR: AddressSanitizer| errors out of | in $3 " out.log | head -2
}
check "$1" cve_2026_154739 fts5ExprNearTest
check "$1" fts5corruptD fts5MergePrefixLists
