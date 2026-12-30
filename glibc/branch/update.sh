#!/bin/bash
# update.sh [--check]: the fixes of glibc's release branch since the release in ../sources.tsv, as one patch.
# Writes the branch as it is now to <git describe>.patch. --check compares the committed patch with upstream instead.
set -euo pipefail
cd "$(dirname "$0")"
version=$(awk -F'\t' '$2 == "glibc" {print $3}' ../sources.tsv)
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
git clone -q --bare --filter=blob:none --single-branch --branch "release/$version/master" https://sourceware.org/git/glibc.git "$repo"
diff_to() { git -C "$repo" diff --no-color --no-ext-diff --full-index "glibc-$version" "$1"; }
if [ "${1:-}" = --check ]; then
  for patch in ./*.patch; do
    commit=${patch##*-g}
    diff_to "${commit%.patch}" | cmp - "$patch"
    echo "$patch is upstream's glibc-$version..${commit%.patch}"
  done
else
  name=$(git -C "$repo" describe --match "glibc-$version" --long --abbrev=10 HEAD)
  diff_to HEAD > "$repo/new"
  find . -name '*.patch' -delete
  cp "$repo/new" "${name#glibc-}.patch"
  echo "wrote ${name#glibc-}.patch: read it, then build"
fi
