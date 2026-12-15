#!/usr/bin/env bash
# Copies release/ (the signed envelope's reader and writer, standard library
# only) into another repository, or proves that copy current.
#
#   scripts/copy-release.sh <folder>           copy
#   scripts/copy-release.sh --check <folder>   compare; exit 1 when they differ
#
# The tests and their fixtures go along, so the other side runs them too. The
# copy is never edited there: change it here, copy again.
set -euo pipefail
check=
if [ "${1:-}" = --check ]; then check=1; shift; fi
to=${1:?usage: copy-release.sh [--check] <folder>}
from=$(cd "$(dirname "$0")/../release" && pwd)
list() { (cd "$1" && find . -type f ! -name COPIED.txt ! -path './testdata/fuzz/*' -print0 | sort -z | xargs -0 sha256sum); }
if grep -rhE '^\s+"[^"]+\.[^"]+/' "$from"/*.go; then echo "release/ must use the standard library only" >&2; exit 1; fi
if [ -n "$check" ]; then
  diff <(list "$from") <(list "$to") && echo "The copy in $to is current."
  exit
fi
mkdir -p "$to/testdata"
cp "$from"/*.go "$to/"
cp "$from"/testdata/*.json "$to/testdata/"
{ echo "Copied from ceratine-av-server/release at $(git -C "$from" rev-parse --short HEAD). Never edit here."; echo "Check: ceratine-av-server/scripts/copy-release.sh --check <this folder>"; echo; list "$from"; } > "$to/COPIED.txt"
echo "Copied to $to"
