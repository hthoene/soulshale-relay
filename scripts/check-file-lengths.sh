#!/bin/sh
# Fails when a Rust source file (tests and examples included) has more than MAX_LINES lines:
# split it along a clear seam instead of growing it. Run from anywhere inside the repository.
set -eu
MAX_LINES=1500
cd "$(git rev-parse --show-toplevel)"
too_long=$(git ls-files -z -- '*.rs' | xargs -0 -r wc -l | awk -v max="$MAX_LINES" '$2 != "total" && $1 > max { print "  " $2 ": " $1 " lines" }')
if [ -n "$too_long" ]; then
    echo "Rust files longer than $MAX_LINES lines:" >&2
    echo "$too_long" >&2
    exit 1
fi
echo "file lengths: every Rust file has at most $MAX_LINES lines"
