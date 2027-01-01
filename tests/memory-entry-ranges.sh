#!/usr/bin/env bash
# Copyright (C) 2026 Lê Đình Quốc Hưng (@bobbyshop-vui)
# Checks memory entries for ranges that several host mappings back: a ring buffer mapped twice in a row behind a header
# page, and ranges whose parts have different rights. Needs an installed Darling and tests/memory-entry-ranges.c built for
# Darling. See memory-entry-ranges.md.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/memory-entry-ranges.sh
set -uo pipefail
export DPREFIX=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/memory-entry-ranges.c built for Darling, a path inside the prefix}"

if ! out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1) || ! grep -qx PASS <<<"$out"; then
    echo "FAIL: $out"
    exit 1
fi
echo "PASS: entries cover ranges that several mappings back"
