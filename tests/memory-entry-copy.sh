#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that copies of a memory entry are private memory with the entry's contents, and that Darling backs large copies
# with the same memory. Needs an installed Darling and tests/memory-entry-copy.c built for Darling. See memory-entry-copy.md.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/memory-entry-copy.sh
set -uo pipefail
export DPREFIX=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/memory-entry-copy.c built for Darling, a path inside the prefix}"

for mode in "" shared; do
    if ! out=$(timeout 120 darling shell "$PROGRAM" $mode </dev/null 2>&1) || ! grep -qx PASS <<<"$out"; then
        echo "FAIL${mode:+ ($mode)}: $out"
        exit 1
    fi
done
echo "PASS: copies of an entry are private, and large ones share their memory"
