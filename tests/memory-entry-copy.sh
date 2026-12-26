#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that copies of a memory entry are private memory with the right contents, and that Darling backs large copies of
# the same memory with one object. Needs an installed Darling and tests/memory-entry-copy.c built for it. See memory-entry-copy.md.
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
echo "PASS: copies are private, and large ones of the same memory share it"
