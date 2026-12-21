#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that a memory entry for a range of a task's memory shares that memory each time one is made, also after an
# earlier entry for the range was released and unmapped. Needs an installed Darling and tests/memory-entry-reshare.c
# built for Darling. See memory-entry-reshare.md.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/memory-entry-reshare.sh
set -uo pipefail
export DPREFIX=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/memory-entry-reshare.c built for Darling, a path inside the prefix}"

if ! out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1); then
    echo "FAIL: $out"
    exit 1
fi
if ! grep -qx PASS <<<"$out"; then
    echo "FAIL: $out"
    exit 1
fi
echo "PASS: every entry shared the task's memory"
