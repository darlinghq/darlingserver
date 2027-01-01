#!/usr/bin/env bash
# Copyright (C) 2026 Darling contributors
# Checks that darlingserver survives signals to threads whose calls pause for a lock.
# Needs an installed Darling and tests/uninterruptible-wait.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> [RUNS=30] tests/uninterruptible-wait.sh
set -uo pipefail
: "${PROGRAM:?PROGRAM: tests/uninterruptible-wait.c built for Darling, a path inside the prefix}"
export DPREFIX=${DPREFIX:-$HOME/.darling}

for ((run = 1; run <= ${RUNS:-30}; ++run)); do
    out=$(timeout -s KILL 45 darling shell "$PROGRAM" 5 </dev/null 2>&1)
    rc=$?
    if [ "$rc" != 0 ] || ! grep -q '^signals [1-9][0-9]*$' <<<"$out"; then
        echo "FAIL: run $run (exit status $rc): $out"
        exit 1
    fi
    echo "ok: run $run, $(grep '^signals ' <<<"$out")"
done
echo PASS
