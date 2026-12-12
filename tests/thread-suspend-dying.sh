#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that thread_suspend() of threads that are exiting returns (success or KERN_TERMINATED) instead of waiting for ever.
# Needs an installed Darling and tests/thread-suspend-dying.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/thread-suspend-dying.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/thread-suspend-dying.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

out=$(timeout -s KILL 90 darling shell "$PROGRAM" </dev/null 2>&1)
rc=$?
if grep -q '^iterations [0-9]* success [0-9]* terminated [0-9]* other [0-9]*$' <<<"$out"; then
    echo "PASS: $(grep '^iterations ' <<<"$out")"
    exit 0
fi
echo "FAIL: no result line (exit status $rc; a thread_suspend that never returns ends here by the timeout): $out"
exit 1
