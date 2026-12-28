#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that task_suspend() also holds a thread that is being created at that moment.
# Needs an installed Darling and tests/thread-create-suspended-task.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/thread-create-suspended-task.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/thread-create-suspended-task.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

out=$(timeout -s KILL 90 darling shell "$PROGRAM" </dev/null 2>&1)
rc=$?
if [ $rc -eq 0 ] && grep -q '^rounds [0-9]* ran while suspended 0 did not go on 0$' <<<"$out"; then
    echo "PASS: $out"
    exit 0
fi
echo "FAIL: exit status $rc: $out"
exit 1
