#!/usr/bin/env bash
# Copyright (C) 2026 Darling contributors
# Checks that darlingserver survives processes that are killed while their threads are in server calls.
# Needs an installed Darling and tests/thread-death-call-race.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/thread-death-call-race.sh
set -uo pipefail
: "${PROGRAM:?PROGRAM: tests/thread-death-call-race.c built for Darling, a path inside the prefix}"
export DPREFIX=${DPREFIX:-$HOME/.darling}

out=$(timeout -s KILL 60 darling shell "$PROGRAM" 20 </dev/null 2>&1)
rc=$?
if [ "$rc" = 0 ] && grep -q '^killed [1-9][0-9]*$' <<<"$out"; then
    echo "PASS: $(grep '^killed ' <<<"$out")"
    exit 0
fi
echo "FAIL (exit status $rc): $out"
exit 1
