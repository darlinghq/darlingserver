#!/usr/bin/env bash
# Copyright (C) 2026 Darling contributors
# Checks that darlingserver survives calls of unknown threads of a process that it is just retiring.
# Needs an installed Darling and tests/thread-of-dead-process.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/thread-of-dead-process.sh
set -uo pipefail
: "${PROGRAM:?PROGRAM: tests/thread-of-dead-process.c built for Darling, a path inside the prefix}"
export DPREFIX=${DPREFIX:-$HOME/.darling}

out=$(timeout -s KILL 180 darling shell "$PROGRAM" "${SECONDS_TO_RUN:-120}" </dev/null 2>&1)
rc=$?
if [ "$rc" = 0 ] && grep -q '^processes [1-9][0-9]*$' <<<"$out"; then
    echo "PASS: $(grep '^processes ' <<<"$out")"
    exit 0
fi
echo "FAIL (exit status $rc): $out"
exit 1
