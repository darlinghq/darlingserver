#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Queries the regions of child processes while they are killed, then checks that the server still answers.
# Needs an installed Darling and tests/map-ref-dead-task.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> [ROUNDS=<n>] tests/map-ref-dead-task.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/map-ref-dead-task.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

if ! out=$(timeout 300 darling shell "$PROGRAM" "${ROUNDS:-200}" </dev/null 2>&1); then
    echo "FAIL: the program did not finish: $out"
    exit 1
fi
if ! grep -q '^map-ref-dead-task rounds ' <<<"$out"; then
    echo "FAIL: no result line: $out"
    exit 1
fi
echo "PASS: $(grep '^map-ref-dead-task rounds ' <<<"$out")"
if ! timeout 15 darling shell /bin/echo up </dev/null >/dev/null 2>&1; then
    echo "FAIL: the server does not answer afterwards"
    exit 1
fi
echo "PASS: the server answers afterwards"
