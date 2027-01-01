#!/usr/bin/env bash
# Copyright (C) 2026 Logan Shire
# Checks that a process which ends as it starts to be watched (EVFILT_PROC, NOTE_EXIT) is reported or refused, never lost.
# Needs an installed Darling and tests/kqchan-proc-exit-race.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/kqchan-proc-exit-race.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/kqchan-proc-exit-race.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

out=$(timeout -s KILL 90 darling shell "$PROGRAM" </dev/null 2>&1)
rc=$?
if grep -q '^reported [0-9]* refused [0-9]* other-errors [0-9]* lost 0$' <<<"$out"; then
    echo "PASS: $(grep '^reported ' <<<"$out")"
    exit 0
fi
echo "FAIL (exit status $rc): $out"
exit 1
