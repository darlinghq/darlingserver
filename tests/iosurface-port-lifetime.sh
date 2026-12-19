#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that an IOSurface exported as a Mach port stays registered until its last send right is gone. Needs an
# installed Darling and tests/iosurface-port-lifetime.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/iosurface-port-lifetime.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/iosurface-port-lifetime.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1)
echo "$out"
if [[ $out == *PASS* && $out != *FAIL* ]]; then
    exit 0
fi
exit 1
