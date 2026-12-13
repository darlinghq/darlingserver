#!/usr/bin/env bash
# Copyright (C) 2026 Logan Shire
# Checks that a copy-in whose size wraps its allocation, or whose range wraps the address space, is refused with
# KERN_INVALID_ARGUMENT (4) and that darlingserver goes on. Needs an installed Darling and
# tests/copyin-size-overflow.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/copyin-size-overflow.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/copyin-size-overflow.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1)
line=$(grep '^wrapped-size ' <<<"$out")
if [[ -z $line ]]; then
    echo "FAIL: no result line (the server may have ended): $out"
    exit 1
fi
read -r _ size _ range <<<"$line"
failed=0
for result in "wrapped-size $size" "wrapped-range $range"; do
    if [[ ${result##* } == 4 ]]; then
        echo "PASS: ${result% *} refused with KERN_INVALID_ARGUMENT"
    else
        echo "FAIL: ${result% *} answered ${result##* }, not KERN_INVALID_ARGUMENT (4)"
        failed=1
    fi
done
if ! timeout 15 darling shell /bin/echo up </dev/null >/dev/null 2>&1; then
    echo "FAIL: the server does not answer afterwards"
    failed=1
fi
exit $failed
