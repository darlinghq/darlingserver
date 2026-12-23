#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks the user, group and process IDs in a message's audit token. Needs an installed Darling and
# tests/audit-token-ids.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/audit-token-ids.sh
set -uo pipefail
export DPREFIX=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/audit-token-ids.c built for Darling, a path inside the prefix}"

out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1)
echo "$out"
grep -q '^PASS: ' <<<"$out" && ! grep -q '^FAIL: ' <<<"$out"
