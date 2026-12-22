#!/bin/bash
# Usage: tests/run-rpc-abi.sh [source-root]
#
# Checks scripts/generate-rpc-wrappers.py of <source-root>: its call numbers (tests/host/rpc_abi_test.py) and
# the generated checkin wrapper (tests/host/rpc_abi_test.c). No darlingserver build is needed.
# <source-root> defaults to this checkout.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:-$here/..}" && pwd)
work=$(mktemp -d)
san=""
if [ -n "${SANITIZE-address,undefined}" ]; then san="-fsanitize=${SANITIZE-address,undefined} -fno-sanitize-recover=undefined"; fi
trap 'rm -rf "$work"' EXIT

status=0
python3 -I "$here/host/rpc_abi_test.py" "$root/scripts/generate-rpc-wrappers.py" || status=1
python3 -I "$root/scripts/generate-rpc-wrappers.py" \
	"$work/include/darlingserver/rpc.h" "$work/internal-include/darlingserver/rpc.internal.h" \
	"$work/src/rpc.c" '"rpc_hooks.h"'
${CC:-cc} -std=gnu11 -g -O0 -w $san \
	-I"$work/include" -I"$work/internal-include" -I"$root/include" -I"$here/host" \
	-DRPC_GENERATED_SOURCE="\"$work/src/rpc.c\"" \
	-o "$work/t" "$here/host/rpc_abi_test.c"
"$work/t" || status=1
exit $status
