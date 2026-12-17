#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
set -euo pipefail

src=$(cd -- "$(dirname -- "$0")/.." && pwd)
mode=${1:-unprivileged}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cxx=${CXX:-c++}
"$cxx" -std=c++17 -Wall -Wextra -Werror -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=undefined     -ffunction-sections -fdata-sections -Wl,--gc-sections -I"$src/include" -I"$src/internal-include"     "$src/src/container-enrollment.cpp" "$src/src/container-data-mount.cpp"     "$src/tests/host/container_data_mount_test.cpp" -o "$work/test"

case "$mode" in
    unprivileged)
        "$work/test"
        ;;
    rootless)
        unshare --user --map-root-user --mount "$work/test"
        ;;
    privileged)
        for id in 61010 61011 61012 61013; do
            if getent passwd "$id" >/dev/null || getent group "$id" >/dev/null; then
                printf 'Numeric identity %s has an account or group\n' "$id" >&2
                exit 2
            fi
        done
        sudo -n unshare --mount --pid --fork --mount-proc --propagation private             timeout --kill-after=5s 30s bash -c '
                set -e
                root=$(mktemp -d /run/darling-container-mount.XXXXXX)
                trap '\''rm -rf -- "$root"'\'' EXIT
                "$1" "$root"
            ' bash "$work/test"
        ;;
    *)
        exit 2
        ;;
esac
