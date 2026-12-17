#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
set -euo pipefail

src=$(cd -- "$(dirname -- "$0")/.." && pwd)
owner=$(realpath -- "${1:?pass the owned signed Mach-O}")
alternate=$(realpath -- "${2:?pass a differently signed owned image with the same identifier}")
mode=${3:-unprivileged}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cxx=${CXX:-c++}
cc=${CC:-cc}
common=(-g -O0 -fsanitize=address,undefined -fno-sanitize-recover=undefined)
inc=(-I"$src/include" -I"$src/duct-tape/include" -idirafter "$src/duct-tape/xnu/osfmk" -idirafter "$src/duct-tape/xnu/bsd")
read -r -a xml_include <<< "$(pkg-config --cflags libxml-2.0)"
read -r -a xml_libs <<< "$(pkg-config --libs libxml-2.0)"
for unit in dc_codesign dc_entitlements; do
    "$cc" -std=gnu11 "${common[@]}" "${inc[@]}" "${xml_include[@]}" -c "$src/src/codesign/$unit.c" -o "$work/$unit.o"
done
"$cc" "${common[@]}" "${inc[@]}" -c "$src/duct-tape/src/csr.c" -o "$work/csr.o"
"$cxx" -std=c++17 -Wall -Wextra -Werror "${common[@]}" "${inc[@]}" -I"$src/internal-include" \
    "$src/tests/host/container_enrollment_test.cpp" "$src/src/container-enrollment.cpp" "$src/src/code-signing.cpp" \
    "$src/src/container-startup.cpp" "$src/src/container-data-mount.cpp" "$src/src/container-first-checkin.cpp" \
    "$src/src/container-bootstrap-child.cpp" "$work/"*.o -lcrypto "${xml_libs[@]}" -o "$work/test"

case "$mode" in
    unprivileged)
        "$work/test" "$work" "$owner" "$alternate"
        ;;
    single-mapped-uid)
        mkdir "$work/registry"
        ASAN_OPTIONS=detect_leaks=0 unshare --user --map-root-user --mount             "$work/test" "$work/registry" "$owner" "$alternate" single-mapped-uid
        ;;
    privileged)
        "$cc" -std=c11 -O2 -Wall -Wextra -Werror -static "$src/tests/host/container_bootstrap_fixture.c" -o "$work/loader"
        # One fresh host-root directory, removed after the isolated test. The
        # fixture uses numeric ownership and does not create host accounts.
        sudo -n unshare --mount --pid --fork --mount-proc --propagation private             timeout --kill-after=5s 30s bash -c '
                set -e
                registry=$(mktemp -d /run/darling-enrollment.XXXXXX)
                trap '\''rm -rf -- "$registry"'\'' EXIT
                "$1" "$registry" "$2" "$3" "$4"
            ' bash "$work/test" "$owner" "$alternate" "$work/loader"
        ;;
    *)
        exit 2
        ;;
esac
