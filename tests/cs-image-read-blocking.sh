#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that the server goes on serving other calls while it reads an executable for code signing from a file
# system that can't answer at once (see tests/cs-image-read-blocking.md). Needs an installed Darling, fuse3 and
# tests/cs-image-read-fuse.c built.
# Usage: DPREFIX=<prefix> HELPER=<built cs-image-read-fuse> IMAGE=<a guest executable, host path> \
#        tests/cs-image-read-blocking.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${HELPER:?HELPER: tests/cs-image-read-fuse.c built for the host}"
: "${IMAGE:?IMAGE: the host path of a guest executable, such as the installed bin/echo}"
export DPREFIX=$prefix

dir=$(mktemp -d /tmp/cs-image-read.XXXXXX)
mkdir "$dir/mnt"
helper_pid=
runner_pid=
cleanup() {
	touch "$dir/release"
	[[ -n $runner_pid ]] && wait "$runner_pid" 2>/dev/null
	fusermount3 -u "$dir/mnt" 2>/dev/null
	[[ -n $helper_pid ]] && wait "$helper_pid" 2>/dev/null
	rm -rf -- "$dir"
}
trap cleanup EXIT

"$HELPER" "$IMAGE" "$dir/pending" "$dir/release" "$dir/mnt" 2>"$dir/helper.log" &
helper_pid=$!
for _ in $(seq 100); do
	[[ -e $dir/mnt/image ]] && break
	sleep 0.1
done
if [[ ! -e $dir/mnt/image ]]; then
	echo "FAIL: the FUSE helper did not mount"
	exit 1
fi

timeout 120 darling shell /usr/bin/true </dev/null >/dev/null 2>&1

timeout 90 darling shell "/Volumes/SystemRoot$dir/mnt/image" image-ran </dev/null >"$dir/runner.log" 2>&1 &
runner_pid=$!
for _ in $(seq 300); do
	[[ -e $dir/pending ]] && break
	sleep 0.1
done
if [[ ! -e $dir/pending ]]; then
	echo "FAIL: the server did not read the executable"
	exit 1
fi

# the server's read of the image is now held; another process must still get its calls answered
start=$(date +%s%N)
out=$(timeout 60 darling shell /bin/echo alive </dev/null 2>&1)
elapsed_ms=$(( ($(date +%s%N) - start) / 1000000 ))
touch "$dir/release"
wait "$runner_pid"
runner_status=$?
runner_pid=

echo "another process took ${elapsed_ms} ms while the image read was held; the image's process: status ${runner_status}, output: $(cat "$dir/runner.log")"
if [[ $out != alive ]]; then
	echo "FAIL: another process did not run: $out"
	exit 1
fi
if (( elapsed_ms >= 15000 )); then
	echo "FAIL: other calls waited for the held image read"
	exit 1
fi
if [[ $(cat "$dir/runner.log") != *image-ran* ]]; then
	echo "FAIL: the executable on the held file system did not run once released"
	exit 1
fi
echo "PASS: calls go on while an image is read for code signing"
