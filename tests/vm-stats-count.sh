#!/usr/bin/env bash
# Build the real vm_stats() from duct-tape/src/host.c on the host, with the struct and the counts
# from the duct tape's headers, and check which HOST_VM_INFO64 revision each caller's count gets.
# Usage: tests/vm-stats-count.sh [git revision of host.c]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    src=$(git -C "$root" show "$1:duct-tape/src/host.c")
else
    src=$(cat "$root/duct-tape/src/host.c")
fi
mach="$root/duct-tape/xnu/osfmk/mach"

fn=$(awk '/^kern_return_t vm_stats\(/ { grab = 1 } grab { print } grab && /^};?$/ { exit }' <<<"$src")
[[ -n $fn ]] || { echo "vm_stats not found" >&2; exit 2; }
struct=$(awk '/^struct vm_statistics64 \{/ { grab = 1 } grab { print } grab && /^}/ { exit }' "$mach/vm_statistics.h")
[[ -n $struct ]] || { echo "struct vm_statistics64 not found" >&2; exit 2; }
counts=$(awk '/^#define HOST_VM_INFO64_/ { grab = 1 } grab { print } grab && !/\\$/ { grab = 0 }' "$mach/host_info.h")
[[ -n $counts ]] || { echo "HOST_VM_INFO64 counts not found" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{
cat <<'C'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef unsigned int natural_t, mach_msg_type_number_t;
typedef int integer_t, kern_return_t;
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
C
printf '%s\n' "$struct"
echo 'typedef struct vm_statistics64 *vm_statistics64_t, vm_statistics64_data_t;'
printf '%s\n' "$counts"
cat <<'C'
static void linux_vm_page_counts(natural_t* f, natural_t* a, natural_t* w) { *f = 1; *a = 2; *w = 3; }
C
printf '%s\n' "$fn"
cat <<'C'
static int check(unsigned int count, kern_return_t want, unsigned int want_count) {
	integer_t buf[80];
	memset(buf, 0x41, sizeof(buf));
	unsigned int got = count, filled = want == KERN_SUCCESS ? want_count : 0;
	kern_return_t kr = vm_stats(buf, &got);
	int ok = kr == want && got == want_count;
	for (unsigned int i = 0; i < 80; i++) {
		integer_t expect = i >= filled ? 0x41414141 : i == 0 ? 1 : i == 1 ? 2 : i == 3 ? 3 : 0;
		ok &= buf[i] == expect;
	}
	printf("%s: count %u -> kr %d, count %u\n", ok ? "PASS" : "FAIL", count, kr, got);
	return !ok;
}

int main(void) {
	return check(23, KERN_FAILURE, 23) // nothing fits
	     | check(24, KERN_SUCCESS, 24) // SDKs before 10.9
	     | check(37, KERN_SUCCESS, 24)
	     | check(38, KERN_SUCCESS, 38)
	     | check(62, KERN_SUCCESS, 38); // newer SDKs
}
C
} >"$work/harness.c"
${CC:-cc} -std=gnu11 -Wall -Wextra -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
