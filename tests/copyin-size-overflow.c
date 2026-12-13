// Copyright (C) 2026 Logan Shire
// Reads its own memory with sizes that wrap (tests/copyin-size-overflow.sh): mach_vm_read_overwrite of a buffer with a
// size of 2^64 - 16, and of a range that wraps the address space. Prints one line:
//   wrapped-size <kern_return_t> wrapped-range <kern_return_t>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
	static char buffer[64], out[64];
	mach_vm_size_t got = 0;

	kern_return_t size = mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)(uintptr_t)buffer,
		(mach_vm_size_t)-16, (mach_vm_address_t)(uintptr_t)out, &got);
	kern_return_t range = mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)-0x1000, 0x2000,
		(mach_vm_address_t)(uintptr_t)out, &got);

	printf("wrapped-size %d wrapped-range %d\n", size, range);
	return 0;
}
