// Copyright (C) 2026 Lubos Dolezel
// Guest program for tests/memory-entry-reshare.sh: a memory entry made for a range of the task's memory shares
// that memory, also when an earlier entry for the same range has been released and its mapping removed.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>

int main(void)
{
	const mach_port_t task = mach_task_self();
	mach_vm_address_t address = 0;
	if (mach_vm_allocate(task, &address, vm_page_size, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
		printf("FAIL: mach_vm_allocate\n");
		return 1;
	}
	volatile uint8_t* source = (volatile uint8_t*)(uintptr_t)address;
	for (size_t i = 0; i < vm_page_size; i++)
		source[i] = (uint8_t)i;

	for (int round = 0; round < 3; round++) {
		memory_object_size_t size = vm_page_size;
		mach_port_t entry = MACH_PORT_NULL;
		kern_return_t kr = mach_make_memory_entry_64(task, &size, address, VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL);
		if (kr != KERN_SUCCESS) {
			printf("FAIL: round %d: mach_make_memory_entry_64 %d\n", round, kr);
			return 1;
		}
		mach_vm_address_t mapping = 0;
		kr = mach_vm_map(task, &mapping, vm_page_size, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE,
		                 VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_DEFAULT);
		if (kr != KERN_SUCCESS) {
			printf("FAIL: round %d: mach_vm_map %d\n", round, kr);
			return 1;
		}
		volatile uint8_t* mapped = (volatile uint8_t*)(uintptr_t)mapping;
		mapped[round] = 0xa0 + round;
		source[100 + round] = 0xb0 + round;
		if (source[round] != 0xa0 + round || mapped[100 + round] != 0xb0 + round) {
			printf("FAIL: round %d: the entry does not share the task's memory\n", round);
			return 1;
		}
		mach_vm_deallocate(task, mapping, vm_page_size);
		mach_port_deallocate(task, entry);
	}
	printf("PASS\n");
	return 0;
}
