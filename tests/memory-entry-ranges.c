// Copyright (C) 2026 Lê Đình Quốc Hưng (@bobbyshop-vui)
// Guest program for tests/memory-entry-ranges.sh: memory entries for ranges that are not one uniform mapping, such as a
// ring buffer that is mapped twice in a row behind a header page.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define PAGE 0x1000ull
#define RW (VM_PROT_READ | VM_PROT_WRITE)
static int failures;
#define CHECK(condition) do { if (!(condition)) { printf("FAIL: line %d: %s\n", __LINE__, #condition); ++failures; } } while (0)

// Makes an entry for a range and returns the error
static kern_return_t make_entry(mach_vm_address_t address, memory_object_size_t* size, vm_prot_t rights, mach_port_t* entry) {
	*entry = MACH_PORT_NULL;
	return mach_make_memory_entry_64(mach_task_self(), size, address, rights, entry, MACH_PORT_NULL);
}

// Maps an entry from its start, 0 for an error
static mach_vm_address_t map_entry(mach_port_t entry, mach_vm_size_t size, boolean_t copy, vm_prot_t rights) {
	mach_vm_address_t address = 0;
	// no entry would mean new memory
	if (entry == MACH_PORT_NULL)
		return 0;
	return mach_vm_map(mach_task_self(), &address, size, 0, VM_FLAGS_ANYWHERE, entry, 0, copy, rights, rights, VM_INHERIT_NONE) == KERN_SUCCESS ? address : 0;
}

// New memory with the page number in the first byte of each page
static mach_vm_address_t numbered_pages(unsigned count) {
	mach_vm_address_t address = 0;
	CHECK(mach_vm_allocate(mach_task_self(), &address, count * PAGE, VM_FLAGS_ANYWHERE) == KERN_SUCCESS);
	for (unsigned i = 0; i < count; ++i)
		*(volatile uint8_t*)(address + i * PAGE) = i + 1;
	return address;
}

// The rights of the mapping at an address
static vm_prot_t rights_at(mach_vm_address_t address) {
	mach_vm_size_t size = 0;
	vm_region_basic_info_data_64_t info = { 0 };
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	return mach_vm_region(mach_task_self(), &address, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object) == KERN_SUCCESS ? info.protection : -1;
}

// A header page, then two mappings of the same four pages
static mach_vm_address_t mirrored_ring(void) {
	mach_vm_address_t ring = numbered_pages(9), second = ring + 5 * PAGE;
	vm_prot_t current = 0, maximum = 0;
	CHECK(mach_vm_remap(mach_task_self(), &second, 4 * PAGE, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), ring + PAGE, FALSE,
		&current, &maximum, VM_INHERIT_NONE) == KERN_SUCCESS);
	return ring;
}

// The whole ring is one shared entry
static void test_mirrored_ring(void) {
	mach_vm_address_t ring = mirrored_ring();
	memory_object_size_t size = 9 * PAGE;
	mach_port_t entry;
	CHECK(make_entry(ring, &size, MAP_MEM_VM_SHARE | VM_PROT_IS_MASK | RW, &entry) == KERN_SUCCESS);
	CHECK(size == 9 * PAGE);

	mach_vm_address_t mapped = map_entry(entry, 9 * PAGE, FALSE, RW);
	CHECK(mapped != 0);
	if (!mapped)
		return;
	for (unsigned i = 0; i < 9; ++i) {
		volatile uint8_t* source = (volatile uint8_t*)(ring + i * PAGE);
		volatile uint8_t* target = (volatile uint8_t*)(mapped + i * PAGE);
		// the contents were kept, and the second four pages show the first
		CHECK(*target == (i < 5 ? i : i - 4) + 1);
		source[100] = 0x40 + i;
		CHECK(target[100] == 0x40 + i);
		target[200] = 0x80 + i;
		CHECK(source[200] == 0x80 + i);
	}
	// a write in the first mapping of the ring shows in the second one, in both places
	*(volatile uint8_t*)(ring + 2 * PAGE + 7) = 99;
	CHECK(*(volatile uint8_t*)(mapped + 6 * PAGE + 7) == 99);
	*(volatile uint8_t*)(mapped + 7 * PAGE + 9) = 98;
	CHECK(*(volatile uint8_t*)(ring + 3 * PAGE + 9) == 98);

	// a private copy has the contents, and no later writes
	mach_vm_address_t copied = map_entry(entry, 9 * PAGE, TRUE, VM_PROT_READ);
	CHECK(copied != 0);
	if (copied) {
		CHECK(*(volatile uint8_t*)(copied + 6 * PAGE + 7) == 99);
		*(volatile uint8_t*)(ring + 2 * PAGE + 7) = 50;
		CHECK(*(volatile uint8_t*)(copied + 6 * PAGE + 7) == 99);
	}

	// the entry and its mapping outlive the range
	mach_vm_deallocate(mach_task_self(), ring, 9 * PAGE);
	mach_vm_address_t again = map_entry(entry, 9 * PAGE, FALSE, VM_PROT_READ);
	CHECK(again != 0 && *(volatile uint8_t*)(again + 6 * PAGE + 7) == 50);
	mach_port_deallocate(mach_task_self(), entry);
	CHECK(*(volatile uint8_t*)(mapped + 6 * PAGE + 7) == 50);
}

// Parts with different rights: all of them count for a shared entry
static void test_different_rights(void) {
	mach_vm_address_t range = numbered_pages(4);
	memory_object_size_t size = 4 * PAGE;
	mach_port_t entry;
	CHECK(mprotect((void*)(range + 3 * PAGE), PAGE, PROT_READ) == 0);
	CHECK(make_entry(range, &size, MAP_MEM_VM_SHARE | RW, &entry) == KERN_PROTECTION_FAILURE);

	CHECK(make_entry(range, &size, MAP_MEM_VM_SHARE | VM_PROT_IS_MASK | RW, &entry) == KERN_SUCCESS);
	CHECK(size == 4 * PAGE);
	CHECK(map_entry(entry, 4 * PAGE, FALSE, RW) == 0);
	mach_vm_address_t mapped = map_entry(entry, 4 * PAGE, FALSE, VM_PROT_READ);
	CHECK(mapped != 0);
	if (mapped) {
		*(volatile uint8_t*)(range + PAGE) = 77;
		CHECK(*(volatile uint8_t*)(mapped + PAGE) == 77);
		CHECK(*(volatile uint8_t*)(mapped + 3 * PAGE) == 4);
	}
	// the range keeps its own rights
	CHECK((rights_at(range) & RW) == RW);
	CHECK((rights_at(range + 3 * PAGE) & RW) == VM_PROT_READ);

	CHECK(mprotect((void*)(range + 3 * PAGE), PAGE, PROT_NONE) == 0);
	size = 4 * PAGE;
	CHECK(make_entry(range, &size, MAP_MEM_VM_SHARE | VM_PROT_IS_MASK | RW, &entry) == KERN_PROTECTION_FAILURE);
	CHECK(mach_vm_deallocate(mach_task_self(), range + 2 * PAGE, PAGE) == KERN_SUCCESS);
	size = 4 * PAGE;
	CHECK(make_entry(range, &size, MAP_MEM_VM_SHARE | VM_PROT_IS_MASK | RW, &entry) != KERN_SUCCESS);
}

// Without MAP_MEM_VM_SHARE the entry ends with the first part
static void test_first_mapping_only(void) {
	mach_vm_address_t range = numbered_pages(4);
	memory_object_size_t size = 4 * PAGE;
	mach_port_t entry;
	CHECK(mprotect((void*)(range + 3 * PAGE), PAGE, PROT_READ) == 0);
	CHECK(make_entry(range, &size, RW, &entry) == KERN_SUCCESS);
	CHECK(size == 3 * PAGE);
	mach_vm_address_t mapped = map_entry(entry, 3 * PAGE, FALSE, RW);
	CHECK(mapped != 0);
	if (mapped) {
		*(volatile uint8_t*)(range + 2 * PAGE) = 66;
		CHECK(*(volatile uint8_t*)(mapped + 2 * PAGE) == 66);
	}
	CHECK(*(volatile uint8_t*)(range + 3 * PAGE) == 4);
}

// A copy covers every part, and later writes don't change it
static void test_copy_entry(void) {
	mach_vm_address_t ring = mirrored_ring();
	memory_object_size_t size = 9 * PAGE;
	mach_port_t entry;
	CHECK(make_entry(ring, &size, MAP_MEM_VM_COPY | VM_PROT_READ, &entry) == KERN_SUCCESS);
	CHECK(size == 9 * PAGE);
	*(volatile uint8_t*)(ring + 2 * PAGE) = 55;
	mach_vm_address_t mapped = map_entry(entry, 9 * PAGE, FALSE, VM_PROT_READ);
	CHECK(mapped != 0);
	if (mapped) {
		for (unsigned i = 0; i < 9; ++i)
			CHECK(*(volatile uint8_t*)(mapped + i * PAGE) == (i < 5 ? i : i - 4) + 1);
	}
}

int main(void) {
	test_mirrored_ring();
	test_different_rights();
	test_first_mapping_only();
	test_copy_entry();
	if (failures)
		return 1;
	printf("PASS\n");
	return 0;
}
