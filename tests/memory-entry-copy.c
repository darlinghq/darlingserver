// Copyright (C) 2026 Lubos Dolezel
// Guest program for tests/memory-entry-copy.sh: mach_vm_map() of a memory entry with copy = TRUE gives private memory
// with the entry's contents as of the call, and an entry made with MAP_MEM_VM_COPY has the contents the task's memory
// had then, for one page as well as for sizes that Darling shares between the copies.
// Passes on macOS 27.3 (arm64), 26.7.3 (x86_64) and 10.14.4 (x86_64 and i386). test_entries_for_vm_copies() was only
// run on 27.3.
// Usage: memory-entry-copy [shared | hold <seconds>]
//   shared: check that Darling backs large copies of the same memory with one memory object, and an entry for a part of
//           an entry with a copy, which macOS does not make (not part of the contract)
//   hold: keep large copies in three tasks for a while, with the entry gone; for looking at the memory from outside
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { printf("FAIL: line %d, size 0x%zx: %s\n", __LINE__, g_size, #expr); exit(1); } } while (0)
#define KR(expr) do { kern_return_t kr_ = (expr); if (kr_ != KERN_SUCCESS) { printf("FAIL: line %d, size 0x%zx: %s: %d\n", __LINE__, g_size, #expr, kr_); exit(1); } } while (0)

static size_t g_size, g_page;

static uint8_t byte_at(size_t i, unsigned seed)
{
	return (uint8_t)(i * 7 + (i >> 12) * 13 + seed);
}

static void fill(volatile uint8_t* p, size_t size, unsigned seed)
{
	for (size_t i = 0; i < size; i++)
		p[i] = byte_at(i, seed);
}

// whether p[0..size) is what fill() put at `offset`
static int holds(const volatile uint8_t* p, size_t size, size_t offset, unsigned seed)
{
	for (size_t i = 0; i < size; i++)
		if (p[i] != byte_at(offset + i, seed))
			return 0;
	return 1;
}

static uint8_t* allocate(size_t size)
{
	mach_vm_address_t address = 0;
	KR(mach_vm_allocate(mach_task_self(), &address, size, VM_FLAGS_ANYWHERE));
	return (uint8_t*)(uintptr_t)address;
}

static mach_port_t entry_for(void* p, size_t size)
{
	memory_object_size_t entry_size = size;
	mach_port_t entry = MACH_PORT_NULL;
	KR(mach_make_memory_entry_64(mach_task_self(), &entry_size, (uintptr_t)p, VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL));
	CHECK(entry_size == size);
	return entry;
}

static uint8_t* map_entry(mach_port_t entry, size_t offset, size_t size, boolean_t copy, vm_prot_t protection)
{
	mach_vm_address_t address = 0;
	KR(mach_vm_map(mach_task_self(), &address, size, 0, VM_FLAGS_ANYWHERE, entry, offset, copy, protection, VM_PROT_ALL & ~VM_PROT_EXECUTE, copy ? VM_INHERIT_COPY : VM_INHERIT_NONE));
	return (uint8_t*)(uintptr_t)address;
}

static uint8_t* copy_of(mach_port_t entry)
{
	return map_entry(entry, 0, g_size, TRUE, VM_PROT_READ | VM_PROT_WRITE);
}

static void unmap(void* p, size_t size)
{
	KR(mach_vm_deallocate(mach_task_self(), (uintptr_t)p, size));
}

// a write to the entry's memory between two copies: seen by the later one only
static void test_writes_to_the_entry(uint8_t* source, mach_port_t entry)
{
	uint8_t* shared = map_entry(entry, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	fill(source, g_size, 1);
	uint8_t* first = copy_of(entry);
	uint8_t* second = copy_of(entry);
	uint8_t* untouched = copy_of(entry);
	source[g_size - 1] ^= 0xff; // through the task's memory
	uint8_t* third = copy_of(entry);
	shared[0] ^= 0xff; // and through a mapping of the entry
	uint8_t* fourth = copy_of(entry);
	CHECK(holds(first, g_size, 0, 1) && holds(second, g_size, 0, 1) && holds(untouched, g_size, 0, 1));
	CHECK(holds(third, g_size - 1, 0, 1) && third[g_size - 1] == source[g_size - 1]);
	CHECK(fourth[0] == source[0] && holds(fourth + 1, g_size - 2, 1, 1) && fourth[g_size - 1] == source[g_size - 1]);
	// the contents of the first copies again
	fill(source, g_size, 1);
	uint8_t* fifth = copy_of(entry);
	CHECK(holds(fifth, g_size, 0, 1));
	CHECK(third[g_size - 1] != byte_at(g_size - 1, 1) && fourth[0] != byte_at(0, 1));
	uint8_t* all[] = { shared, first, second, untouched, third, fourth, fifth };
	for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
		unmap(all[i], g_size);
}

// a write to a copy: seen by nobody else
static void test_writes_to_a_copy(uint8_t* source, mach_port_t entry)
{
	fill(source, g_size, 2);
	uint8_t* first = copy_of(entry);
	uint8_t* second = copy_of(entry);
	uint8_t* third = copy_of(entry);
	fill(second, g_size, 3);
	third[g_size / 2] ^= 0xff;
	uint8_t* fourth = copy_of(entry);
	CHECK(holds(source, g_size, 0, 2) && holds(first, g_size, 0, 2) && holds(fourth, g_size, 0, 2));
	CHECK(holds(second, g_size, 0, 3));
	CHECK(third[g_size / 2] == (uint8_t)~byte_at(g_size / 2, 2) && holds(third, g_size / 2, 0, 2));
	unmap(first, g_size); unmap(second, g_size); unmap(third, g_size); unmap(fourth, g_size);
}

// ranges inside of the entry, inside and outside of what was copied before
static void test_partial_ranges(uint8_t* source, mach_port_t entry)
{
	if (g_size < 8 * g_page)
		return;
	const size_t third = g_size / 3 / g_page * g_page;
	const struct { size_t offset, size; } ranges[] = {
		{ 0, g_size }, { 0, g_size }, { g_page, g_size - g_page }, { g_page, g_size - 3 * g_page }, { third, third }, { third, third },
		{ 2 * third, third }, { third, third }, { 0, 2 * third }, { 3 * g_page, g_size - 4 * g_page - 5 }, { 0, g_size },
	};
	fill(source, g_size, 4);
	for (size_t i = 0; i < sizeof(ranges) / sizeof(ranges[0]); i++) {
		uint8_t* p = map_entry(entry, ranges[i].offset, ranges[i].size, TRUE, VM_PROT_READ | VM_PROT_WRITE);
		CHECK(holds(p, ranges[i].size, ranges[i].offset, 4));
		fill(p, ranges[i].size, 5);
		unmap(p, ranges[i].size);
	}
	// an entry for a part of the memory
	mach_port_t part = entry_for(source + 2 * g_page, g_size - 4 * g_page);
	for (int i = 0; i < 3; i++) {
		source[3 * g_page + i] ^= 0xff;
		uint8_t* p = map_entry(part, g_page, g_size - 5 * g_page, TRUE, VM_PROT_READ);
		CHECK(memcmp(p, source + 3 * g_page, g_size - 5 * g_page) == 0);
		unmap(p, g_size - 5 * g_page);
	}
	KR(mach_port_deallocate(mach_task_self(), part));
}

struct message {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_ool_descriptor_t memory;
	mach_msg_trailer_t trailer;
};

// a copy is ordinary memory: parts can be unmapped, replaced and protected, and it can be passed on
static void ordinary_memory(uint8_t* source, mach_port_t entry)
{
	const mach_port_t task = mach_task_self();
	unmap(copy_of(entry), g_size);

	uint8_t* p = map_entry(entry, 0, g_size, TRUE, VM_PROT_READ);
	mach_vm_address_t region = (uintptr_t)p;
	mach_vm_size_t region_size = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	KR(mach_vm_region(task, &region, &region_size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object));
	CHECK(region == (uintptr_t)p && info.protection == VM_PROT_READ && !info.shared);

	KR(mach_vm_protect(task, (uintptr_t)p, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE));
	p[1] ^= 0xff;
	KR(mach_vm_protect(task, (uintptr_t)p, g_size, FALSE, VM_PROT_NONE));
	KR(mach_vm_protect(task, (uintptr_t)p, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE));
	CHECK(p[1] == (uint8_t)~byte_at(1, 6) && holds(p + 2, g_size - 2, 2, 6) && source[1] == byte_at(1, 6));

	// an entry made for the copy shares it
	mach_port_t again = entry_for(p, g_size);
	uint8_t* shared = map_entry(again, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	shared[2] ^= 0xff;
	p[3] ^= 0xff;
	CHECK(p[2] == shared[2] && p[3] == shared[3] && source[2] == byte_at(2, 6) && source[3] == byte_at(3, 6));
	KR(mach_port_deallocate(task, again));
	unmap(shared, g_size);
	unmap(p, g_size);

	// sent in a message, and written afterwards
	p = copy_of(entry);
	mach_port_t port = MACH_PORT_NULL;
	KR(mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port));
	struct message m = { .header = { .msgh_bits = MACH_MSGH_BITS_SET(MACH_MSG_TYPE_MAKE_SEND, 0, 0, MACH_MSGH_BITS_COMPLEX),
	                                 .msgh_size = offsetof(struct message, trailer), .msgh_remote_port = port },
	                     .body = { 1 },
	                     .memory = { .address = p, .size = (mach_msg_size_t)g_size, .copy = MACH_MSG_VIRTUAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR } };
	KR(mach_msg(&m.header, MACH_SEND_MSG, m.header.msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL));
	p[5] ^= 0xff;
	memset(&m, 0, sizeof(m));
	KR(mach_msg(&m.header, MACH_RCV_MSG, 0, sizeof(m), port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL));
	CHECK(m.memory.size == g_size && holds(m.memory.address, g_size, 0, 6));
	unmap(m.memory.address, g_size);
	KR(mach_port_mod_refs(task, port, MACH_PORT_RIGHT_RECEIVE, -1));

	// overwritten in place, and unmapped in part
	if (g_size >= 8 * g_page) {
		uint8_t* q = copy_of(entry);
		KR(mach_vm_copy(task, (uintptr_t)source, g_page, (uintptr_t)q + 2 * g_page));
		CHECK(holds(q + 2 * g_page, g_page, 0, 6) && holds(q + 3 * g_page, g_page, 3 * g_page, 6));
		unmap(q + g_page, 3 * g_page);
		CHECK(holds(q, g_page, 0, 6) && holds(q + 4 * g_page, g_size - 4 * g_page, 4 * g_page, 6));
		mach_vm_address_t hole = (uintptr_t)q + g_page;
		KR(mach_vm_allocate(task, &hole, g_page, VM_FLAGS_FIXED));
		CHECK(q[g_page] == 0 && q[2 * g_page - 1] == 0);
		q[4 * g_page] ^= 0xff;
		CHECK(source[4 * g_page] == byte_at(4 * g_page, 6));
		unmap(q, 2 * g_page);
		unmap(q + 4 * g_page, g_size - 4 * g_page);
	}
	unmap(p, g_size);
}

// an entry with a copy of the memory at p
static mach_port_t copy_entry_for(void* p, size_t size)
{
	memory_object_size_t entry_size = size;
	mach_port_t entry = MACH_PORT_NULL;
	KR(mach_make_memory_entry_64(mach_task_self(), &entry_size, (uintptr_t)p, MAP_MEM_VM_COPY | VM_PROT_IS_MASK | VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL));
	CHECK(entry_size == size);
	return entry;
}

static void protect(void* p, vm_prot_t protection)
{
	KR(mach_vm_protect(mach_task_self(), (uintptr_t)p, g_size, FALSE, protection));
}

// the third of three entries with copies of the source, which holds what fill() puts there
static mach_port_t third_copy_entry(uint8_t* source)
{
	protect(source, VM_PROT_READ);
	KR(mach_port_deallocate(mach_task_self(), copy_entry_for(source, g_size)));
	KR(mach_port_deallocate(mach_task_self(), copy_entry_for(source, g_size)));
	mach_port_t entry = copy_entry_for(source, g_size);
	protect(source, VM_PROT_READ | VM_PROT_WRITE);
	return entry;
}

// An entry with a copy of memory the task can only read can be written, as it is private (observed on macOS).
static void test_quirk_copy_entry_rights(uint8_t* source, mach_port_t unused)
{
	(void)unused;
	const mach_port_t task = mach_task_self();
	fill(source, g_size, 60);
	protect(source, VM_PROT_READ);
	for (int i = 0; i < 4; i++) {
		memory_object_size_t size = g_size;
		mach_port_t entry = MACH_PORT_NULL;
		KR(mach_make_memory_entry_64(task, &size, (uintptr_t)source, MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE | (i % 2 ? VM_PROT_IS_MASK : 0), &entry, MACH_PORT_NULL));
		uint8_t* before = copy_of(entry);
		// written through one mapping, seen through the other
		uint8_t* first = map_entry(entry, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
		uint8_t* second = map_entry(entry, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
		first[1] = 0xaa;
		second[2] = 0xbb;
		CHECK(first[2] == 0xbb && second[1] == 0xaa);
		uint8_t* after = copy_of(entry);
		CHECK(after[1] == 0xaa && after[2] == 0xbb);
		CHECK(holds(before, g_size, 0, 60) && holds(source, g_size, 0, 60));
		KR(mach_port_deallocate(task, entry));
		unmap(before, g_size); unmap(first, g_size); unmap(second, g_size); unmap(after, g_size);
	}
	// an entry that only grants reading
	memory_object_size_t readable_size = g_size;
	mach_port_t readable = MACH_PORT_NULL;
	KR(mach_make_memory_entry_64(task, &readable_size, (uintptr_t)source, MAP_MEM_VM_COPY | VM_PROT_READ, &readable, MACH_PORT_NULL));
	mach_vm_address_t address = 0;
	CHECK(mach_vm_map(task, &address, g_size, 0, VM_FLAGS_ANYWHERE, readable, 0, FALSE, VM_PROT_READ, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) == KERN_INVALID_RIGHT);
	KR(mach_vm_map(task, &address, g_size, 0, VM_FLAGS_ANYWHERE, readable, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE));
	CHECK(holds((uint8_t*)(uintptr_t)address, g_size, 0, 60));
	CHECK(mach_vm_protect(task, address, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS);
	unmap((void*)(uintptr_t)address, g_size);
	KR(mach_port_deallocate(task, readable));
	// memory that can't be read
	protect(source, VM_PROT_NONE);
	mach_port_t entry = MACH_PORT_NULL;
	memory_object_size_t size = g_size;
	CHECK(mach_make_memory_entry_64(task, &size, (uintptr_t)source, MAP_MEM_VM_COPY | VM_PROT_IS_MASK | VM_PROT_READ, &entry, MACH_PORT_NULL) == KERN_PROTECTION_FAILURE);
	size = g_size;
	CHECK(mach_make_memory_entry_64(task, &size, (uintptr_t)source, VM_PROT_IS_MASK | VM_PROT_READ, &entry, MACH_PORT_NULL) == KERN_PROTECTION_FAILURE);
}

// mach_vm_copy() of a copy of an entry, into memory of the same task
static void vm_copies(mach_port_t entry, unsigned seed)
{
	const mach_port_t task = mach_task_self();
	uint8_t* p = copy_of(entry);
	uint8_t* q = allocate(g_size + 2 * g_page);
	memset(q, 0x77, g_size + 2 * g_page);
	KR(mach_vm_copy(task, (uintptr_t)p, g_size, (uintptr_t)q + g_page));
	CHECK(holds(q + g_page, g_size, 0, seed) && q[g_page - 1] == 0x77 && q[g_page + g_size] == 0x77);
	// neither side sees what the other writes
	q[g_page] ^= 0xff;
	p[1] ^= 0xff;
	CHECK(p[0] == byte_at(0, seed) && q[g_page + 1] == byte_at(1, seed));
	// a source that was written
	KR(mach_vm_copy(task, (uintptr_t)p, g_size, (uintptr_t)q + g_page));
	CHECK(q[g_page] == byte_at(0, seed) && q[g_page + 1] == p[1] && holds(q + g_page + 2, g_size - 2, 2, seed));
	unmap(p, g_size);
	CHECK(holds(q + g_page + 2, g_size - 2, 2, seed));

	p = copy_of(entry);
	// a part, and addresses that are not at a page
	if (g_size > 4 * g_page) {
		memset(q, 0x77, g_size + 2 * g_page);
		KR(mach_vm_copy(task, (uintptr_t)p + 2 * g_page, g_size - 3 * g_page, (uintptr_t)q));
		CHECK(holds(q, g_size - 3 * g_page, 2 * g_page, seed) && q[g_size - 3 * g_page] == 0x77);
	}
	memset(q, 0x77, g_size + 2 * g_page);
	KR(mach_vm_copy(task, (uintptr_t)p + 5, g_size - 9, (uintptr_t)q + 3));
	CHECK(holds(q + 3, g_size - 9, 5, seed) && q[2] == 0x77 && q[g_size - 6] == 0x77);
	// a destination that can't be written stays as it is
	KR(mach_vm_protect(task, (uintptr_t)q, g_size + 2 * g_page, FALSE, VM_PROT_READ));
	CHECK(mach_vm_copy(task, (uintptr_t)p, g_size, (uintptr_t)q) != KERN_SUCCESS);
	CHECK(q[2] == 0x77 && q[3] == byte_at(5, seed));
	unmap(q, g_size + 2 * g_page);
	// shared memory: the other mapping sees the new contents
	q = allocate(g_size);
	mach_port_t shared_entry = entry_for(q, g_size);
	uint8_t* s = map_entry(shared_entry, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	KR(mach_vm_copy(task, (uintptr_t)p, g_size, (uintptr_t)s));
	CHECK(holds(q, g_size, 0, seed));
	s[0] ^= 0xff;
	CHECK(q[0] == s[0] && p[0] == byte_at(0, seed));
	KR(mach_port_deallocate(task, shared_entry));
	unmap(s, g_size); unmap(q, g_size); unmap(p, g_size);
}

struct inherited { uint8_t* memory; int expected; };

static void check_inherited(void* context)
{
	struct inherited* in = context;
	mach_vm_address_t region = (uintptr_t)in->memory;
	mach_vm_size_t size = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	kern_return_t kr = mach_vm_region(mach_task_self(), &region, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
	int mapped = kr == KERN_SUCCESS && region <= (uintptr_t)in->memory;
	CHECK(mapped == (in->expected != VM_INHERIT_NONE));
	if (mapped)
		in->memory[0] = 0x5a;
}

// the destination of mach_vm_copy() keeps its inheritance
static void vm_copy_inheritance(mach_port_t entry, unsigned seed)
{
	const vm_inherit_t kinds[] = { VM_INHERIT_COPY, VM_INHERIT_NONE, VM_INHERIT_SHARE };
	for (int i = 0; i < 3; i++) {
		uint8_t* p = copy_of(entry);
		struct inherited in = { allocate(g_size), kinds[i] };
		// Darling refuses the last two kinds (KERN_NOT_SUPPORTED)
		if (mach_vm_inherit(mach_task_self(), (uintptr_t)in.memory, g_size, kinds[i]) == KERN_SUCCESS) {
			KR(mach_vm_copy(mach_task_self(), (uintptr_t)p, g_size, (uintptr_t)in.memory));
			fflush(stdout);
			pid_t child = fork();
			if (child == 0) {
				check_inherited(&in);
				fflush(stdout);
				_exit(0);
			}
			int status = -1;
			CHECK(waitpid(child, &status, 0) == child && status == 0);
			CHECK(in.memory[0] == (kinds[i] == VM_INHERIT_SHARE ? 0x5a : byte_at(0, seed)) && holds(in.memory + 1, g_size - 1, 1, seed));
		}
		unmap(in.memory, g_size);
		unmap(p, g_size);
	}
}

// source and destination overlap: the result is the source as it was
static void vm_copy_overlap(mach_port_t entry, unsigned seed)
{
	if (g_size < 8 * g_page)
		return;
	const size_t length = g_size - 2 * g_page;
	uint8_t* p = copy_of(entry);
	KR(mach_vm_copy(mach_task_self(), (uintptr_t)p, length, (uintptr_t)p + 2 * g_page));
	CHECK(holds(p, 2 * g_page, 0, seed) && holds(p + 2 * g_page, length, 0, seed));
	unmap(p, g_size);
	p = copy_of(entry);
	KR(mach_vm_copy(mach_task_self(), (uintptr_t)p + 2 * g_page, length, (uintptr_t)p));
	CHECK(holds(p, length, 2 * g_page, seed) && holds(p + length, 2 * g_page, length, seed));
	unmap(p, g_size);
}

// what others use of the entry's contents does not change when a copy is shared through an entry of its own
static void entry_for_a_copy(mach_port_t entry, unsigned seed)
{
	uint8_t* p = copy_of(entry);
	uint8_t* other = copy_of(entry);
	mach_port_t own = entry_for(p, g_size);
	uint8_t* s = map_entry(own, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	fill(s, g_size, seed + 1);
	CHECK(holds(p, g_size, 0, seed + 1) && holds(other, g_size, 0, seed));
	uint8_t* later = copy_of(entry);
	CHECK(holds(later, g_size, 0, seed));
	KR(mach_port_deallocate(mach_task_self(), own));
	unmap(p, g_size); unmap(other, g_size); unmap(s, g_size); unmap(later, g_size);
}

static void test_vm_copy(uint8_t* source, mach_port_t entry)
{
	fill(source, g_size, 70);
	vm_copies(entry, 70);
	vm_copy_inheritance(entry, 70);
	vm_copy_overlap(entry, 70);
	entry_for_a_copy(entry, 70);
	mach_port_t copied = third_copy_entry(source);
	vm_copies(copied, 70);
	vm_copy_inheritance(copied, 70);
	vm_copy_overlap(copied, 70);
	entry_for_a_copy(copied, 70);
	KR(mach_port_deallocate(mach_task_self(), copied));
}

// entries with copies of the same memory, one after another
static void test_entries_with_copies(uint8_t* source, mach_port_t unused)
{
	(void)unused;
	enum { count = 10 };
	mach_port_t entries[count];
	uint8_t* copies[count];
	for (int i = 0; i < count; i++) {
		// the same contents for some of them, then changed once, then changed each time
		const unsigned seed = i < 4 ? 20 : i < 7 ? 21 : 22 + i;
		protect(source, VM_PROT_READ | VM_PROT_WRITE);
		if (i == 5)
			source[g_size - 1] ^= 0xff;
		else
			fill(source, g_size, seed);
		protect(source, VM_PROT_READ);
		entries[i] = copy_entry_for(source, g_size);
		copies[i] = map_entry(entries[i], 0, g_size, TRUE, VM_PROT_READ | VM_PROT_WRITE);
		CHECK(memcmp(copies[i], source, g_size) == 0);
		if (i % 2)
			fill(copies[i], g_size, 40 + i);
	}
	// the memory changed and went away: the entries and the copies keep what they had
	protect(source, VM_PROT_READ | VM_PROT_WRITE);
	fill(source, g_size, 50);
	for (int i = 0; i < count; i++) {
		const unsigned seed = i < 4 ? 20 : i < 7 ? 21 : 22 + i;
		const size_t same = i == 5 ? g_size - 1 : g_size;
		CHECK(holds(copies[i], i % 2 ? g_size : same, 0, i % 2 ? 40 + i : seed));
		uint8_t* again = map_entry(entries[i], 0, g_size, TRUE, VM_PROT_READ | VM_PROT_WRITE);
		CHECK(holds(again, same, 0, seed) && (i != 5 || again[same] == (uint8_t)~byte_at(same, seed)));
		uint8_t* readable = map_entry(entries[i], 0, g_size, FALSE, VM_PROT_READ);
		again[0] ^= 0xff;
		CHECK(holds(readable, same, 0, seed));
		if (g_size >= 8 * g_page) {
			uint8_t* part = map_entry(entries[i], 3 * g_page, g_size - 5 * g_page - 7, TRUE, VM_PROT_READ | VM_PROT_WRITE);
			CHECK(holds(part, g_size - 5 * g_page - 7, 3 * g_page, seed));
			part[0] ^= 0xff;
			CHECK(holds(readable, same, 0, seed));
			unmap(part, g_size - 5 * g_page - 7);
			// an entry with a copy of a part of the memory
			mach_port_t partial = copy_entry_for(readable + g_page, g_size - 2 * g_page);
			part = map_entry(partial, g_page, g_size - 3 * g_page, TRUE, VM_PROT_READ);
			CHECK(holds(part, g_size - 3 * g_page, 2 * g_page, seed));
			unmap(part, g_size - 3 * g_page);
			KR(mach_port_deallocate(mach_task_self(), partial));
		}
		unmap(readable, g_size);
		unmap(again, g_size);
		unmap(copies[i], g_size);
	}
	for (int i = 0; i < count; i++)
		KR(mach_port_deallocate(mach_task_self(), entries[i]));
}

static uint8_t* vm_copied(const void* source)
{
	uint8_t* p = allocate(g_size);
	KR(mach_vm_copy(mach_task_self(), (uintptr_t)source, g_size, (uintptr_t)p));
	return p;
}

static uint8_t* copy_through_new_entry(uint8_t* source);

// a copy through a new entry for p has these contents now
static void check_served(uint8_t* p, unsigned seed)
{
	uint8_t* copy = copy_through_new_entry(p);
	CHECK(holds(copy, g_size, 0, seed));
	unmap(copy, g_size);
}

// serves copies of the source made with mach_vm_copy(), so that Darling knows it as a range that is copied often
static void serve_copies(uint8_t* source, unsigned seed)
{
	for (int i = 0; i < 3; i++) {
		uint8_t* p = vm_copied(source);
		check_served(p, seed);
		unmap(p, g_size);
	}
}

// Entries for memory that was itself copied with mach_vm_copy(): each has the contents of the memory it was made for,
// whatever happened to the memory that was copied, or to the copy.
static void test_entries_for_vm_copies(uint8_t* source, mach_port_t unused)
{
	(void)unused;
	const mach_port_t task = mach_task_self();
	fill(source, g_size, 100);
	serve_copies(source, 100);

	uint8_t* p = vm_copied(source);
	uint8_t* written = vm_copied(source);
	uint8_t* chained = vm_copied(p);
	fill(written, g_size, 101); // the copy changes
	check_served(written, 101);
	check_served(written, 101);
	check_served(p, 100);
	written[g_size - 1] ^= 0xff; // in the last byte only
	uint8_t* copy = copy_through_new_entry(written);
	CHECK(memcmp(copy, written, g_size) == 0);
	unmap(copy, g_size);
	source[g_size - 1] ^= 0xff; // the source changes
	check_served(p, 100);
	check_served(chained, 100);
	fill(source, g_size, 102);
	check_served(p, 100);
	check_served(chained, 100);
	check_served(source, 102);
	serve_copies(source, 102);
	fill(p, g_size, 103); // the middle of the chain changes
	check_served(chained, 100);
	check_served(p, 103);

	if (g_size >= 8 * g_page) { // an entry for memory that is a copy in part only
		const size_t shift = 2 * g_page;
		uint8_t* both = allocate(2 * g_size);
		fill(both, 2 * g_size, 104);
		KR(mach_vm_copy(task, (uintptr_t)source, g_size, (uintptr_t)both + shift));
		for (int i = 0; i < 3; i++) {
			copy = copy_through_new_entry(both);
			CHECK(holds(copy, shift, 0, 104) && holds(copy + shift, g_size - shift, 0, 102));
			unmap(copy, g_size);
			copy = copy_through_new_entry(both + g_size);
			CHECK(holds(copy, shift, g_size - shift, 102) && holds(copy + shift, g_size - shift, g_size + shift, 104));
			unmap(copy, g_size);
		}
		// another copy over a part of the first one
		KR(mach_vm_copy(task, (uintptr_t)p, g_size, (uintptr_t)both + 2 * shift));
		copy = copy_through_new_entry(both + shift);
		CHECK(holds(copy, shift, 0, 102) && holds(copy + shift, g_size - shift, 0, 103));
		unmap(copy, g_size);
		unmap(both, 2 * g_size);
	}

	// the source is gone, then something else is there
	uint8_t* old = vm_copied(source);
	uint8_t* later = vm_copied(source);
	KR(mach_vm_deallocate(task, (uintptr_t)source, g_size));
	check_served(old, 102);
	mach_vm_address_t address = (uintptr_t)source;
	KR(mach_vm_allocate(task, &address, g_size, VM_FLAGS_FIXED));
	fill(source, g_size, 105);
	check_served(later, 102);
	check_served(source, 105);
	// and the same for a copy
	KR(mach_vm_deallocate(task, (uintptr_t)old, g_size));
	address = (uintptr_t)old;
	KR(mach_vm_allocate(task, &address, g_size, VM_FLAGS_FIXED));
	CHECK(old[0] == 0 && old[g_size - 1] == 0);
	fill(old, g_size, 106);
	check_served(old, 106);
	unmap(old, g_size); unmap(later, g_size); unmap(p, g_size); unmap(written, g_size); unmap(chained, g_size);
}

static void test_ordinary_memory(uint8_t* source, mach_port_t entry)
{
	fill(source, g_size, 6);
	ordinary_memory(source, entry);
	mach_port_t copied = third_copy_entry(source);
	ordinary_memory(source, copied);
	KR(mach_port_deallocate(mach_task_self(), copied));
}

struct pair { uint8_t* copy; int ready[2], go[2]; };

static void fork_child(void* context)
{
	struct pair* pair = context;
	char c = 0;
	// so that the read ends if the parent fails
	close(pair->go[1]);
	pair->copy[0] = 0x11;
	CHECK(write(pair->ready[1], &c, 1) == 1 && read(pair->go[0], &c, 1) == 1);
	CHECK(pair->copy[0] == 0x11 && pair->copy[g_size - 1] == byte_at(g_size - 1, 7));
}

// a copy is copied by fork(): neither side sees what the other writes
static void copy_and_fork(mach_port_t entry)
{
	struct pair pair;
	unmap(copy_of(entry), g_size);
	pair.copy = copy_of(entry);
	CHECK(pipe(pair.ready) == 0 && pipe(pair.go) == 0);
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		fork_child(&pair);
		_exit(0);
	}
	char c;
	int status = -1;
	CHECK(read(pair.ready[0], &c, 1) == 1);
	CHECK(pair.copy[0] == byte_at(0, 7));
	pair.copy[g_size - 1] ^= 0xff;
	CHECK(write(pair.go[1], &c, 1) == 1 && waitpid(child, &status, 0) == child && status == 0);
	for (int i = 0; i < 2; i++) {
		close(pair.ready[i]);
		close(pair.go[i]);
	}
	unmap(pair.copy, g_size);
}

struct port_message {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
	mach_msg_trailer_t trailer;
};

// sends a right to `port` with the disposition `type` to `to`
static void send_port(mach_port_t to, mach_msg_type_name_t to_type, mach_port_t port, mach_msg_type_name_t type)
{
	struct port_message m = { .header = { .msgh_bits = MACH_MSGH_BITS_SET(to_type, 0, 0, MACH_MSGH_BITS_COMPLEX),
	                                      .msgh_size = offsetof(struct port_message, trailer), .msgh_remote_port = to },
	                          .body = { 1 },
	                          .port = { .name = port, .disposition = type, .type = MACH_MSG_PORT_DESCRIPTOR } };
	KR(mach_msg(&m.header, MACH_SEND_MSG, m.header.msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL));
}

static mach_port_t receive_port(mach_port_t from)
{
	struct port_message m;
	KR(mach_msg(&m.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(m), from, 20000, MACH_PORT_NULL));
	return m.port.name;
}

static mach_port_t receive_right(void)
{
	mach_port_t port = MACH_PORT_NULL;
	KR(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port));
	return port;
}

static void test_fork(uint8_t* source, mach_port_t entry)
{
	fill(source, g_size, 7);
	copy_and_fork(entry);
	mach_port_t copied = third_copy_entry(source);
	copy_and_fork(copied);
	KR(mach_port_deallocate(mach_task_self(), copied));
}

// The child of a fork has the parent's bootstrap port. It asks for the entry there.
static void other_task(void* context)
{
	mach_port_t parent = MACH_PORT_NULL, reply = receive_right();
	KR(task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &parent));
	send_port(parent, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_t entry = receive_port(reply);
	uint8_t* p = copy_of(entry);
	CHECK(holds(p, g_size, 0, 8));
	fill(p, g_size, 9);
	if (context)
		raise(SIGKILL);
}

// Copies in other tasks, one of which dies with its copy mapped. The task's own memory is not the entry's any more after
// a fork on macOS, so the entry is written through a mapping of it.
static void test_other_tasks(uint8_t* memory, mach_port_t entry)
{
	(void)memory;
	uint8_t* source = map_entry(entry, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	mach_port_t saved = MACH_PORT_NULL, requests = receive_right();
	int kill_it = 1;
	fill(source, g_size, 8);
	KR(task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &saved));
	KR(mach_port_insert_right(mach_task_self(), requests, requests, MACH_MSG_TYPE_MAKE_SEND));
	KR(task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, requests));
	uint8_t* memory_copied = allocate(g_size);
	fill(memory_copied, g_size, 8);
	mach_port_t copied = third_copy_entry(memory_copied);
	pid_t children[3];
	fflush(stdout);
	for (int i = 0; i < 3; i++) {
		if ((children[i] = fork()) == 0) {
			other_task(i == 1 ? &kill_it : NULL);
			fflush(stdout);
			_exit(0);
		}
	}
	KR(task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, saved));
	for (int i = 0; i < 3; i++)
		send_port(receive_port(requests), MACH_MSG_TYPE_MOVE_SEND, i ? entry : copied, MACH_MSG_TYPE_COPY_SEND);
	for (int i = 0; i < 3; i++) {
		int status = -1;
		CHECK(waitpid(children[i], &status, 0) == children[i]);
		CHECK(i == 1 ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL : status == 0);
	}
	KR(mach_port_mod_refs(mach_task_self(), requests, MACH_PORT_RIGHT_RECEIVE, -1));
	KR(mach_port_deallocate(mach_task_self(), copied));
	unmap(memory_copied, g_size);
	CHECK(holds(source, g_size, 0, 8));
	unmap(source, g_size);
}

static vm_region_top_info_data_t top_info(void* p)
{
	mach_vm_address_t region = (uintptr_t)p;
	mach_vm_size_t size = 0;
	vm_region_top_info_data_t info;
	mach_msg_type_number_t count = VM_REGION_TOP_INFO_COUNT;
	mach_port_t object = MACH_PORT_NULL;
	KR(mach_vm_region(mach_task_self(), &region, &size, VM_REGION_TOP_INFO, (vm_region_info_t)&info, &count, &object));
	CHECK(region == (uintptr_t)p);
	return info;
}

// a new entry with a copy of the source, and a copy of that
static uint8_t* copy_through_new_entry(uint8_t* source)
{
	mach_port_t entry = copy_entry_for(source, g_size);
	uint8_t* p = copy_of(entry);
	KR(mach_port_deallocate(mach_task_self(), entry));
	return p;
}

// the range that is served is copied to a new address each time
static void shared_vm_copies(void)
{
	uint8_t* source = allocate(g_size);
	uint8_t *served[8], *copies[8];
	fill(source, g_size, 12);
	for (int i = 0; i < 8; i++) {
		if (i == 4) { // a copy that is written, and served again, takes nothing from the others
			fill(served[0], g_size, 13);
			unmap(copy_through_new_entry(served[0]), g_size);
			unmap(copy_through_new_entry(served[0]), g_size);
		}
		served[i] = vm_copied(i == 6 ? served[5] : source); // one is a copy of a copy
		copies[i] = copy_through_new_entry(served[i]);
		CHECK(holds(copies[i], g_size, 0, 12));
		CHECK(i < 2 || top_info(copies[i]).obj_id == top_info(copies[1]).obj_id);
	}
	CHECK(top_info(copies[1]).share_mode == SM_COW);
	for (int i = 0; i < 8; i++) {
		unmap(served[i], g_size);
		unmap(copies[i], g_size);
	}
	unmap(source, g_size);
}

static void shared(void)
{
	g_size = 8 * 1024 * 1024;
	uint8_t* source = allocate(g_size);
	fill(source, g_size, 10);
	protect(source, VM_PROT_READ);
	unmap(copy_through_new_entry(source), g_size);
	uint8_t* first = copy_through_new_entry(source);
	uint8_t* second = copy_through_new_entry(source);
	CHECK(top_info(first).share_mode == SM_COW && top_info(first).obj_id == top_info(second).obj_id);
	// changed contents: another object, and again a common one after a few copies
	protect(source, VM_PROT_READ | VM_PROT_WRITE);
	source[0] ^= 0xff;
	protect(source, VM_PROT_READ);
	uint8_t* changed = copy_through_new_entry(source);
	CHECK(top_info(changed).obj_id != top_info(first).obj_id && changed[0] == source[0]);
	for (int i = 0; i < 4; i++)
		unmap(copy_through_new_entry(source), g_size);
	uint8_t* third = copy_through_new_entry(source);
	uint8_t* fourth = copy_through_new_entry(source);
	CHECK(top_info(third).share_mode == SM_COW && top_info(third).obj_id == top_info(fourth).obj_id);
	CHECK(top_info(third).obj_id != top_info(first).obj_id && third[0] == source[0]);
	// two ranges in turn: each keeps its object
	uint8_t* other = allocate(g_size);
	fill(other, g_size, 11);
	uint8_t* turns[6];
	for (int i = 0; i < 6; i++) {
		turns[i] = copy_through_new_entry(i % 2 ? other : source);
		CHECK(memcmp(turns[i], i % 2 ? other : source, g_size) == 0);
	}
	CHECK(top_info(turns[2]).obj_id == top_info(turns[4]).obj_id && top_info(turns[3]).obj_id == top_info(turns[5]).obj_id);
	CHECK(top_info(turns[4]).obj_id != top_info(turns[5]).obj_id);
	// the same contents somewhere else, and copied on with mach_vm_copy()
	uint8_t* moved = allocate(g_size);
	memcpy(moved, other, g_size);
	uint8_t* from_moved = copy_through_new_entry(moved);
	CHECK(top_info(from_moved).obj_id == top_info(turns[5]).obj_id);
	KR(mach_vm_copy(mach_task_self(), (uintptr_t)from_moved, g_size, (uintptr_t)moved));
	CHECK(top_info(moved).obj_id == top_info(from_moved).obj_id && memcmp(moved, other, g_size) == 0);
	// locked memory is not replaced
	uint8_t* locked = allocate(g_size);
	if (mlock(locked, g_page) == 0) {
		KR(mach_vm_copy(mach_task_self(), (uintptr_t)from_moved, g_size, (uintptr_t)locked));
		CHECK(top_info(locked).obj_id != top_info(from_moved).obj_id && memcmp(locked, other, g_size) == 0);
	} else {
		printf("mlock is not permitted here: not checked\n");
	}
	// an entry for a part of an entry that has the common contents: writes through either are seen by both, and by no other copy
	mach_port_t entry = copy_entry_for(source, g_size), part = MACH_PORT_NULL;
	memory_object_size_t size = g_page;
	KR(mach_make_memory_entry_64(mach_task_self(), &size, g_page, VM_PROT_READ | VM_PROT_WRITE, &part, entry));
	uint8_t* a = map_entry(part, 0, g_page, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	uint8_t* b = map_entry(entry, 0, g_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	a[0] ^= 0xff;
	b[g_page + 1] ^= 0xff;
	CHECK(b[g_page] == a[0] && a[1] == b[g_page + 1] && memcmp(third, source, g_size) == 0);
	shared_vm_copies();
	printf("PASS\n");
}

static void hold(int seconds)
{
	g_size = 8 * 1024 * 1024;
	uint8_t* source = allocate(g_size);
	fill(source, g_size, 10);
	protect(source, VM_PROT_READ);
	unmap(copy_through_new_entry(source), g_size);
	uint8_t* p = copy_through_new_entry(source);
	uint8_t* q = copy_through_new_entry(source);
	unmap(source, g_size);
	for (int i = 0; i < 2; i++)
		if (fork() == 0)
			break;
	CHECK(holds(p, g_size, 0, 10) && holds(q, g_size, 0, 10));
	printf("HOLDING\n");
	fflush(stdout);
	sleep(seconds);
	CHECK(holds(p, g_size, 0, 10) && holds(q, g_size, 0, 10));
}

int main(int argc, char** argv)
{
	g_page = vm_page_size;
	if (argc == 3 && strcmp(argv[1], "hold") == 0) {
		hold(atoi(argv[2]));
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "shared") == 0) {
		shared();
		return 0;
	}
	const size_t sizes[] = { g_page, 16 * g_page, 1024 * 1024, 8 * 1024 * 1024 };
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		g_size = sizes[i];
		void (*const tests[])(uint8_t*, mach_port_t) = {
			test_writes_to_the_entry, test_writes_to_a_copy, test_partial_ranges, test_ordinary_memory, test_fork, test_other_tasks,
			test_entries_with_copies, test_entries_for_vm_copies, test_quirk_copy_entry_rights, test_vm_copy,
		};
		// a new entry each time, as what Darling does depends on the earlier copies of the entry
		for (size_t j = 0; j < sizeof(tests) / sizeof(tests[0]); j++) {
			uint8_t* source = allocate(g_size);
			mach_port_t entry = entry_for(source, g_size);
			tests[j](source, entry);
			KR(mach_port_deallocate(mach_task_self(), entry));
			unmap(source, g_size);
		}
	}
	printf("PASS\n");
	return 0;
}
