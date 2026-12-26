// Copyright (C) 2026 Lubos Dolezel
// Guest program for tests/memory-entry-copy.sh: mach_vm_map() of a memory entry with copy = TRUE gives private memory
// with the entry's contents as of the call, for one page as well as for sizes that Darling shares between the copies.
// Passes on macOS 27.3 (arm64), 26.7.3 (x86_64) and 10.14.4 (x86_64 and i386).
// Usage: memory-entry-copy [shared | hold <seconds>]
//   shared: check that Darling backs copies of a large entry with the same memory object (not part of the contract)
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
static void test_ordinary_memory(uint8_t* source, mach_port_t entry)
{
	const mach_port_t task = mach_task_self();
	fill(source, g_size, 6);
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

struct pair { uint8_t* copy; int ready[2], go[2]; };

static void fork_child(void* context)
{
	struct pair* pair = context;
	char c = 0;
	pair->copy[0] = 0x11;
	CHECK(write(pair->ready[1], &c, 1) == 1 && read(pair->go[0], &c, 1) == 1);
	CHECK(pair->copy[0] == 0x11 && pair->copy[g_size - 1] == byte_at(g_size - 1, 7));
}

// a copy is copied by fork(): neither side sees what the other writes
static void test_fork(uint8_t* source, mach_port_t entry)
{
	struct pair pair;
	fill(source, g_size, 7);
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
		send_port(receive_port(requests), MACH_MSG_TYPE_MOVE_SEND, entry, MACH_MSG_TYPE_COPY_SEND);
	for (int i = 0; i < 3; i++) {
		int status = -1;
		CHECK(waitpid(children[i], &status, 0) == children[i]);
		CHECK(i == 1 ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL : status == 0);
	}
	KR(mach_port_mod_refs(mach_task_self(), requests, MACH_PORT_RIGHT_RECEIVE, -1));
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

static void shared(void)
{
	g_size = 8 * 1024 * 1024;
	uint8_t* source = allocate(g_size);
	fill(source, g_size, 10);
	mach_port_t entry = entry_for(source, g_size);
	unmap(copy_of(entry), g_size);
	uint8_t* first = copy_of(entry);
	uint8_t* second = copy_of(entry);
	CHECK(top_info(first).share_mode == SM_COW && top_info(first).obj_id == top_info(second).obj_id);
	// changed contents: another object, and again a common one after a few copies
	source[0] ^= 0xff;
	uint8_t* changed = copy_of(entry);
	CHECK(top_info(changed).obj_id != top_info(first).obj_id && changed[0] == source[0]);
	for (int i = 0; i < 4; i++)
		unmap(copy_of(entry), g_size);
	uint8_t* third = copy_of(entry);
	uint8_t* fourth = copy_of(entry);
	CHECK(top_info(third).share_mode == SM_COW && top_info(third).obj_id == top_info(fourth).obj_id);
	CHECK(top_info(third).obj_id != top_info(first).obj_id && third[0] == source[0]);
	printf("PASS\n");
}

static void hold(int seconds)
{
	g_size = 8 * 1024 * 1024;
	uint8_t* source = allocate(g_size);
	fill(source, g_size, 10);
	mach_port_t entry = entry_for(source, g_size);
	unmap(copy_of(entry), g_size);
	uint8_t* p = copy_of(entry);
	mach_port_deallocate(mach_task_self(), entry);
	unmap(source, g_size);
	for (int i = 0; i < 2; i++)
		if (fork() == 0)
			break;
	CHECK(holds(p, g_size, 0, 10));
	printf("HOLDING\n");
	fflush(stdout);
	sleep(seconds);
	CHECK(holds(p, g_size, 0, 10));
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
