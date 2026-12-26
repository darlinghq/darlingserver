/* Copyright (C) 2026 Lubos Dolezel */
// Guest test: the exception behaviors EXCEPTION_IDENTITY_PROTECTED and EXCEPTION_STATE_IDENTITY_PROTECTED.
// The messages (mach/mach_exc.defs of a current SDK) name the thread by its id and the task by an identity
// token instead of by control ports. Also checks which behaviors the calls that set exception ports accept.
//
// A thread writes to a read-only page; the handler makes the page writable and the write is done again.
//
//   clang exception-identity-protected.c -o exception-identity-protected
#include <mach/mach.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#undef EXCEPTION_IDENTITY_PROTECTED
#undef EXCEPTION_STATE_IDENTITY_PROTECTED
#undef MACH_EXCEPTION_BACKTRACE_PREFERRED
#define EXCEPTION_IDENTITY_PROTECTED 4
#define EXCEPTION_STATE_IDENTITY_PROTECTED 5
#define MACH_EXCEPTION_BACKTRACE_PREFERRED 0x20000000
#define CODES ((exception_behavior_t)MACH_EXCEPTION_CODES)

#define PAGE 0x4000

#if defined(__x86_64__)
#define FLAVOR x86_THREAD_STATE64
#define FLAVOR_COUNT x86_THREAD_STATE64_COUNT
#else
#define FLAVOR ARM_THREAD_STATE64
#define FLAVOR_COUNT ARM_THREAD_STATE64_COUNT
#endif

kern_return_t task_identity_token_get_task_port(mach_port_t token, task_flavor_t flavor, mach_port_t* port);

#pragma pack(push, 4)
struct request {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t task_id_token;
	NDR_record_t ndr;
	uint64_t thread_id;
	exception_type_t exception;
	mach_msg_type_number_t code_count;
	int64_t code[2];
	int flavor;
	mach_msg_type_number_t state_count;
	natural_t state[1296];
	char trailer[256];
};
struct reply {
	mach_msg_header_t header;
	NDR_record_t ndr;
	kern_return_t ret;
	int flavor;
	mach_msg_type_number_t state_count;
	natural_t state[1296];
};
#pragma pack(pop)

static int failures;
static char* page;
static mach_port_t port;
static uint64_t faulting_thread;

static void check(int ok, const char* what)
{
	printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
	failures += !ok;
}

static void* fault(void* unused)
{
	pthread_threadid_np(NULL, &faulting_thread);
	page[8] = 1;
	return unused;
}

static void test_behavior(exception_behavior_t behavior, int with_state)
{
	static struct request request;
	static struct reply reply;
	pthread_t thread;

	printf("-- behavior %#x\n", (unsigned)behavior);
	page[8] = 0;
	mprotect(page, PAGE, PROT_READ);

	kern_return_t kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, port, behavior, FLAVOR);
	check(kr == KERN_SUCCESS, "task_set_exception_ports() accepts the behavior");
	if (kr != KERN_SUCCESS)
		return;

	pthread_create(&thread, NULL, fault, NULL);
	memset(&request, 0, sizeof(request));
	kr = mach_msg(&request.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(request), port, 10000, MACH_PORT_NULL);
	check(kr == KERN_SUCCESS, "an exception message arrives");
	mprotect(page, PAGE, PROT_READ | PROT_WRITE);
	if (kr != KERN_SUCCESS)
		return;

	size_t size = offsetof(struct request, flavor);
	if (with_state)
		size = offsetof(struct request, state) + request.state_count * sizeof(natural_t);
	check(request.header.msgh_id == (with_state ? 2410 : 2408), "message id");
	check(request.header.msgh_size == size, "message size");
	check((request.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) && request.body.msgh_descriptor_count == 1
		&& request.task_id_token.type == MACH_MSG_PORT_DESCRIPTOR, "one port: the identity token");
	check(request.thread_id == faulting_thread, "the id of the thread");
	check(request.exception == EXC_BAD_ACCESS && request.code_count == 2, "the exception");
	check(request.code[1] == (int64_t)(uintptr_t)(page + 8), "the address");

	mach_port_t task = MACH_PORT_NULL;
	kr = task_identity_token_get_task_port(request.task_id_token.name, TASK_FLAVOR_CONTROL, &task);
	check(kr == KERN_SUCCESS && task == mach_task_self(), "the token stands for this task");
	mach_port_deallocate(mach_task_self(), request.task_id_token.name);

	if (with_state)
		check(request.flavor == FLAVOR && request.state_count == FLAVOR_COUNT, "the state of the thread");

	memset(&reply, 0, sizeof(reply));
	reply.header.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(request.header.msgh_bits), 0);
	reply.header.msgh_remote_port = request.header.msgh_remote_port;
	reply.header.msgh_id = request.header.msgh_id + 100;
	reply.header.msgh_size = offsetof(struct reply, flavor);
	reply.ndr = NDR_record;
	reply.ret = KERN_SUCCESS;
	if (with_state) {
		reply.flavor = request.flavor;
		reply.state_count = request.state_count;
		memcpy(reply.state, request.state, request.state_count * sizeof(natural_t));
		reply.header.msgh_size = offsetof(struct reply, state) + request.state_count * sizeof(natural_t);
	}
	kr = mach_msg(&reply.header, MACH_SEND_MSG, reply.header.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	check(kr == KERN_SUCCESS, "the reply is sent");
	pthread_join(thread, NULL);
	check(page[8] == 1, "the thread goes on");
}

int main(void)
{
	static const struct { unsigned behavior; int ok, ok_without_port; const char* what; } cases[] = {
		{ EXCEPTION_IDENTITY_PROTECTED, 0, 0, "identity protected needs 64-bit codes" },
		{ EXCEPTION_IDENTITY_PROTECTED | MACH_EXCEPTION_CODES, 1, 1, "identity protected with 64-bit codes" },
		{ EXCEPTION_STATE_IDENTITY_PROTECTED, 1, 1, "state identity protected" },
		{ EXCEPTION_STATE_IDENTITY_PROTECTED | MACH_EXCEPTION_CODES, 1, 1, "state identity protected with 64-bit codes" },
		{ 6 | MACH_EXCEPTION_CODES, 0, 1, "an unknown behavior" },
		{ EXCEPTION_DEFAULT | MACH_EXCEPTION_BACKTRACE_PREFERRED, 0, 0, "a preferred backtrace needs 64-bit codes" },
		{ EXCEPTION_DEFAULT | MACH_EXCEPTION_BACKTRACE_PREFERRED | MACH_EXCEPTION_CODES, 1, 1, "a preferred backtrace with 64-bit codes" },
	};
	exception_mask_t masks[EXC_TYPES_COUNT];
	exception_handler_t ports[EXC_TYPES_COUNT];
	exception_behavior_t behaviors[EXC_TYPES_COUNT];
	thread_state_flavor_t flavors[EXC_TYPES_COUNT];

	setvbuf(stdout, NULL, _IONBF, 0);
	page = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		exception_behavior_t b = (exception_behavior_t)cases[i].behavior;
		kern_return_t expected = cases[i].ok ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
		kern_return_t without_port = cases[i].ok_without_port ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
		mach_msg_type_number_t count = EXC_TYPES_COUNT;

		check(thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, port, b, FLAVOR) == expected
			&& task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, port, b, FLAVOR) == expected
			&& thread_swap_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, port, b, FLAVOR, masks, &count, ports, behaviors, flavors) == expected
			&& thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, b, FLAVOR) == without_port,
			cases[i].what);
	}
	thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, EXCEPTION_DEFAULT, 0);

	test_behavior(EXCEPTION_IDENTITY_PROTECTED | CODES, 0);
	test_behavior(EXCEPTION_STATE_IDENTITY_PROTECTED | CODES, 1);

	puts(failures ? "FAILED" : "ALL PASSED");
	return failures != 0;
}
