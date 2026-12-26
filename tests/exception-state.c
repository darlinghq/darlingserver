// Copyright (C) 2026 Lubos Dolezel
// Guest test: exception messages with the registers of the thread, behaviors EXCEPTION_STATE and
// EXCEPTION_STATE_IDENTITY with 64-bit codes (mach/mach_exc.defs), also in a program that runs under an emulator.
//
// A thread writes to a read-only page. The handler sees its registers, and the reply changes them: the thread goes on
// in another function.
//
//   clang exception-state.c -o exception-state
#include <mach/mach.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#if defined(__x86_64__)
#define FLAVOR x86_THREAD_STATE64
#define FLAVOR_COUNT x86_THREAD_STATE64_COUNT
typedef x86_thread_state64_t state_t;
#define SET_PC(s, f) ((s)->__rip = (uint64_t)(uintptr_t)(f), (s)->__rsp = ((s)->__rsp & ~15ull) - 8)
#define ARGUMENT(s) (s)->__rdi
#elif defined(__i386__)
#define FLAVOR x86_THREAD_STATE32
#define FLAVOR_COUNT x86_THREAD_STATE32_COUNT
typedef x86_thread_state32_t state_t;
#define SET_PC(s, f) ((s)->__eip = (uint32_t)(uintptr_t)(f), (s)->__esp = ((s)->__esp & ~15u) - 4)
#define ARGUMENT(s) (s)->__ecx
#elif defined(__arm64__)
#define FLAVOR ARM_THREAD_STATE64
#define FLAVOR_COUNT ARM_THREAD_STATE64_COUNT
typedef arm_thread_state64_t state_t;
#define SET_PC(s, f) arm_thread_state64_set_pc_fptr(*(s), f)
#define ARGUMENT(s) (s)->__x[0]
#endif

// i386 passes arguments on the stack; with fastcall the first one is in a register
#if defined(__i386__)
#define ARGUMENT_IN_REGISTER __attribute__((fastcall))
#else
#define ARGUMENT_IN_REGISTER
#endif

#pragma pack(push, 4)
struct ports { mach_msg_body_t body; mach_msg_port_descriptor_t thread, task; };
struct raised {
	NDR_record_t ndr;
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

static void check(int ok, const char* what)
{
	printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
	failures += !ok;
}

ARGUMENT_IN_REGISTER static void landed(uintptr_t argument)
{
	pthread_exit((void*)argument);
}

// the address to write to is the first argument, so it is in a known register unless the compiler moves it
__attribute__((noinline)) static void* fault(void* address)
{
	*(volatile char*)address = 1;
	return NULL;
}

static void test_behavior(exception_behavior_t behavior, mach_msg_id_t id)
{
	static union { mach_msg_header_t header; char bytes[8192]; } message;
	static struct reply reply;
	pthread_t thread;
	void* result = NULL;

	printf("-- behavior %#x\n", (unsigned)behavior);
	mprotect(page, vm_page_size, PROT_READ);
	kern_return_t kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, port, behavior | (exception_behavior_t)MACH_EXCEPTION_CODES, FLAVOR);
	check(kr == KERN_SUCCESS, "task_set_exception_ports()");
	pthread_create(&thread, NULL, fault, page + 8);
	memset(&message, 0, sizeof(message));
	kr = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port, 10000, MACH_PORT_NULL);
	check(kr == KERN_SUCCESS, "an exception message arrives");
	if (kr != KERN_SUCCESS)
		return;

	const int with_ports = (message.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0;
	const struct ports* ports = (const struct ports*)(message.bytes + sizeof(mach_msg_header_t));
	const struct raised* raised = (const struct raised*)(message.bytes + sizeof(mach_msg_header_t) + (with_ports ? sizeof(struct ports) : 0));
	check(message.header.msgh_id == id, "message id");
	check(with_ports == (behavior == EXCEPTION_STATE_IDENTITY) && (!with_ports || ports->task.name == mach_task_self()), "ports of the thread and the task");
	check(raised->exception == EXC_BAD_ACCESS && raised->code_count == 2 && raised->code[1] == (int64_t)(uintptr_t)(page + 8), "the exception");
	check(raised->flavor == FLAVOR && raised->state_count == FLAVOR_COUNT, "the size of the state");
	if (with_ports) {
		mach_port_deallocate(mach_task_self(), ports->thread.name);
		mach_port_deallocate(mach_task_self(), ports->task.name);
	}

	memset(&reply, 0, sizeof(reply));
	reply.header.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(message.header.msgh_bits), 0);
	reply.header.msgh_remote_port = message.header.msgh_remote_port;
	reply.header.msgh_id = id + 100;
	reply.ndr = NDR_record;
	reply.ret = KERN_SUCCESS;
	reply.flavor = raised->flavor;
	reply.state_count = raised->state_count;
	state_t state;
	memcpy(&state, raised->state, sizeof(state));
	SET_PC(&state, landed);
	ARGUMENT(&state) = 4711;
	memcpy(reply.state, &state, sizeof(state));
	reply.header.msgh_size = offsetof(struct reply, state) + FLAVOR_COUNT * sizeof(natural_t);
	kr = mach_msg(&reply.header, MACH_SEND_MSG, reply.header.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	check(kr == KERN_SUCCESS, "the reply is sent");
	pthread_join(thread, &result);
	check(result == (void*)4711 && page[8] == 0, "the thread goes on with the registers of the reply");
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	page = mmap(NULL, vm_page_size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
	test_behavior(EXCEPTION_STATE, 2406);
	test_behavior(EXCEPTION_STATE_IDENTITY, 2407);
	puts(failures ? "FAILED" : "ALL PASSED");
	return failures != 0;
}
