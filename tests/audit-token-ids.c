// Copyright (C) 2026 Lubos Dolezel
// The audit token in a received message's trailer names the sender's user and group IDs: the effective IDs at 1 and 2,
// the real IDs at 3 and 4 (what audit_token_to_euid(), audit_token_to_egid(), audit_token_to_ruid() and
// audit_token_to_rgid() return), and the process ID at 5. Prints one PASS or FAIL line.
#include <mach/mach.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	mach_port_t port = MACH_PORT_NULL;
	if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS ||
	    mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
		printf("FAIL: cannot make a port\n");
		return 1;
	}
	mach_msg_header_t out = { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), .msgh_size = sizeof out,
		.msgh_remote_port = port, .msgh_id = 1 };
	if (mach_msg(&out, MACH_SEND_MSG, sizeof out, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) != KERN_SUCCESS) {
		printf("FAIL: cannot send\n");
		return 1;
	}
	struct {
		mach_msg_header_t header;
		mach_msg_audit_trailer_t trailer;
	} in;
	kern_return_t kr = mach_msg(&in.header, MACH_RCV_MSG | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
		MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT), 0, sizeof in, port, 0, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS || in.trailer.msgh_trailer_size < sizeof in.trailer) {
		printf("FAIL: no audit trailer (0x%x)\n", kr);
		return 1;
	}
	const unsigned* a = in.trailer.msgh_audit.val;
	const unsigned want[6] = { 0, (unsigned)geteuid(), (unsigned)getegid(), (unsigned)getuid(), (unsigned)getgid(),
		(unsigned)getpid() };
	const char* names[6] = { "", "effective user", "effective group", "real user", "real group", "process" };
	int ok = 1;
	for (int i = 1; i < 6; i++) {
		if (a[i] != want[i]) {
			printf("FAIL: the %s ID in the audit token is %u, not %u\n", names[i], a[i], want[i]);
			ok = 0;
		}
	}
	if (!ok) {
		return 1;
	}
	printf("PASS: the audit token names the sender's IDs (euid %u egid %u ruid %u rgid %u pid %u)\n", a[1], a[2], a[3],
		a[4], a[5]);
	return 0;
}
