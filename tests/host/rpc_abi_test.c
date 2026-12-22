// Drives the generated dserver_rpc_checkin() against a fake server on a socketpair: what it sends, and that
// the reply of a server from before the abi field is a failure.
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rpc_hooks.h"
#include RPC_GENERATED_SOURCE

int hook_socket = -1;

static int failures = 0;

static void check(bool ok, const char* what) {
	failures += ok ? 0 : 1;
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
}

// Queues a checkin reply of `length` bytes, runs the wrapper and returns its status and what it sent.
static int run(size_t length, char* request, size_t capacity, ssize_t* requestLength) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];

	char reply[sizeof(dserver_rpc_reply_checkin_t)];
	memset(reply, 0, sizeof(reply));
	((dserver_rpc_replyhdr_t*)reply)->number = dserver_callnum_checkin;
	if (send(sv[1], reply, length, 0) != (ssize_t)length)
		abort();

	int stackHint;
	int status = dserver_rpc_checkin(false, 0, &stackHint, -1);
	*requestLength = recv(sv[1], request, capacity, MSG_DONTWAIT);
	close(sv[0]);
	close(sv[1]);
	return status;
}

int main() {
	char request[512];
	ssize_t length;

	check(run(sizeof(dserver_rpc_reply_checkin_t), request, sizeof(request), &length) == 0, "a reply of this build succeeds");
#ifdef dserver_rpc_checkin_abi
	dserver_rpc_call_checkin_t call;
	// the field fills the padding of the request of earlier builds, which is why its value has to be checked
	_Static_assert(offsetof(dserver_rpc_call_checkin_t, body.abi) == sizeof(dserver_rpc_callhdr_t) + 20, "abi offset");
	_Static_assert(sizeof(dserver_rpc_call_checkin_t) == sizeof(dserver_rpc_callhdr_t) + 24, "checkin size");
	memcpy(&call, request, sizeof(call));
	check(length == sizeof(call) && call.body.abi == dserver_rpc_checkin_abi && call.body.abi != 0, "checkin sends this build's abi");
#else
	check(false, "checkin sends this build's abi");
#endif

	check(run(sizeof(dserver_rpc_replyhdr_t), request, sizeof(request), &length) == HOOK_COMM_ERROR,
		"the header-only reply of an earlier server fails the checkin");

	return failures ? 1 : 0;
}
