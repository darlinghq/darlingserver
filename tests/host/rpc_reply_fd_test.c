// Drives the generated dserver_rpc_console_open() (a reply with one descriptor) and
// dserver_rpc_mach_sq_attach() (two) against a fake server on a socketpair. The reply body carries
// an index into the descriptors that came with it; an index the message does not back, or one that
// two fields share, must be rejected, not used to index the local array.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rpc_hooks.h"
#include RPC_GENERATED_SOURCE

int hook_socket = -1;

static int failures = 0;
static int checks = 0;

static void check(bool ok, const char* what) {
	checks++;
	if (!ok) {
		failures++;
		printf("FAIL: %s\n", what);
	}
}

static int openFDCount() {
	int n = 0;
	DIR* d = opendir("/proc/self/fd");
	while (readdir(d))
		n++;
	closedir(d);
	return n;
}

static void queueRaw(int serverEnd, void* replyBytes, size_t replySize, int attached, int cmsgType);

// Queues one console_open reply on the client's end of the socketpair, as the server would:
// `index` in the body, `attached` descriptors (all the read end of a fresh pipe) in the message.
static void queueReply(int serverEnd, int32_t index, int attached, int cmsgType) {
	dserver_rpc_reply_console_open_t reply;
	memset(&reply, 0, sizeof(reply));
	reply.header.number = dserver_callnum_console_open;
	reply.header.code = 0;
	reply.body.console = index;
	queueRaw(serverEnd, &reply, sizeof(reply), attached, cmsgType);
}

static void queueRaw(int serverEnd, void* replyBytes, size_t replySize, int attached, int cmsgType) {
	int pipefds[2];
	if (pipe(pipefds) != 0)
		abort();

	char control[CMSG_SPACE(sizeof(int) * 2) + CMSG_SPACE(sizeof(struct ucred))];
	memset(control, 0, sizeof(control));
	struct iovec iov = { replyBytes, replySize };
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	if (attached > 0) {
		bool creds = cmsgType != SCM_RIGHTS;
		bool rights = cmsgType == SCM_RIGHTS;
		msg.msg_control = control;
		msg.msg_controllen = (creds ? CMSG_SPACE(sizeof(struct ucred)) : 0) + (rights ? CMSG_SPACE(sizeof(int) * attached) : 0);
		struct cmsghdr* c = CMSG_FIRSTHDR(&msg);
		if (creds) {
			struct ucred cred = { getpid(), getuid(), getgid() };
			c->cmsg_level = SOL_SOCKET;
			c->cmsg_type = SCM_CREDENTIALS;
			c->cmsg_len = CMSG_LEN(sizeof(cred));
			memcpy(CMSG_DATA(c), &cred, sizeof(cred));
		}
		if (rights) {
			c->cmsg_level = SOL_SOCKET;
			c->cmsg_type = SCM_RIGHTS;
			c->cmsg_len = CMSG_LEN(sizeof(int) * attached);
			int fds[2] = { pipefds[0], pipefds[0] };
			memcpy(CMSG_DATA(c), fds, sizeof(int) * attached);
		}
	}
	if (sendmsg(serverEnd, &msg, 0) != (ssize_t)replySize)
		abort();
	close(pipefds[0]);
	close(pipefds[1]);
}

static void drain(int serverEnd) {
	char buf[512];
	recv(serverEnd, buf, sizeof(buf), MSG_DONTWAIT);
}

typedef struct {
	int status;
	int out;
	int fdDelta;
} Result;

static Result runWithType(int32_t index, int attached, int cmsgType) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];
	if (cmsgType != SCM_RIGHTS) {
		int on = 1;
		setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
	}
	queueReply(sv[1], index, attached, cmsgType);
	int before = openFDCount();
	Result r;
	r.out = -77;
	r.status = dserver_rpc_console_open(&r.out);
	r.fdDelta = openFDCount() - before;
	if (r.out >= 0)
		close(r.out);
	drain(sv[1]);
	close(sv[0]);
	close(sv[1]);
	return r;
}

static Result run(int32_t index, int attached) {
	return runWithType(index, attached, SCM_RIGHTS);
}

// mach_sq_attach replies with two descriptor indices; `attached` descriptors come with the reply.
static Result runSqAttach(int32_t sIndex, int32_t qIndex, int attached) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];
	dserver_rpc_reply_mach_sq_attach_t reply;
	memset(&reply, 0, sizeof(reply));
	reply.header.number = dserver_callnum_mach_sq_attach;
	reply.body.s_object = sIndex;
	reply.body.q_object = qIndex;
	queueRaw(sv[1], &reply, sizeof(reply), attached, SCM_RIGHTS);
	int before = openFDCount();
	int q = -77;
	Result r;
	r.out = -77;
	r.status = dserver_rpc_mach_sq_attach(&r.out, &q);
	r.fdDelta = openFDCount() - before;
	if (r.out >= 0)
		close(r.out);
	if (q >= 0)
		close(q);
	drain(sv[1]);
	close(sv[0]);
	close(sv[1]);
	return r;
}

// Sends `bytes` of a get_tracer reply (a call whose reply has no descriptor fields) with `attached`
// descriptors; `number` is the call number put in the reply header.
static Result runGetTracer(size_t bytes, int attached, int cmsgType, int number) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];
	if (cmsgType != SCM_RIGHTS) {
		int on = 1;
		setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
	}
	dserver_rpc_reply_get_tracer_t reply;
	memset(&reply, 0, sizeof(reply));
	reply.header.number = number;
	reply.body.tracer = 7;
	queueRaw(sv[1], &reply, bytes, attached, cmsgType);
	int before = openFDCount();
	int32_t tracer = -77;
	Result r;
	r.out = -77;
	r.status = dserver_rpc_get_tracer(&tracer);
	r.out = tracer;
	r.fdDelta = openFDCount() - before;
	drain(sv[1]);
	close(sv[0]);
	close(sv[1]);
	return r;
}

// Compile-only: callers pass state addresses as pointers. An integer parameter would sign-extend a 32-bit
// (ppc) address, and fails the build here through -Werror=int-conversion.
__attribute__((unused)) static void passStateAddresses(void* state, int32_t* signal) {
	dserver_rpc_sigprocess(0, 0, 0, 0, state, state, state, 0, 0, 0, false, signal);
	dserver_rpc_thread_suspended(state, state);
}

__attribute__((unused)) static void passPsynchAddresses(void* object, void* mutex, uint32_t* retval) {
	dserver_rpc_psynch_cvbroad(object, 0, 0, 0, mutex, 0, 0, retval);
	dserver_rpc_psynch_cvclrprepost(object, 0, 0, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_cvsignal(object, 0, 0, 0, mutex, 0, 0, 0, retval);
	dserver_rpc_psynch_cvwait(object, 0, 0, mutex, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_mutexdrop(mutex, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_mutexwait(mutex, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_rw_rdlock(object, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_rw_unlock(object, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_rw_wrlock(object, 0, 0, 0, 0, retval);
}

int main() {
	Result r;

	r = run(0, 1);
	check(r.status == 0, "index 0 of 1 descriptor: call succeeds");
	check(r.out >= 0, "index 0 of 1 descriptor: descriptor returned");

	r = run(-1, 0);
	check(r.status == 0 && r.out == -1, "index -1: no descriptor, out is -1");

	const int32_t bad[] = { 1, 2, 1000000, 2147483647 };
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		int32_t index = bad[i];
		char msg[96];
		r = run(index, 1);
		snprintf(msg, sizeof(msg), "index %d of 1 descriptor: rejected as a bad message", index);
		check(r.status == HOOK_BAD_MESSAGE, msg);
		snprintf(msg, sizeof(msg), "index %d of 1 descriptor: out parameter untouched", index);
		check(r.out == -77, msg);
		snprintf(msg, sizeof(msg), "index %d of 1 descriptor: the received descriptor is closed", index);
		check(r.fdDelta == 0, msg);
	}

	// a control message that does not carry exactly the descriptors the indices need
	// (console_open has a single index field, so one descriptor is expected; the reply attaches two)
	r = run(0, 2);
	check(r.status == HOOK_BAD_MESSAGE, "2 descriptors attached for 1: rejected as a bad message");
	check(r.out == -77, "2 descriptors attached for 1: out parameter untouched");
	check(r.fdDelta == 0, "2 descriptors attached for 1: all received descriptors are closed");

	r = runSqAttach(0, 1, 2);
	check(r.status == 0 && r.out >= 0 && r.fdDelta == 2, "mach_sq_attach, 2 of 2 descriptors: succeeds");
	r = runSqAttach(0, 1, 1);
	check(r.status == HOOK_BAD_MESSAGE, "2 indices but 1 descriptor attached: rejected as a bad message");
	check(r.out == -77 && r.fdDelta == 0, "2 indices but 1 descriptor attached: the attached descriptor is closed");

	r = run(0, 0);
	check(r.status == HOOK_BAD_MESSAGE, "no control message: rejected as a bad message");
	check(r.out == -77 && r.fdDelta == 0, "no control message: out untouched, nothing leaked");

	r = runWithType(0, 1, SCM_CREDENTIALS);
	check(r.status == HOOK_BAD_MESSAGE, "wrong control message type: rejected as a bad message");
	check(r.out == -77 && r.fdDelta == 0, "wrong control message type: out untouched, nothing leaked");

	r = run(-1, 1);
	check(r.status == 0 && r.out == -1 && r.fdDelta == 0, "negative index with a descriptor attached: no descriptor consumed, the attached one is closed");

	r = runGetTracer(sizeof(dserver_rpc_reply_get_tracer_t), 0, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == 0 && r.out == 7 && r.fdDelta == 0, "reply without descriptor fields, none attached: succeeds");
	r = runGetTracer(sizeof(dserver_rpc_reply_get_tracer_t), 1, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == 0 && r.out == 7 && r.fdDelta == 0, "reply without descriptor fields, one attached: succeeds, the descriptor is closed");
	r = runGetTracer(sizeof(dserver_rpc_replyhdr_t) - 1, 1, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == HOOK_COMM_ERROR && r.out == -77 && r.fdDelta == 0, "reply shorter than a header with a descriptor: rejected, the descriptor is closed");
	r = runGetTracer(sizeof(dserver_rpc_replyhdr_t), 1, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == HOOK_COMM_ERROR && r.out == -77 && r.fdDelta == 0, "reply of the wrong size with a descriptor: rejected, the descriptor is closed");
	r = runGetTracer(sizeof(dserver_rpc_reply_get_tracer_t), 1, SCM_RIGHTS, dserver_callnum_get_tracer + 1);
	check(r.status == HOOK_COMM_ERROR && r.out == -77 && r.fdDelta == 0, "reply for another call with a descriptor: rejected, the descriptor is closed");

	r = runSqAttach(1, 0, 2);
	check(r.status == 0 && r.out >= 0 && r.fdDelta == 2, "mach_sq_attach swapped indices 1,0: succeeds");
	r = runSqAttach(0, -1, 1);
	check(r.status == 0 && r.out >= 0 && r.fdDelta == 1, "mach_sq_attach indices 0,-1 of 1: one returned");
	r = runSqAttach(-1, -1, 0);
	check(r.status == 0 && r.out == -1 && r.fdDelta == 0, "mach_sq_attach -1,-1: none returned");
	r = runSqAttach(0, 0, 2);
	check(r.status == HOOK_BAD_MESSAGE && r.out == -77, "mach_sq_attach duplicate index 0,0: rejected, output untouched");
	check(r.fdDelta == 0, "mach_sq_attach duplicate index 0,0: the received descriptors are closed");
	r = runSqAttach(1, 1, 2);
	check(r.status == HOOK_BAD_MESSAGE && r.out == -77, "mach_sq_attach duplicate index 1,1: rejected, output untouched");
	check(r.fdDelta == 0, "mach_sq_attach duplicate index 1,1: the received descriptors are closed");
	r = runSqAttach(0, 2, 2);
	check(r.status == HOOK_BAD_MESSAGE && r.fdDelta == 0, "mach_sq_attach index 2 of 2: rejected, the received descriptors are closed");

	printf("%d of %d checks passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
