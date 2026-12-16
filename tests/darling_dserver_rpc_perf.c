#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    mach_msg_header_t hdr;
    uint64_t seq;
    uint32_t tag;
    uint32_t pad;
} test_msg_t;

static mach_timebase_info_data_t g_tb;

static double elapsed_ms(uint64_t t0, uint64_t t1) {
    if (t1 < t0) {
        fprintf(stderr, "FAIL: non-monotonic mach_absolute_time (%llu < %llu)\n",
                (unsigned long long)t1, (unsigned long long)t0);
        abort();
    }
    return (double)(t1 - t0) * (double)g_tb.numer / ((double)g_tb.denom * 1e6);
}

static void check_kern(kern_return_t kr, const char *what) {
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "FAIL: %s returned %d (%s)\n", what, (int)kr, mach_error_string(kr));
        abort();
    }
}

static void verify_correctness(void) {
    // 1. thread_self trap + port deallocate
    mach_port_t th = mach_thread_self();
    if (!MACH_PORT_VALID(th)) {
        fprintf(stderr, "FAIL: mach_thread_self invalid\n");
        abort();
    }
    check_kern(mach_port_deallocate(mach_task_self(), th), "mach_port_deallocate(th)");

    // 2. pid_for_task RPC
    int pid = -1;
    check_kern(pid_for_task(mach_task_self(), &pid), "pid_for_task");
    if (pid != (int)getpid()) {
        fprintf(stderr, "FAIL: pid_for_task=%d != getpid()=%d\n", pid, (int)getpid());
        abort();
    }

    // 3. task_info RPC
    task_basic_info_data_t info;
    mach_msg_type_number_t count = TASK_BASIC_INFO_COUNT;
    check_kern(task_info(mach_task_self(), TASK_BASIC_INFO, (task_info_t)&info, &count), "task_info");
    if (count != TASK_BASIC_INFO_COUNT) {
        fprintf(stderr, "FAIL: task_info returned count=%u != %u\n", count, (unsigned)TASK_BASIC_INFO_COUNT);
        abort();
    }

    // 4. Mach port allocate + insert_right + mach_msg round-trip + destroy
    mach_port_t port = MACH_PORT_NULL;
    check_kern(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port), "mach_port_allocate");
    check_kern(mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND), "insert_right");

    test_msg_t send_msg;
    memset(&send_msg, 0, sizeof(send_msg));
    send_msg.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    send_msg.hdr.msgh_size = sizeof(send_msg);
    send_msg.hdr.msgh_remote_port = port;
    send_msg.hdr.msgh_local_port = MACH_PORT_NULL;
    send_msg.hdr.msgh_id = 0x1234;
    send_msg.seq = 0xdeadbeefcafebabeULL;
    send_msg.tag = 42;

    check_kern(
        mach_msg(&send_msg.hdr, MACH_SEND_MSG, sizeof(send_msg), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL),
        "mach_msg(send)"
    );

    struct {
        test_msg_t body;
        mach_msg_trailer_t trailer;
    } recv_buf;
    memset(&recv_buf, 0, sizeof(recv_buf));
    check_kern(
        mach_msg(&recv_buf.body.hdr, MACH_RCV_MSG, 0, sizeof(recv_buf), port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL),
        "mach_msg(recv)"
    );
    if (recv_buf.body.hdr.msgh_id != 0x1234 ||
        recv_buf.body.hdr.msgh_size != sizeof(test_msg_t) ||
        recv_buf.body.seq != 0xdeadbeefcafebabeULL ||
        recv_buf.body.tag != 42) {
        fprintf(stderr, "FAIL: mach_msg payload mismatch\n");
        abort();
    }
    check_kern(mach_port_deallocate(mach_task_self(), port), "dealloc(send)");
    check_kern(mach_port_destroy(mach_task_self(), port), "destroy(recv)");

    // 5. Semaphore create / signal / wait / destroy
    semaphore_t sem = SEMAPHORE_NULL;
    check_kern(semaphore_create(mach_task_self(), &sem, SYNC_POLICY_FIFO, 0), "semaphore_create");
    check_kern(semaphore_signal(sem), "semaphore_signal");
    check_kern(semaphore_wait(sem), "semaphore_wait");
    check_kern(semaphore_destroy(mach_task_self(), sem), "semaphore_destroy");

    printf("ALL_DSERVER_RPC_TESTS_PASS\n");
}

int main(void) {
    if (mach_timebase_info(&g_tb) != KERN_SUCCESS || g_tb.denom == 0) {
        fprintf(stderr, "FAIL: mach_timebase_info failed\n");
        abort();
    }

    verify_correctness();

    const int expected_pid = (int)getpid();

    // Benchmark 1: thread_self + port deallocate
    const int n_self = 20000;
    uint64_t t0 = mach_absolute_time();
    for (int i = 0; i < n_self; i++) {
        mach_port_t th = mach_thread_self();
        if (!MACH_PORT_VALID(th)) {
            fprintf(stderr, "FAIL: bench mach_thread_self invalid\n");
            abort();
        }
        check_kern(mach_port_deallocate(mach_task_self(), th), "bench deallocate(th)");
    }
    uint64_t t1 = mach_absolute_time();
    printf("BENCH_THREAD_SELF=%.2f ms\n", elapsed_ms(t0, t1));

    // Benchmark 2: pid_for_task RPC
    const int n_pid = 10000;
    volatile int pid_sink = 0;
    t0 = mach_absolute_time();
    for (int i = 0; i < n_pid; i++) {
        int pid = 0;
        check_kern(pid_for_task(mach_task_self(), &pid), "bench pid_for_task");
        if (pid != expected_pid) {
            fprintf(stderr, "FAIL: bench pid_for_task=%d != %d\n", pid, expected_pid);
            abort();
        }
        pid_sink = pid;
    }
    t1 = mach_absolute_time();
    (void)pid_sink;
    printf("BENCH_PID_FOR_TASK=%.2f ms\n", elapsed_ms(t0, t1));

    // Benchmark 3: mach_msg loopback send+recv
    mach_port_t port = MACH_PORT_NULL;
    check_kern(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port), "bench alloc");
    check_kern(mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND), "bench insert");
    const int n_msg = 10000;
    test_msg_t smsg;
    struct {
        test_msg_t body;
        mach_msg_trailer_t trailer;
    } rmsg;
    memset(&smsg, 0, sizeof(smsg));
    memset(&rmsg, 0, sizeof(rmsg));
    volatile uint64_t seq_sink = 0;
    t0 = mach_absolute_time();
    for (int i = 0; i < n_msg; i++) {
        smsg.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
        smsg.hdr.msgh_size = sizeof(smsg);
        smsg.hdr.msgh_remote_port = port;
        smsg.hdr.msgh_local_port = MACH_PORT_NULL;
        smsg.hdr.msgh_id = 1;
        smsg.seq = (uint64_t)i;
        check_kern(
            mach_msg(&smsg.hdr, MACH_SEND_MSG, sizeof(smsg), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL),
            "bench mach_msg(send)"
        );
        check_kern(
            mach_msg(&rmsg.body.hdr, MACH_RCV_MSG, 0, sizeof(rmsg), port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL),
            "bench mach_msg(recv)"
        );
        if (rmsg.body.seq != (uint64_t)i) {
            fprintf(stderr, "FAIL: bench mach_msg seq=%llu != %d\n", (unsigned long long)rmsg.body.seq, i);
            abort();
        }
        seq_sink = rmsg.body.seq;
    }
    t1 = mach_absolute_time();
    (void)seq_sink;
    printf("BENCH_MACH_MSG_ROUNDTRIP=%.2f ms\n", elapsed_ms(t0, t1));
    check_kern(mach_port_deallocate(mach_task_self(), port), "bench deallocate(send)");
    check_kern(mach_port_destroy(mach_task_self(), port), "bench destroy(recv)");

    // Benchmark 4: port allocate + destroy
    const int n_alloc = 10000;
    t0 = mach_absolute_time();
    for (int i = 0; i < n_alloc; i++) {
        mach_port_t p = MACH_PORT_NULL;
        check_kern(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p), "bench port_allocate");
        check_kern(mach_port_destroy(mach_task_self(), p), "bench port_destroy");
    }
    t1 = mach_absolute_time();
    printf("BENCH_PORT_ALLOC_DESTROY=%.2f ms\n", elapsed_ms(t0, t1));

    // Benchmark 5: semaphore signal + wait
    semaphore_t sem = SEMAPHORE_NULL;
    check_kern(semaphore_create(mach_task_self(), &sem, SYNC_POLICY_FIFO, 0), "bench sem");
    const int n_sem = 10000;
    t0 = mach_absolute_time();
    for (int i = 0; i < n_sem; i++) {
        check_kern(semaphore_signal(sem), "bench semaphore_signal");
        check_kern(semaphore_wait(sem), "bench semaphore_wait");
    }
    t1 = mach_absolute_time();
    printf("BENCH_SEMAPHORE_SIGNAL_WAIT=%.2f ms\n", elapsed_ms(t0, t1));
    check_kern(semaphore_destroy(mach_task_self(), sem), "bench semaphore_destroy");

    return 0;
}
