// Copyright (C) 2026 Lubos Dolezel
#include <dlfcn.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <sys/event.h>
#include <unistd.h>

struct kevent_qos_s {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    int32_t qos;
    uint64_t udata;
    uint32_t fflags;
    uint32_t xflags;
    int64_t data;
    uint64_t ext[4];
};

typedef int (*qos_syscall)(int, const struct kevent_qos_s *, int,
    struct kevent_qos_s *, int, void *, size_t *, unsigned int);

struct ool_message {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_ool_descriptor_t payload;
};

enum { message_count = 8, message_size = 106496 };
static unsigned char payload[message_count][message_size];
static mach_port_t ports[message_count];


static void *send_messages(void *unused)
{
    (void)unused;
    usleep(100000);
    for (unsigned i = 0; i < message_count; i++) {
        struct ool_message request = {
            .header = {
                .msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
                .msgh_size = sizeof(request), .msgh_remote_port = ports[i], .msgh_id = i + 1,
            },
            .body.msgh_descriptor_count = 1,
            .payload = { .address = payload[i], .size = message_size, .copy = MACH_MSG_VIRTUAL_COPY,
                .type = MACH_MSG_OOL_DESCRIPTOR },
        };
        mach_msg_return_t result = mach_msg(&request.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            sizeof(request), 0, MACH_PORT_NULL, 2000, MACH_PORT_NULL);
        if (result)
            return (void *)(uintptr_t)result;
    }
    return NULL;
}

int main(void)
{
    alarm(12);
    qos_syscall kevent_qos = (qos_syscall)dlsym(RTLD_DEFAULT, "kevent_qos");
    struct kevent_qos_s changes[message_count] = { 0 };
    union {
        struct ool_message message;
        unsigned char bytes[256];
    } received[message_count] = { 0 };
    int queue = kqueue();
    if (queue < 0 || !kevent_qos)
        return 2;
    for (unsigned i = 0; i < message_count; i++) {
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &ports[i]) ||
            mach_port_insert_right(mach_task_self(), ports[i], ports[i], MACH_MSG_TYPE_MAKE_SEND))
            return 3;
        for (size_t j = 0; j < message_size; j++)
            payload[i][j] = (unsigned char)((i * 43) ^ j ^ (j >> 8));
        changes[i] = (struct kevent_qos_s){
            .ident = ports[i], .filter = EVFILT_MACHPORT, .flags = EV_ADD | EV_ONESHOT,
            .fflags = MACH_RCV_MSG | MACH_RCV_LARGE,
            .ext = { (uintptr_t)received[i].bytes, sizeof(received[i]) },
            .udata = i,
        };
    }
    if (kevent_qos(queue, changes, message_count, NULL, 0, NULL, NULL, 0))
        return 4;
    pthread_t sender;
    if (pthread_create(&sender, NULL, send_messages, NULL))
        return 5;
    unsigned completed = 0;
    while (completed != (1u << message_count) - 1) {
        struct kevent_qos_s event[message_count];
        int count = kevent_qos(queue, NULL, 0, event, message_count, NULL, NULL, 0);
        if (count < 1)
            return 6;
        for (int n = 0; n < count; n++) {
            uint64_t i = event[n].udata;
            if (i >= message_count || (completed & (1u << i)))
                return 7;
            const struct ool_message *msg = &received[i].message;
            printf("event slot=%llu code=%#x id=%d size=%u type=%u descriptors=%u\n",
                (unsigned long long)i, event[n].fflags, msg->header.msgh_id,
                msg->payload.size, msg->payload.type, msg->body.msgh_descriptor_count);
            fflush(stdout);
            if (event[n].fflags || msg->header.msgh_id != (mach_msg_id_t)(i + 1) ||
                msg->body.msgh_descriptor_count != 1 || msg->payload.type != MACH_MSG_OOL_DESCRIPTOR ||
                msg->payload.size != message_size || memcmp(msg->payload.address, payload[i], message_size))
                return 8;
            if (vm_deallocate(mach_task_self(), (vm_address_t)msg->payload.address, message_size))
                return 9;
            completed |= 1u << i;
        }
    }
    void *result;
    if (pthread_join(sender, &result) || result)
        return 10;
    printf("distinct OOL messages received=%u payload size=%u\n", message_count, message_size);
    return 0;
}
