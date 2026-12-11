// Copyright (C) 2026 Lubos Dolezel
#define PRIVATE 1
#include <dlfcn.h>
#include <mach/mach.h>
#include <stdint.h>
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

struct port_message {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t port;
};

static int open_port(mach_port_t *port)
{
    return mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, port) != KERN_SUCCESS ||
        mach_port_insert_right(mach_task_self(), *port, *port, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS;
}

int main(void)
{
    alarm(10);
    qos_syscall kevent_qos = (qos_syscall)dlsym(RTLD_DEFAULT, "kevent_qos");
    if (!kevent_qos)
        return 2;
    mach_port_t queue_port;
    mach_port_t transferred;
    if (open_port(&queue_port) || open_port(&transferred))
        return 3;
    int kq = kqueue();
    if (kq < 0)
        return 4;
    union {
        struct port_message message;
        unsigned char bytes[256];
    } received = {0};
    struct kevent_qos_s change = {
        .ident = queue_port,
        .filter = EVFILT_MACHPORT,
        .flags = EV_ADD | EV_ONESHOT,
        .fflags = MACH_RCV_MSG | MACH_RCV_LARGE,
        .ext = { (uintptr_t)received.bytes, sizeof(received) },
    };
    if (kevent_qos(kq, &change, 1, NULL, 0, NULL, NULL, 0))
        return 5;
    struct port_message request = {
        .header = {
            .msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
            .msgh_size = sizeof(request),
            .msgh_remote_port = queue_port,
            .msgh_id = 9387,
        },
        .body.msgh_descriptor_count = 1,
        .port = {
            .name = transferred,
            .disposition = MACH_MSG_TYPE_MOVE_RECEIVE,
            .type = MACH_MSG_PORT_DESCRIPTOR,
        },
    };
    mach_msg_return_t result = mach_msg(&request.header, MACH_SEND_MSG, sizeof(request),
        0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    printf("complex send=%#x\n", result);
    fflush(stdout);
    if (result != MACH_MSG_SUCCESS)
        return 6;
    struct kevent_qos_s event = {0};
    int count = kevent_qos(kq, NULL, 0, &event, 1, NULL, NULL, 0);
    printf("complex receive events=%d result=%#x descriptor=%#x\n", count,
        event.fflags, received.message.port.name);
    if (count != 1 || event.fflags != MACH_MSG_SUCCESS || received.message.header.msgh_id != 9387 ||
        received.message.body.msgh_descriptor_count != 1 ||
        received.message.port.disposition != MACH_MSG_TYPE_PORT_RECEIVE ||
        received.message.port.type != MACH_MSG_PORT_DESCRIPTOR)
        return 1;
    mach_port_type_t type;
    if (mach_port_type(mach_task_self(), received.message.port.name, &type) != KERN_SUCCESS ||
        !(type & MACH_PORT_TYPE_RECEIVE))
        return 1;
    mach_msg_header_t check = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
        .msgh_size = sizeof(check),
        .msgh_remote_port = transferred,
        .msgh_id = 9388,
    };
    if (mach_msg(&check, MACH_SEND_MSG, sizeof(check), 0,
        MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) != MACH_MSG_SUCCESS)
        return 1;
    result = mach_msg(&received.message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
        0, sizeof(received), received.message.port.name, 1000, MACH_PORT_NULL);
    printf("transferred port receive=%#x id=%d\n", result, received.message.header.msgh_id);
    close(kq);
    return result != MACH_MSG_SUCCESS || received.message.header.msgh_id != 9388;
}
