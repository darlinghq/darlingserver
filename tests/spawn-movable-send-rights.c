// Copyright (C) 2026 Lubos Dolezel
#include <dlfcn.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
typedef int (*special_fn)(posix_spawnattr_t *, mach_port_t, int);
typedef int (*registered_fn)(posix_spawnattr_t *, mach_port_t *, uint32_t);

static int send_to(mach_port_t port, mach_msg_id_t id)
{
    mach_msg_header_t msg = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
        .msgh_size = sizeof(msg), .msgh_remote_port = port, .msgh_id = id
    };
    return mach_msg(&msg, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        sizeof(msg), 0, MACH_PORT_NULL, 500, MACH_PORT_NULL);
}

static int exec_child(bool registered, mach_msg_id_t id)
{
    mach_port_t port;
    if (registered) {
        mach_port_array_t ports;
        mach_msg_type_number_t count;
        if (mach_ports_lookup(mach_task_self(), &ports, &count) || !count)
            return 3;
        port = ports[0];
    } else if (task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &port)) {
        return 3;
    }
    return send_to(port, id) != MACH_MSG_SUCCESS;
}

static int launch(char *path, mach_port_t port, unsigned mode)
{
    const bool registered = mode & 1;
    const bool replace = mode & 2;
    special_fn special = (special_fn)dlsym(RTLD_DEFAULT, "posix_spawnattr_setspecialport_np");
    registered_fn set_registered = (registered_fn)dlsym(RTLD_DEFAULT,
        "posix_spawnattr_set_registered_ports_np");
    if (!special || !set_registered)
        return 4;
    posix_spawnattr_t attr;
    int error = posix_spawnattr_init(&attr);
    if (error)
        return error;
    if (replace)
        error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
    if (!error)
        error = registered ? set_registered(&attr, &port, 1)
                           : special(&attr, port, TASK_BOOTSTRAP_PORT);
    char id[] = { '0' + mode, '\0' };
    char *args[] = { path, registered ? "registered" : "bootstrap", id, NULL };
    pid_t pid;
    if (!error)
        error = posix_spawn(&pid, path, NULL, &attr, args, environ);
    posix_spawnattr_destroy(&attr);
    if (error || replace) {
        printf("mode=%u spawn error=%d\n", mode, error);
        return error ? error : 5;
    }
    int status;
    return waitpid(pid, &status, 0) != pid || status != 0;
}

static int verify_delivery(mach_port_t port, unsigned id)
{
    struct {
        mach_msg_header_t header;
        mach_msg_trailer_t trailer;
    } reply;
    mach_msg_return_t result = mach_msg(&reply.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
        0, sizeof(reply), port, 500, MACH_PORT_NULL);
    printf("id=%u receive=%#x actual=%d\n", id, result,
        result == MACH_MSG_SUCCESS ? reply.header.msgh_id : -1);
    return result != MACH_MSG_SUCCESS || reply.header.msgh_id != (mach_msg_id_t)id;
}

struct port_exchange {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t port;
    mach_msg_trailer_t trailer;
};

static mach_port_t request_right(void)
{
    mach_port_t service;
    mach_port_t reply;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply))
        return MACH_PORT_NULL;
    if (task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &service))
        return MACH_PORT_NULL;
    struct port_exchange message = { .header = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        .msgh_size = sizeof(message.header), .msgh_remote_port = service,
        .msgh_local_port = reply
    } };
    if (mach_msg(&message.header, MACH_SEND_MSG | MACH_RCV_MSG | MACH_SEND_TIMEOUT |
        MACH_RCV_TIMEOUT, sizeof(message.header), sizeof(message), reply, 2000, MACH_PORT_NULL))
        return MACH_PORT_NULL;
    if (!(message.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) ||
        message.body.msgh_descriptor_count != 1)
        return MACH_PORT_NULL;
    return message.port.name;
}

static int hand_off_right(mach_port_t service, mach_port_t port)
{
    struct port_exchange message = { 0 };
    if (mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
        sizeof(message), service, 2000, MACH_PORT_NULL))
        return 1;
    message = (struct port_exchange) {
        .header = {
            .msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            .msgh_size = offsetof(struct port_exchange, trailer),
            .msgh_remote_port = message.header.msgh_remote_port
        },
        .body.msgh_descriptor_count = 1,
        .port = { .name = port, .disposition = MACH_MSG_TYPE_COPY_SEND,
            .type = MACH_MSG_PORT_DESCRIPTOR }
    };
    return mach_msg(&message.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        message.header.msgh_size, 0, MACH_PORT_NULL, 2000, MACH_PORT_NULL) != 0;
}

int main(int argc, char **argv)
{
    if (argc == 3)
        return exec_child(strcmp(argv[1], "registered") == 0, argv[2][0] - '0');
    alarm(10);
    mach_port_options_t options = {
        .flags = MPO_CONTEXT_AS_GUARD | MPO_INSERT_SEND_RIGHT | MPO_IMMOVABLE_RECEIVE
    };
    mach_port_t port;
    kern_return_t result = mach_port_construct(mach_task_self(), &options, 0x1265, &port);
    printf("construct=%d\n", result);
    if (result)
        return 2;
    mach_port_t service;
    options.flags = MPO_INSERT_SEND_RIGHT;
    if (mach_port_construct(mach_task_self(), &options, 0, &service) ||
        task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, service))
        return 6;
    int failed = 0;
    // A normal bootstrap port lets an isolated child acquire the send right.
    // The parent keeps the guarded receive right alive across the child's exec.
    for (unsigned mode = 0; mode < 6; mode++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid < 0)
            return 8;
        if (pid == 0) {
            port = request_right();
            if (!MACH_PORT_VALID(port))
                return 7;
            if (mode < 4)
                return launch(argv[0], port, mode);
            kern_return_t set = mode == 4
                ? task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, port)
                : mach_ports_register(mach_task_self(), &port, 1);
            printf("mode=%u direct result=%d\n", mode, set);
            return set ? 1 : exec_child(mode == 5, mode);
        }
        failed |= hand_off_right(service, port);
        int status = 0;
        failed |= waitpid(pid, &status, 0) != pid || status != 0;
        failed |= verify_delivery(port, mode);
    }
    return failed;
}
