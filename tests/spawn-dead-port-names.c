// Copyright (C) 2026 Lubos Dolezel
#include <dlfcn.h>
#include <errno.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
typedef int (*set_registered_ports)(posix_spawnattr_t *, mach_port_t[], uint32_t);

static int check_child(void)
{
    mach_port_array_t ports;
    mach_msg_type_number_t count = 0;
    kern_return_t result = mach_ports_lookup(mach_task_self(), &ports, &count);
    if (result != KERN_SUCCESS || count < 1)
        return 2;
    mach_port_t first = ports[0];
    vm_deallocate(mach_task_self(), (vm_address_t)ports, count * sizeof(*ports));
    mach_port_type_t type = 0;
    if (MACH_PORT_VALID(first))
        mach_port_type(mach_task_self(), first, &type);
    printf("child slot=%#x type=%#x\n", first, type);
    return first != MACH_PORT_DEAD && !(type & MACH_PORT_TYPE_DEAD_NAME);
}

static int spawn_with_port(char *path, set_registered_ports set_ports, mach_port_t port,
    int expected)
{
    posix_spawnattr_t attr;
    int error = posix_spawnattr_init(&attr);
    if (error)
        return error;
    error = set_ports(&attr, &port, 1);
    if (error) {
        posix_spawnattr_destroy(&attr);
        return error;
    }

    char *args[] = { path, "child", NULL };
    pid_t pid;
    error = posix_spawn(&pid, path, NULL, &attr, args, environ);
    posix_spawnattr_destroy(&attr);
    printf("spawn port=%#x error=%d expected=%d\n", port, error, expected);
    if (error != 0)
        return error != expected;
    int status;
    return waitpid(pid, &status, 0) != pid || status != 0 || expected != 0;
}

int main(int argc, char **argv)
{
    alarm(10);
    if (argc > 1)
        return check_child();
    set_registered_ports set_ports = (set_registered_ports)dlsym(RTLD_DEFAULT,
        "posix_spawnattr_set_registered_ports_np");
    if (set_ports == NULL)
        return 2;

    mach_port_t dead_name;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_DEAD_NAME, &dead_name) != KERN_SUCCESS)
        return 3;
    int named = spawn_with_port(argv[0], set_ports, dead_name, 0);
    int literal = spawn_with_port(argv[0], set_ports, MACH_PORT_DEAD, 0);
    int invalid = spawn_with_port(argv[0], set_ports, 0x7ffe00fb, EINVAL);
    mach_port_deallocate(mach_task_self(), dead_name);
    return named || literal || invalid;
}
