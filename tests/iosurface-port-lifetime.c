// Copyright (C) 2026 Lubos Dolezel
//
// An IOSurface exported as a Mach port keeps its registry entry for as long as a send right exists: the
// registry use outlives the exporter's own hold, importing from the port yields the same surface identity, the
// uses are counted per port, released when the last right of each port goes away, and a surface the caller does
// not hold or a descriptor that is not the surface's backing cannot be exported.
// Uses the Darling-private IOSurface service wrappers of libsystem_kernel.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern int __darling_iosurface_retain(int memory, uint32_t id_hint, uint32_t flags, uint32_t counter_offset, uint32_t *surface_id);
extern int __darling_iosurface_release(uint32_t surface_id);
extern int __darling_iosurface_create_mach_port(uint32_t surface_id, int memory, uint32_t *port_name);
extern int __darling_iosurface_port_use_count(uint32_t surface_id, uint32_t *count);
extern int fileport_makefd(mach_port_t port);

static int failures;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static int backing(const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd >= 0) {
		ftruncate(fd, 8192);
		unlink(path);
	}
	return fd;
}

static uint32_t waitForCount(uint32_t surface, uint32_t expected)
{
	uint32_t count = 99;
	for (int i = 0; i < 100; i++) {
		if (__darling_iosurface_port_use_count(surface, &count) == 0 && count == expected)
			break;
		usleep(50000);
	}
	return count;
}

int main(void)
{
	int memory = backing("/tmp/iosurface-port-test-a");
	int other = backing("/tmp/iosurface-port-test-b");
	uint32_t id = 0, otherId = 0, count = 99, port1 = 0, port2 = 0;
	CHECK(memory >= 0 && other >= 0);
	CHECK(__darling_iosurface_retain(memory, 0, 0, 0, &id) == 0 && id != 0);
	CHECK(__darling_iosurface_retain(other, 0, 0, 0, &otherId) == 0 && otherId != 0);

	// negative cases leave no use behind
	int pipes[2];
	CHECK(pipe(pipes) == 0);
	CHECK(__darling_iosurface_create_mach_port(id, other, &port1) == EINVAL && port1 == 0);
	CHECK(__darling_iosurface_create_mach_port(otherId, memory, &port1) == EINVAL && port1 == 0);
	CHECK(__darling_iosurface_create_mach_port(id, -1, &port1) == EBADF && port1 == 0);
	CHECK(__darling_iosurface_create_mach_port(id, pipes[0], &port1) == EINVAL && port1 == 0);
	CHECK(__darling_iosurface_create_mach_port(id + 1000, memory, &port1) == ENOENT && port1 == 0);
	CHECK(__darling_iosurface_port_use_count(id + 1000, &count) == ENOENT);
	CHECK(__darling_iosurface_port_use_count(id, &count) == 0 && count == 0);

	CHECK(__darling_iosurface_create_mach_port(id, memory, &port1) == 0 && port1 != 0);
	CHECK(__darling_iosurface_create_mach_port(id, memory, &port2) == 0 && port2 != 0 && port2 != port1);
	CHECK(__darling_iosurface_port_use_count(id, &count) == 0 && count == 2);

	// the exporter drops its own hold; the exported ports keep the surface, and an import reacquires it
	CHECK(__darling_iosurface_release(id) == 0);
	CHECK(__darling_iosurface_port_use_count(id, &count) == ENOENT);
	int imported = fileport_makefd(port2);
	uint32_t importedId = 0;
	CHECK(imported >= 0);
	CHECK(__darling_iosurface_retain(imported, 0, 0, 0, &importedId) == 0 && importedId == id);
	CHECK(__darling_iosurface_port_use_count(id, &count) == 0 && count == 2);

	CHECK(mach_port_deallocate(mach_task_self(), port1) == KERN_SUCCESS);
	CHECK(waitForCount(id, 1) == 1);
	CHECK(mach_port_deallocate(mach_task_self(), port2) == KERN_SUCCESS);
	CHECK(waitForCount(id, 0) == 0);
	CHECK(__darling_iosurface_release(id) == 0);
	CHECK(__darling_iosurface_port_use_count(id, &count) == ENOENT);

	if (failures == 0)
		puts("PASS");
	return failures ? 1 : 0;
}
