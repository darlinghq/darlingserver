// Copyright (C) 2026 Lubos Dolezel
//
// Messages whose receive will not be made again (duct-tape's mach_msg.c): the next caller of any task destroys the
// message, only the same task unmaps its regions, and a task that is destroyed while another one destroys its message
// leaves no pointer to its map behind.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef int boolean_t;
typedef struct map { unsigned removed; } *vm_map_t;
typedef struct kmsg { bool destroyed; vm_map_t dies_with; } *ipc_kmsg_t;
typedef struct object { unsigned references; } *ipc_object_t;
typedef int libsimple_lock_t;
struct dtape_reserved_region { uint64_t address, size; };
struct dtape_held_receive {
	struct dtape_held_receive *next;
	ipc_kmsg_t kmsg;
	ipc_object_t object;
	struct dtape_reserved_region *regions;
	size_t region_count;
	vm_map_t map;
};
#define VM_MAP_NULL ((vm_map_t) 0)
#define IKM_NULL ((ipc_kmsg_t) 0)
#define IO_NULL ((ipc_object_t) 0)
#define VM_MAP_PAGE_MASK(map) 0xfffu
#define vm_map_round_page(address, mask) (((address) + (mask)) & ~(uint64_t) (mask))

static libsimple_lock_t dtape_abandoned_receives_lock;
static struct dtape_held_receive *dtape_abandoned_receives;
static vm_map_t the_current_map;
static int failures;

static void check(bool condition, const char *what)
{
	printf("%s %s\n", condition ? "PASS" : "FAIL", what);
	failures += !condition;
}

static void libsimple_lock_lock(libsimple_lock_t *lock)
{
	if ((*lock)++ != 0) {
		check(false, "the lock is not taken twice");
	}
}
static void libsimple_lock_unlock(libsimple_lock_t *lock) { --*lock; }
static vm_map_t current_map(void) { return the_current_map; }
static void io_release(ipc_object_t object) { --object->references; }
static void vm_map_remove(vm_map_t map, uint64_t start, uint64_t end, int flags)
{
	(void) flags;
	check(start == 0x1000 && end == 0x3000, "whole pages are unmapped");
	++map->removed;
}

void dtape_map_forget_abandoned_receives(vm_map_t map);

static void ipc_kmsg_destroy(ipc_kmsg_t kmsg)
{
	check(dtape_abandoned_receives_lock == 0 && !kmsg->destroyed, "a message is destroyed once, without the lock");
	kmsg->destroyed = true;
	if (kmsg->dies_with != NULL) {
		// the task the message was for is destroyed at this moment
		dtape_map_forget_abandoned_receives(kmsg->dies_with);
	}
}

#include "abandoned_receives.inc"

static void abandon(ipc_kmsg_t kmsg, ipc_object_t object, vm_map_t map)
{
	struct dtape_held_receive *held = calloc(1, sizeof(*held));
	held->kmsg = kmsg;
	held->object = object;
	held->regions = calloc(1, sizeof(*held->regions));
	held->regions[0].address = 0x1000;
	held->regions[0].size = 0x1800;
	held->region_count = 1;
	held->map = map;
	held->next = dtape_abandoned_receives;
	dtape_abandoned_receives = held;
}

int main(void)
{
	struct map a = { 0 }, b = { 0 };
	struct object object = { 3 };

	struct kmsg first = { false, NULL };
	abandon(&first, &object, &a);
	the_current_map = &b;
	dtape_destroy_abandoned_receives();
	check(first.destroyed && object.references == 2, "another task's call destroys the message");
	check(a.removed == 0 && b.removed == 0 && dtape_abandoned_receives != NULL, "but leaves the regions");
	the_current_map = &a;
	dtape_destroy_abandoned_receives();
	check(a.removed == 1 && dtape_abandoned_receives == NULL, "a call of the same task unmaps them");

	struct kmsg second = { false, &a };
	abandon(&second, &object, &a);
	the_current_map = &b;
	dtape_destroy_abandoned_receives();
	check(second.destroyed && object.references == 1, "a message is destroyed while its task goes away");
	// a new task whose map got the same address
	a.removed = 0;
	the_current_map = &a;
	dtape_destroy_abandoned_receives();
	check(a.removed == 0, "the old regions are not unmapped in a new task with a map at the same address");
	check(dtape_abandoned_receives == NULL, "nothing is left");

	struct kmsg third = { false, NULL };
	abandon(&third, &object, &a);
	dtape_destroy_abandoned_receives();
	check(third.destroyed && a.removed == 1 && object.references == 0 && dtape_abandoned_receives == NULL,
	    "one call does both for its own task");
	return failures != 0;
}
