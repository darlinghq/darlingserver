/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <darlingserver/duct-tape/stubs.h>

#include <sys/proc_internal.h>
#include <sys/sysctl.h>
#include <sys/sysproto.h>
#include <sys/errno.h>
#include <kern/counter.h>
#include <kern/startup.h>

#include <stdint.h>

//
// support for XNU's sysctl core (bsd/kern/kern_newsysctl.c)
//

// the BSD kernel's security level; darlingserver has no secure levels, so it stays at the "permanently insecure" default
int securelevel = -1;

// the sysctl core only registers nodes in the earliest startup phase; darlingserver runs no startup
// phases, so the tree is registered explicitly by dtape_sysctl_init() below
startup_subsystem_id_t startup_phase = STARTUP_SUB_NONE;

// darlingserver does not track BSD credentials, so no caller counts as the super-user: reads stay open and
// nodes that are not marked CTLFLAG_ANYBODY refuse writes
int proc_suser(proc_t p) {
	dtape_stub_safe();
	return EPERM;
};

// the sysctl core only loads scalable counters; from the counters' point of view darlingserver has a single CPU
OS_OVERLOADABLE
uint64_t counter_load(scalable_counter_t* counter) {
	return __atomic_load_n((uint64_t*)*counter, __ATOMIC_RELAXED);
};

//
// the sysctl tree
//
// XNU declares its nodes in SYSCTL_NODE()/SYSCTL_PROC() definitions and links them at startup;
// darlingserver has no startup phases, so the roots are registered here explicitly. A name that is not
// registered resolves to ENOENT, which lets an emulation layer fall back to its own answer.
//

SYSCTL_NODE(, 0, sysctl, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "Sysctl internal magic");
SYSCTL_NODE(, CTL_KERN, kern, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "High kernel, proc, limits &c");

// IOKit declares nodes under these; the trees are not registered, so the names under them still
// resolve to ENOENT
SYSCTL_NODE(, CTL_HW, hw, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "hardware");
SYSCTL_EXTENSIBLE_NODE(, CTL_DEBUG, debug, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "Debugging");

// the nodes kern_newsysctl.c defines for the sysctl.* tree
extern struct sysctl_oid sysctl__sysctl_debug;
extern struct sysctl_oid sysctl__sysctl_name;
extern struct sysctl_oid sysctl__sysctl_next;
extern struct sysctl_oid sysctl__sysctl_name2oid;
extern struct sysctl_oid sysctl__sysctl_oidfmt;

void dtape_sysctl_init(void) {
	// parents are registered before their children
	sysctl_register_oid_early(&sysctl__sysctl);
	sysctl_register_oid_early(&sysctl__kern);

	sysctl_register_oid_early(&sysctl__sysctl_debug);
	sysctl_register_oid_early(&sysctl__sysctl_name);
	sysctl_register_oid_early(&sysctl__sysctl_next);
	sysctl_register_oid_early(&sysctl__sysctl_name2oid);
	sysctl_register_oid_early(&sysctl__sysctl_oidfmt);
};
