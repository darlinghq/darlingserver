/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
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

#define _GNU_SOURCE
#include <darlingserver/rpc-ring.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

int dserver_rpc_ring_create(struct dserver_rpc_ring_pair** out)
{
	int fd = memfd_create("darling-rpc-ring", MFD_ALLOW_SEALING | MFD_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}

	const int seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
	if (ftruncate(fd, sizeof(struct dserver_rpc_ring_pair)) < 0 || fcntl(fd, F_ADD_SEALS, seals) < 0) {
		int error = errno;
		close(fd);
		return -error;
	}

	void* mapping = mmap(NULL, sizeof(struct dserver_rpc_ring_pair), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (mapping == MAP_FAILED) {
		int error = errno;
		close(fd);
		return -error;
	}

	// A new memfd is zero-filled. The fd can now be sent through SCM_RIGHTS.
	*out = mapping;
	return fd;
}
