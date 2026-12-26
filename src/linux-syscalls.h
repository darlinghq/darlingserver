/**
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

#ifndef _DARLINGSERVER_LINUX_SYSCALLS_H_
#define _DARLINGSERVER_LINUX_SYSCALLS_H_

#include <sys/syscall.h>

// Older C libraries do not name these. The numbers are the same on every architecture Darling runs on.
#ifndef SYS_pidfd_open
	#define SYS_pidfd_open 434 // Linux 5.3
#endif
#ifndef SYS_openat2
	#define SYS_openat2 437 // Linux 5.6
#endif

#endif // _DARLINGSERVER_LINUX_SYSCALLS_H_
