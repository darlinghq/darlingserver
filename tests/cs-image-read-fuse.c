/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host helper for tests/cs-image-read-blocking.sh: a FUSE file system with one read-only file, "image", that has
 * the contents of a given file. A read made by darlingserver itself first creates <pending file>, then waits until
 * <release file> exists (at most 30 seconds) before it is answered; reads by anyone else are answered at once.
 * This stands in for a disk image mounted by a guest process, whose reads can't be answered while that process
 * waits for the server.
 *
 * Build: cc -o cs-image-read-fuse tests/cs-image-read-fuse.c $(pkg-config --cflags --libs fuse3)
 * Usage: cs-image-read-fuse <source file> <pending file> <release file> <mount point>
 */

#define FUSE_USE_VERSION 31

#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int sourceFd = -1;
static const char* pendingPath;
static const char* releasePath;

static int isServer(pid_t pid)
{
	char path[64];
	char name[32] = { 0 };
	snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ssize_t length = read(fd, name, sizeof(name) - 1);
	close(fd);
	return length > 0 && strncmp(name, "darlingserver\n", 14) == 0;
}

static void holdServerRead(void)
{
	int fd = open(pendingPath, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
	if (fd >= 0)
		close(fd);
	for (int i = 0; i < 3000 && access(releasePath, F_OK) != 0; i++) {
		struct timespec delay = { 0, 10 * 1000 * 1000 };
		nanosleep(&delay, NULL);
	}
}

static int imageGetattr(const char* path, struct stat* st, struct fuse_file_info* fi)
{
	(void)fi;
	memset(st, 0, sizeof(*st));
	if (strcmp(path, "/") == 0) {
		st->st_mode = S_IFDIR | 0755;
		st->st_nlink = 2;
		return 0;
	}
	if (strcmp(path, "/image") != 0)
		return -ENOENT;
	struct stat source;
	if (fstat(sourceFd, &source) != 0)
		return -errno;
	st->st_mode = S_IFREG | 0755;
	st->st_nlink = 1;
	st->st_size = source.st_size;
	st->st_mtim = source.st_mtim;
	return 0;
}

static int imageReaddir(const char* path, void* buffer, fuse_fill_dir_t fill, off_t offset,
	struct fuse_file_info* fi, enum fuse_readdir_flags flags)
{
	(void)offset;
	(void)fi;
	(void)flags;
	if (strcmp(path, "/") != 0)
		return -ENOENT;
	fill(buffer, ".", NULL, 0, 0);
	fill(buffer, "..", NULL, 0, 0);
	fill(buffer, "image", NULL, 0, 0);
	return 0;
}

static int imageOpen(const char* path, struct fuse_file_info* fi)
{
	if (strcmp(path, "/image") != 0)
		return -ENOENT;
	if ((fi->flags & O_ACCMODE) != O_RDONLY)
		return -EROFS;
	// every read reaches us, so the server's own reads are seen even after a guest read the same pages
	fi->direct_io = 1;
	return 0;
}

static int imageRead(const char* path, char* buffer, size_t size, off_t offset, struct fuse_file_info* fi)
{
	(void)path;
	(void)fi;
	if (isServer(fuse_get_context()->pid))
		holdServerRead();
	ssize_t length = pread(sourceFd, buffer, size, offset);
	return length < 0 ? -errno : (int)length;
}

static const struct fuse_operations operations = {
	.getattr = imageGetattr,
	.readdir = imageReaddir,
	.open = imageOpen,
	.read = imageRead,
};

int main(int argc, char** argv)
{
	if (argc != 5) {
		fprintf(stderr, "usage: %s <source file> <pending file> <release file> <mount point>\n", argv[0]);
		return 2;
	}
	sourceFd = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (sourceFd < 0) {
		perror(argv[1]);
		return 1;
	}
	pendingPath = argv[2];
	releasePath = argv[3];
	char* fuseArgs[] = { argv[0], "-f", "-o", "ro,default_permissions", argv[4], NULL };
	return fuse_main(5, fuseArgs, &operations, NULL);
}
