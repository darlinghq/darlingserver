/* Copyright (C) 2026 Lubos Dolezel */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

extern char** environ;

int main(int argc, char** argv)
{
	const int seals = F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK;
	uint32_t magic = 0;
	char marker[16] = {};
	int contents;
	if (argc != 2 || strcmp(argv[0], "darling-enrolled-loader") != 0
			|| strcmp(argv[1], "/Applications/Enrolled.app/Contents/MacOS/Owned") != 0
			|| environ[0] || getpid() != 1 || getuid() != 61010 || getgid() != 61011)
		return 10;
	int actual = fcntl(3, F_GET_SEALS);
	if (actual < 0 || (actual & seals) != seals || pread(3, &magic, sizeof(magic), 0) != sizeof(magic)
			|| magic != 0xfeedfacf)
		return 11;
	for (int fd = 4; fd < 128; ++fd) {
		if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
			return 12;
	}
	if (access("/proc/1/status", R_OK) != 0 || access("/Volumes/SystemRoot", F_OK) == 0
			|| access("/usr/libexec/shellspawn", F_OK) == 0)
		return 13;
	contents = open("/private/var/db/darling/container-data/Data/marker", O_RDONLY | O_CLOEXEC);
	if (contents < 0 || read(contents, marker, sizeof(marker)) != 10 || memcmp(marker, "owned-data", 10) != 0)
		return 14;
	close(contents);
	return 37;
}
