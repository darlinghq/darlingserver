// Copyright (C) 2026 Lubos Dolezel
//
// Runs readInnermostNSpid(), probeThreadByNSID() and scanThreadByNSID() of src/thread.cpp, cut out by
// tests/host/extract-static.sh into the file named by THREAD_ID_LOOKUP_INC, against the real threads
// of a child process. Where user namespaces are allowed the child runs in a new PID namespace, so its
// threads have different IDs there than here, as guest threads have for darlingserver.
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include THREAD_ID_LOOKUP_INC

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static const int threadCount = 6;
static int reportFD;

static void* parkedThread(void*) {
	pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
	if (write(reportFD, &tid, sizeof(tid)) != sizeof(tid)) {
		_exit(1);
	}
	for (;;) {
		pause();
	}
	return nullptr;
}

// the child: reports the IDs of its extra threads as it sees them, then waits to be killed
static void runChild() {
	for (int i = 0; i < threadCount; i++) {
		pthread_t thread;
		if (pthread_create(&thread, nullptr, parkedThread, nullptr) != 0) {
			_exit(1);
		}
	}
	for (;;) {
		pause();
	}
}

static bool readFull(int fd, void* buffer, size_t size) {
	char* p = static_cast<char*>(buffer);
	while (size > 0) {
		ssize_t n = read(fd, p, size);
		if (n <= 0) {
			if (n < 0 && errno == EINTR) {
				continue;
			}
			return false;
		}
		p += n;
		size -= n;
	}
	return true;
}

int main() {
	int ids[2];
	int pidPipe[2];
	if (pipe(ids) != 0 || pipe(pidPipe) != 0) {
		std::perror("pipe");
		return 1;
	}
	reportFD = ids[1];

	// the outer child makes the namespaces and forks the child whose threads we look up
	pid_t outer = fork();
	if (outer == 0) {
		bool newNamespace = unshare(CLONE_NEWUSER | CLONE_NEWPID) == 0;
		pid_t inner = fork();
		if (inner == 0) {
			runChild();
		}
		int namespaced = newNamespace ? 1 : 0;
		if (write(pidPipe[1], &inner, sizeof(inner)) != sizeof(inner) || write(pidPipe[1], &namespaced, sizeof(namespaced)) != sizeof(namespaced)) {
			_exit(1);
		}
		int status;
		waitpid(inner, &status, 0);
		_exit(0);
	}
	close(ids[1]);
	close(pidPipe[1]);

	pid_t child = -1;
	int namespaced = 0;
	if (!readFull(pidPipe[0], &child, sizeof(child)) || !readFull(pidPipe[0], &namespaced, sizeof(namespaced)) || child <= 0) {
		std::printf("FAIL child did not start\n");
		return 1;
	}
	std::vector<pid_t> nsids(threadCount);
	for (int i = 0; i < threadCount; i++) {
		if (!readFull(ids[0], &nsids[i], sizeof(pid_t))) {
			std::printf("FAIL child thread did not report\n");
			kill(child, SIGKILL);
			return 1;
		}
	}
	std::printf("NOTE %s\n", namespaced ? "child in its own PID namespace" : "user namespaces not allowed; child shares our PID namespace");

	// the expected answer, from the task directory listing
	std::map<pid_t, pid_t> hostByNS;
	for (const auto& entry: std::filesystem::directory_iterator("/proc/" + std::to_string(child) + "/task")) {
		pid_t host = std::stoi(entry.path().filename().string());
		std::ifstream status(entry.path() / "status");
		std::string line;
		while (std::getline(status, line)) {
			if (line.rfind("NSpid:", 0) == 0) {
				hostByNS[std::stoi(line.substr(line.find_last_of('\t') + 1))] = host;
			}
		}
	}

	auto none = [](pid_t) { return false; };
	bool allFound = true, probeAllFound = true, nearFound = true, differ = false;
	for (pid_t nsid: nsids) {
		if (hostByNS.count(nsid) == 0) {
			allFound = false;
			continue;
		}
		pid_t host = hostByNS[nsid];
		differ = differ || host != nsid;
		if (readInnermostNSpid("/proc/" + std::to_string(child) + "/task/" + std::to_string(host) + "/status") != nsid) {
			allFound = false;
		}
		if (probeThreadByNSID(child, nsid, host - nsid, none) != host) {
			probeAllFound = false;
		}
		// a thread a little above the prediction is still found without listing the threads
		if (probeThreadByNSID(child, nsid, host - nsid - (THREAD_ID_PROBE_WINDOW - 1), none) != host) {
			nearFound = false;
		}
	}
	CHECK(allFound, "readInnermostNSpid gives the ID each thread has in its own namespace");
	if (namespaced) {
		CHECK(differ, "the child's threads have other IDs in its namespace than here");
	}
	CHECK(probeAllFound, "probe finds each thread at the predicted ID");
	CHECK(nearFound, "probe finds a thread at the end of its window");

	pid_t nsid = nsids[0];
	pid_t host = hostByNS[nsid];
	pid_t offset = host - nsid;
	CHECK(probeThreadByNSID(child, nsid, offset + 1, none) == -1, "probe does not look below the predicted ID");
	CHECK(probeThreadByNSID(child, nsid, offset - THREAD_ID_PROBE_WINDOW, none) == -1, "probe does not look past its window");
	CHECK(scanThreadByNSID(child, nsid, offset + 1000, none) == host, "scan finds a thread far from the prediction");
	CHECK(scanThreadByNSID(child, nsid, offset + 1, none) == host, "scan looks at IDs below the probe window");
	CHECK(scanThreadByNSID(child, nsid, offset, none) == -1, "scan leaves out the IDs the probe tried");

	auto registered = [host](pid_t id) { return id == host; };
	CHECK(probeThreadByNSID(child, nsid, offset, registered) == -1, "probe skips a registered thread");
	CHECK(scanThreadByNSID(child, nsid, offset + 1000, registered) == -1, "scan skips a registered thread");

	pid_t missing = 1;
	while (hostByNS.count(missing)) {
		missing++;
	}
	CHECK(probeThreadByNSID(child, missing, offset, none) == -1, "probe finds no thread for an unused ID");
	CHECK(scanThreadByNSID(child, missing, offset + 1000, none) == -1, "scan finds no thread for an unused ID");
	CHECK(readInnermostNSpid("/proc/" + std::to_string(child) + "/task/0/status") == -1, "a missing status file reads as -1");
	CHECK(probeThreadByNSID(child, -THREAD_ID_PROBE_WINDOW, 0, none) == -1, "probe ignores IDs that are not positive");

	kill(child, SIGKILL);
	int status;
	waitpid(outer, &status, 0);

	std::printf("%s\n", fails ? "FAILED" : "ALL PASS");
	return fails ? 1 : 0;
}
