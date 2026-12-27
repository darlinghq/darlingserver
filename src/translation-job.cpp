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

#include <darlingserver/translation-job.hpp>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <pthread.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using DarlingServer::TranslationJob;

namespace {
	const char recordSuffix[] = ".used";

	bool endsWith(const std::string& string, const std::string& end) {
		return string.size() > end.size() && string.compare(string.size() - end.size(), end.size(), end) == 0;
	};

	std::string firstLine(const std::string& path) {
		std::ifstream file(path);
		std::string line;
		std::getline(file, line);
		return line;
	};

	// What the process has in memory in bytes, without files, which the kernel can drop; 0 if it cannot be told
	uint64_t residentMemory(pid_t pid) {
		std::ifstream file("/proc/" + std::to_string(pid) + "/status");
		uint64_t total = 0;
		for (std::string line; std::getline(file, line); ) {
			if (line.compare(0, 8, "RssAnon:") == 0) {
				total += strtoull(line.c_str() + 8, nullptr, 10) * 1024;
			} else if (line.compare(0, 9, "RssShmem:") == 0) {
				total += strtoull(line.c_str() + 9, nullptr, 10) * 1024;
			}
		}
		return total;
	};

	bool turnedOff(const char* variable) {
		const char* value = getenv(variable);
		return value && strcmp(value, "0") == 0;
	};
};

TranslationJob::TranslationJob(Settings settings):
	_settings(std::move(settings))
	{};

TranslationJob::Settings TranslationJob::settingsFor(const std::string& prefix, const std::string& libexecPath, uid_t uid) {
	Settings settings;
	settings.translator = libexecPath + "/lib/darling-aot";
	settings.directory = prefix + "/private/var/db/darling-jit/" + std::to_string(uid);
	return settings;
};

bool TranslationJob::onBattery(const std::string& powerSupplies) {
	DIR* directory = opendir(powerSupplies.c_str());
	bool battery = false, mains = false;

	if (!directory) {
		return false;
	}
	while (struct dirent* entry = readdir(directory)) {
		if (entry->d_name[0] == '.') {
			continue;
		}
		const std::string supply = powerSupplies + "/" + entry->d_name;
		if (firstLine(supply + "/type") == "Battery") {
			// "Device" is the battery of a mouse or the like
			battery = battery || (firstLine(supply + "/scope") != "Device" && firstLine(supply + "/status") == "Discharging");
		} else {
			mains = mains || firstLine(supply + "/online") == "1";
		}
	}
	closedir(directory);
	return battery && !mains;
};

uint64_t TranslationJob::availableMemory(const std::string& memoryInformation) {
	const char name[] = "MemAvailable:";
	std::ifstream file(memoryInformation);
	for (std::string line; std::getline(file, line); ) {
		if (line.compare(0, sizeof(name) - 1, name) == 0) {
			return strtoull(line.c_str() + sizeof(name) - 1, nullptr, 10) * 1024;
		}
	}
	return 0;
};

pid_t TranslationJob::_spawn() const {
	const char* const arguments[] = { _settings.translator.c_str(), "--update", _settings.directory.c_str(), nullptr };
	const pid_t server = getpid();
	const pid_t pid = fork();

	if (pid != 0) {
		return pid;
	}

	// The server has other threads: only async-signal-safe calls from here on.

	// End with the thread that started us, which runs for as long as the server does
	if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != server) {
		_exit(1);
	}

	for (int sig = 1; sig < NSIG; ++sig) {
		if (sig != SIGKILL && sig != SIGSTOP) {
			signal(sig, SIG_DFL);
		}
	}
	sigset_t none;
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, nullptr);

	const int null = open("/dev/null", O_RDWR);
	if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0) {
		_exit(1);
	}
#ifdef SYS_close_range
	// before Linux 5.9 only those that are not closed on exec stay open
	syscall(SYS_close_range, 3, ~0U, 0);
#endif

	// out of the way of everything else
	setpriority(PRIO_PROCESS, 0, 19);
	const struct sched_param parameters = {};
	sched_setscheduler(0, SCHED_BATCH, &parameters);
	syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, 3 << 13 /* IOPRIO_CLASS_IDLE */);
	const struct rlimit noCore = { 0, 0 };
	setrlimit(RLIMIT_CORE, &noCore);

	execv(arguments[0], const_cast<char* const*>(arguments));
	_exit(127);
};

TranslationJob::Result TranslationJob::check() {
	std::map<std::string, uint64_t> records;
	const time_t now = time(nullptr);
	bool grown = false, changing = false;

	DIR* directory = opendir(_settings.directory.c_str());
	if (!directory) {
		return Result::Nothing;
	}
	while (struct dirent* entry = readdir(directory)) {
		struct stat info;
		if (!endsWith(entry->d_name, recordSuffix) || fstatat(dirfd(directory), entry->d_name, &info, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !S_ISREG(info.st_mode) || info.st_size <= 0) {
			continue;
		}
		const uint64_t size = static_cast<uint64_t>(info.st_size);
		const auto started = _started.find(entry->d_name);
		grown = grown || started == _started.end() || size > started->second + started->second / 5;
		changing = changing || std::chrono::seconds(now - info.st_mtime) < _settings.quiet;
		records[entry->d_name] = size;
	}
	closedir(directory);

	if (_settings.turnedOff()) {
		// Once it is on again the translator looks whether anything is missing
		_started.clear();
		_waiting.reset();
		return Result::TurnedOff;
	}
	if (!grown) {
		_waiting.reset();
		return Result::Nothing;
	}
	if (changing) {
		const auto time = std::chrono::steady_clock::now();
		if (!_waiting) {
			_waiting = time;
		}
		if (time - *_waiting < _settings.patience) {
			return Result::TooEarly;
		}
	}
	if (onBattery(_settings.powerSupplies)) {
		return Result::OnBattery;
	}
	if (availableMemory(_settings.memoryInformation) < _settings.memoryLimit + _settings.spareMemory) {
		return Result::LittleMemory;
	}

	// Also if it fails: another try only when there is more to translate
	_started = std::move(records);
	_waiting.reset();

	const pid_t pid = _spawn();
	if (pid < 0) {
		return Result::Failed;
	}

	const auto deadline = std::chrono::steady_clock::now() + _settings.timeLimit;
	Result stopped = Result::Failed;
	while (true) {
		int status = 0;
		const pid_t waited = waitpid(pid, &status, WNOHANG);
		if (waited == pid) {
			if (stopped == Result::TurnedOff) {
				_started.clear();
			}
			return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? Result::Finished : stopped;
		} else if (waited < 0 && errno != EINTR) {
			return Result::Failed;
		}
		if (stopped == Result::Failed) {
			if (std::chrono::steady_clock::now() >= deadline) {
				stopped = Result::TooSlow;
			} else if (residentMemory(pid) > _settings.memoryLimit) {
				stopped = Result::TooBig;
			} else if (_settings.turnedOff()) {
				stopped = Result::TurnedOff;
			}
			if (stopped != Result::Failed) {
				kill(pid, SIGKILL);
			}
		}
		std::this_thread::sleep_for(_settings.watchInterval);
	}
};

void TranslationJob::start(Settings settings) {
	if (turnedOff("DARLING_ARM64_AOT") || turnedOff("DARLING_ARM64_PERSISTENT_CACHE") || access(settings.translator.c_str(), X_OK) != 0) {
		return;
	}

	// The server's signals are not for this thread; it takes over the mask it is started with.
	sigset_t all, before;
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &before);
	std::thread([job = TranslationJob(std::move(settings))]() mutable {
		while (true) {
			std::this_thread::sleep_for(job._settings.interval);
			job.check();
		}
	}).detach();
	pthread_sigmask(SIG_SETMASK, &before, nullptr);
};
