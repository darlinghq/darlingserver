// Copyright (C) 2026 Lubos Dolezel
// When the translation job starts the translator, how it stops it, and that the translator ends with the server.
// Usage: translation_job_test <private directory>
#include "../../src/translation-job.cpp"

#include <cassert>
#include <iostream>
#include <utime.h>

using namespace std::chrono_literals;
using Result = TranslationJob::Result;

static int failures;
#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			std::cout << "FAIL line " << __LINE__ << ": " #condition << std::endl; \
			failures++; \
		} \
	} while (0)

static void write(const std::string& path, const std::string& text, time_t age = 0) {
	std::ofstream(path) << text;
	const struct utimbuf times = { time(nullptr) - age, time(nullptr) - age };
	utime(path.c_str(), &times);
}

static void script(const std::string& path, const std::string& body) {
	write(path, "#!/bin/sh\n" + body + "\n");
	chmod(path.c_str(), 0700);
}

static bool runs(pid_t pid) {
	return firstLine("/proc/" + std::to_string(pid) + "/stat").find(") Z ") == std::string::npos && kill(pid, 0) == 0;
}

int main(int argc, char** argv) {
	assert(argc == 2);
	const std::string root = argv[1], records = root + "/records", power = root + "/power", log = root + "/log";
	mkdir(records.c_str(), 0700);
	mkdir(power.c_str(), 0700);
	mkdir((power + "/BAT0").c_str(), 0700);
	mkdir((power + "/AC").c_str(), 0700);

	TranslationJob::Settings settings;
	settings.translator = root + "/translator";
	settings.directory = records;
	settings.powerSupplies = power;
	settings.quiet = 10s;
	settings.watchInterval = 5ms;
	settings.controlGroups = root + "/groups";
	const std::string logs = "echo \"$@\" >> " + log + "\n";
	script(settings.translator, logs + "[ ! -e /proc/$$/fd/200 ] && [ $(nice) = 19 ] && [ $(cat /proc/$$/oom_score_adj) = 1000 ] || exit 3");

	// a descriptor that must not reach the translator
	const int extra = fcntl(STDOUT_FILENO, F_DUPFD, 200);
	CHECK(extra == 200);
	{
		TranslationJob::Settings missing = settings;
		missing.directory = root + "/none";
		CHECK(TranslationJob(missing).check() == Result::Nothing);
	}
	TranslationJob job(settings);
	CHECK(job.check() == Result::Nothing);
	write(records + "/program.cache", "x", 60);
	write(records + "/empty.used", "", 60);
	CHECK(job.check() == Result::Nothing);
	write(records + "/a.used", std::string(1000, 'a'));
	CHECK(job.check() == Result::TooEarly);
	write(records + "/a.used", std::string(1000, 'a'), 60);

	write(power + "/BAT0/type", "Battery");
	write(power + "/BAT0/status", "Discharging");
	write(power + "/AC/type", "Mains");
	write(power + "/AC/online", "0");
	CHECK(job.check() == Result::OnBattery);
	write(power + "/BAT0/scope", "Device");
	CHECK(!TranslationJob::onBattery(power));
	write(power + "/BAT0/scope", "System");
	CHECK(TranslationJob::onBattery(power));
	write(power + "/AC/online", "1");
	CHECK(!TranslationJob::onBattery(power));
	CHECK(!TranslationJob::onBattery(root + "/none"));

	{
		TranslationJob::Settings other = settings;
		other.memoryInformation = root + "/meminfo";
		CHECK(TranslationJob(other).check() == Result::LittleMemory); // it cannot be told
		// 1 GiB, 64 MiB and 160 bytes for each of the record
		write(other.memoryInformation, "MemTotal: 8000000 kB\nMemAvailable:    1114268 kB\nBuffers: 5 kB\n");
		CHECK(TranslationJob(other).check() == Result::LittleMemory);
		other = settings;
		other.turnedOff = [] { return true; };
		CHECK(TranslationJob(other).check() == Result::TurnedOff);
	}
	CHECK(TranslationJob::availableMemory("/proc/meminfo") > 0);
	settings.memoryInformation = root + "/meminfo";
	write(settings.memoryInformation, "MemTotal: 8000000 kB\nMemAvailable:    1114269 kB\nBuffers: 5 kB\n");
	job = TranslationJob(settings);
	CHECK(firstLine(log).empty());
	CHECK(job.check() == Result::Finished);
	CHECK(firstLine(log) == "--update " + records);
	CHECK(job.check() == Result::Nothing);
	write(settings.memoryInformation, "MemAvailable: 8000000 kB\n");
	write(records + "/a.used", std::string(1200, 'a'), 60);
	CHECK(job.check() == Result::Nothing);
	write(records + "/a.used", std::string(1201, 'a'), 60);
	CHECK(job.check() == Result::Finished);
	write(records + "/b.used", "b", 60);
	CHECK(job.check() == Result::Finished);

	// A large record needs more, up to the limit.
	write(settings.memoryInformation, "MemAvailable: 2000000 kB\n");
	write(records + "/large.used", "");
	const auto grow = [&](off_t size) {
		const std::string path = records + "/large.used";
		const struct utimbuf times = { time(nullptr) - 60, time(nullptr) - 60 };
		return truncate(path.c_str(), size) == 0 && utime(path.c_str(), &times) == 0;
	};
	CHECK(grow(6176776));
	CHECK(TranslationJob(settings).check() == Result::LittleMemory);
	write(settings.memoryInformation, "MemAvailable: 2621440 kB\n");
	CHECK(TranslationJob(settings).check() == Result::Finished);
	CHECK(grow(600000000));
	CHECK(TranslationJob(settings).check() == Result::Finished);
	write(settings.memoryInformation, "MemAvailable: 2621439 kB\n");
	CHECK(TranslationJob(settings).check() == Result::LittleMemory);
	unlink((records + "/large.used").c_str());

	// Limits of control groups
	{
		const std::string groups = settings.controlGroups, inner = groups + "/outer/inner", membership = root + "/membership";
		const uint64_t gibibyte = 1ull << 30;
		const auto left = [&] { return TranslationJob::availableGroupMemory(groups, membership); };
		mkdir(groups.c_str(), 0700);
		mkdir((groups + "/outer").c_str(), 0700);
		mkdir(inner.c_str(), 0700);
		CHECK(!left()); // no such file
		write(membership, "12:memory:/outer/inner\n");
		CHECK(!left()); // version 1 only
		write(membership, "0::/outer/inner\n");
		CHECK(!left()); // no limits
		write(inner + "/memory.max", "max\n");
		write(inner + "/memory.high", "max\n");
		write(inner + "/memory.current", "1000\n");
		CHECK(!left());
		write(groups + "/outer/memory.max", std::to_string(8 * gibibyte) + "\n");
		write(groups + "/outer/memory.current", std::to_string(7 * gibibyte) + "\n");
		CHECK(left() == gibibyte);
		write(groups + "/outer/memory.stat", "anon 5\ninactive_file 100\nactive_file 50\nfile 1000\nslab_reclaimable 7\nslab 2000\n");
		CHECK(left() == gibibyte + 157);
		write(groups + "/outer/memory.stat", "active_file " + std::to_string(9 * gibibyte) + "\n");
		CHECK(left() == 8 * gibibyte); // never more than the limit
		write(groups + "/outer/memory.stat", "inactive_file 157\n");
		write(inner + "/memory.high", "3000\n");
		CHECK(left() == 2000u);
		write(inner + "/memory.max", "2500\n");
		CHECK(left() == 1500u);
		write(inner + "/memory.max", "500\n");
		CHECK(left() == 0u);
		write(membership, "0::/outer\n");
		CHECK(left() == gibibyte + 157);
		write(membership, "0::/\n");
		CHECK(!left());
		write(membership, "0::/../elsewhere\n");
		CHECK(!left());
		write(groups + "/memory.max", "70\n");
		write(groups + "/memory.current", "30\n");
		CHECK(left() == 40u);
		unlink((groups + "/memory.max").c_str());

		// The limit counts even if the system has enough.
		TranslationJob::Settings other = settings;
		write(other.memoryInformation, "MemAvailable: 8000000 kB\n");
		other.controlGroup = membership;
		write(membership, "0::/outer\n");
		CHECK(TranslationJob(other).check() == Result::LittleMemory);
		write(groups + "/outer/memory.current", std::to_string(6 * gibibyte) + "\n");
		CHECK(TranslationJob(other).check() == Result::Finished);

		// Others need the memory while it runs: it stops, and tries again when there is enough and some time has passed.
		const std::string marker = root + "/started", current = groups + "/outer/memory.current";
		script(settings.translator, "echo " + std::to_string(8 * gibibyte - gibibyte / 2 + 1000) + " > " + current + ".new; mv " + current + ".new " +
			current + "\n: > " + marker + "\nexec sleep 600");
		other.patience = 300ms;
		job = TranslationJob(other);
		CHECK(job.check() == Result::LittleMemory);
		CHECK(access(marker.c_str(), F_OK) == 0);
		unlink(marker.c_str());
		script(settings.translator, logs + ": > " + marker);
		write(current, std::to_string(gibibyte) + "\n");
		CHECK(job.check() == Result::LittleMemory);
		CHECK(access(marker.c_str(), F_OK) != 0);
		std::this_thread::sleep_for(310ms);
		CHECK(job.check() == Result::Finished);
		CHECK(access(marker.c_str(), F_OK) == 0);
		CHECK(job.check() == Result::Nothing);
	}

	// Records that change all the time hold it up only for a while, each time anew.
	settings.patience = 300ms;
	job = TranslationJob(settings);
	for (int i = 0; i < 2; ++i) {
		write(records + "/d.used", std::string(100 + 100 * i, 'd'));
		CHECK(job.check() == Result::TooEarly);
		CHECK(job.check() == Result::TooEarly);
		std::this_thread::sleep_for(310ms);
		CHECK(job.check() == Result::Finished);
		write(records + "/d.used", std::string(101 + 100 * i, 'd'));
		CHECK(job.check() == Result::Nothing);
	}
	unlink((records + "/d.used").c_str());

	// Large ones do not wait, first at a certain size and then each time one has grown by half.
	settings.earlySize = 2000;
	settings.patience = 60s;
	job = TranslationJob(settings);
	CHECK(job.check() == Result::Finished); // those that are there and do not change
	for (const auto& [size, result] : { std::pair(1999, Result::TooEarly), std::pair(2000, Result::Finished), std::pair(2300, Result::Nothing),
	                                    std::pair(2999, Result::TooEarly), std::pair(3000, Result::Finished), std::pair(3000, Result::Nothing) }) {
		write(records + "/e.used", std::string(size, 'e'));
		CHECK(job.check() == result);
	}
	unlink((records + "/e.used").c_str());

	// a failure is not tried again until there is more to do
	script(settings.translator, "exit 1");
	write(records + "/c.used", "c", 60);
	CHECK(job.check() == Result::Failed);
	CHECK(job.check() == Result::Nothing);

	const std::string pidFile = root + "/pid";
	script(settings.translator, "echo $$ > " + pidFile + "\nexec sleep 600");
	settings.timeLimit = 300ms;
	CHECK(TranslationJob(settings).check() == Result::TooSlow);
	CHECK(!runs(atoi(firstLine(pidFile).c_str())));

	settings.timeLimit = 60s;
	settings.turnedOff = [&] { return access(pidFile.c_str(), F_OK) == 0; };
	unlink(pidFile.c_str());
	CHECK(TranslationJob(settings).check() == Result::TurnedOff);

	// Turned off while it runs or later, and on again: it starts once more.
	{
		bool off = false;
		TranslationJob::Settings other = settings;
		other.turnedOff = [&] { return off || access(pidFile.c_str(), F_OK) == 0; };
		job = TranslationJob(other);
		unlink(pidFile.c_str());
		CHECK(job.check() == Result::TurnedOff);
		CHECK(job.check() == Result::TurnedOff);
		unlink(pidFile.c_str());
		script(settings.translator, "exit 0");
		CHECK(job.check() == Result::Finished);
		CHECK(job.check() == Result::Nothing);
		off = true;
		CHECK(job.check() == Result::TurnedOff);
		off = false;
		CHECK(job.check() == Result::Finished);
	}

	settings.turnedOff = [] { return false; };
	settings.memoryLimit = 64 << 20;
	script(settings.translator, "exec python3 -I -c 'import time; a = bytearray(200 << 20); a[::4096] = a[::4096]; time.sleep(600)'");
	CHECK(TranslationJob(settings).check() == Result::TooBig);

	settings.translator = root + "/none";
	CHECK(TranslationJob(settings).check() == Result::Failed);

	// The server is killed: the translator goes with it.
	settings.translator = root + "/translator";
	script(settings.translator, "echo $$ > " + pidFile + ".tmp; mv " + pidFile + ".tmp " + pidFile + "\nexec sleep 600");
	unlink(pidFile.c_str());
	settings.interval = 10ms;
	const pid_t server = fork();
	if (server == 0) {
		TranslationJob::start(settings);
		sigset_t mask;
		pthread_sigmask(SIG_SETMASK, nullptr, &mask);
		if (sigismember(&mask, SIGTERM)) {
			_exit(1);
		}
		sleep(60);
		_exit(0);
	}
	for (int i = 0; i < 1000 && firstLine(pidFile).empty(); i++) {
		std::this_thread::sleep_for(10ms);
	}
	const pid_t translator = atoi(firstLine(pidFile).c_str());
	CHECK(translator > 0 && runs(translator));
	kill(server, SIGKILL);
	waitpid(server, nullptr, 0);
	for (int i = 0; i < 500 && runs(translator); i++) {
		std::this_thread::sleep_for(10ms);
	}
	CHECK(translator > 0 && !runs(translator));

	// turned off
	setenv("DARLING_ARM64_AOT", "0", 1);
	unlink(pidFile.c_str());
	TranslationJob::start(settings);
	std::this_thread::sleep_for(300ms);
	CHECK(firstLine(pidFile).empty());

	close(extra);
	if (!failures) {
		std::cout << "PASS" << std::endl;
	}
	return failures != 0;
}
