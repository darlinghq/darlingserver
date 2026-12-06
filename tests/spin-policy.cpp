#include "server-spin.hpp"
#include <cstdio>

using DarlingServer::SpinPolicy;
using Clock = SpinPolicy::Clock;

static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (0)

int main() {
	CHECK(DarlingServer::parseSpinIntervalUs(nullptr) == 20);
	CHECK(DarlingServer::parseSpinIntervalUs("") == 20);
	CHECK(DarlingServer::parseSpinIntervalUs("0") == 0);
	CHECK(DarlingServer::parseSpinIntervalUs("1000") == 1000);
	CHECK(DarlingServer::parseSpinIntervalUs("1001") == 20);
	CHECK(DarlingServer::parseSpinIntervalUs("+1") == 20);
	CHECK(DarlingServer::parseSpinIntervalUs(" 1") == 20);
	CHECK(DarlingServer::parseSpinIntervalUs("1x") == 20);

	const auto zero = Clock::time_point{};
	SpinPolicy disabled(0);
	disabled.listenerBecameReadable(zero);
	disabled.listenerBecameReadable(zero + std::chrono::microseconds(1));
	disabled.listenerBecameReadable(zero + std::chrono::microseconds(2));
	CHECK(!disabled.shouldPoll(zero + std::chrono::microseconds(2)));

	SpinPolicy policy(20);
	policy.listenerBecameReadable(zero);
	CHECK(!policy.shouldPoll(zero)); // An isolated RPC does not spin.
	policy.listenerBecameReadable(zero + std::chrono::microseconds(20));
	CHECK(!policy.shouldPoll(zero + std::chrono::microseconds(20)));
	policy.listenerBecameReadable(zero + std::chrono::microseconds(40));
	CHECK(policy.shouldPoll(zero + std::chrono::microseconds(40)));
	CHECK(policy.shouldPoll(zero + std::chrono::microseconds(59)));
	CHECK(!policy.shouldPoll(zero + std::chrono::microseconds(60)));
	policy.emptyPoll(zero + std::chrono::microseconds(60));
	CHECK(!policy.shouldPoll(zero + std::chrono::microseconds(61)));

	SpinPolicy misses(20);
	misses.listenerBecameReadable(zero);
	misses.listenerBecameReadable(zero + std::chrono::microseconds(21));
	misses.listenerBecameReadable(zero + std::chrono::microseconds(42));
	CHECK(!misses.shouldPoll(zero + std::chrono::microseconds(42)));

	if (failures) {
		std::printf("%d check(s) failed\n", failures);
		return 1;
	}
	std::puts("spin policy: all checks passed");
	return 0;
}
