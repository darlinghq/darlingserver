// Host regression for the production Registry template, native locks, and allocation failures.
#include <darlingserver/registry.hpp>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <new>
#include <stdexcept>
#include <thread>
#include <sys/wait.h>
#include <unistd.h>

static thread_local unsigned failAllocation = 0;
void* operator new(std::size_t length) {
	if (failAllocation && --failAllocation == 0) throw std::bad_alloc();
	if (void* memory = std::malloc(length ? length : 1)) return memory;
	throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

struct Entry {
	using ID = int;
	using NSID = int;
	int nativeID, namespaceID;
	DarlingServer::EternalID identity = DarlingServer::EternalIDInvalid;
	std::function<void()> onDestroy;
	Entry(int native, int namespaced): nativeID(native), namespaceID(namespaced) {}
	~Entry() { if (onDestroy) onDestroy(); }
	ID id() const noexcept { return nativeID; }
	NSID nsid() const noexcept { return namespaceID; }
	DarlingServer::EternalID eternalID() const noexcept { return identity; }
	void _setEternalID(DarlingServer::EternalID value) noexcept { identity = value; }
};
using Registry = DarlingServer::Registry<Entry>;
static unsigned checks = 0, failures = 0;
static void check(bool value, const char* description) {
	++checks;
	if (!value) ++failures;
	std::printf("%s %s\n", value ? "PASS" : "FAIL", description);
	std::fflush(stdout);
}
static bool indexed(Registry& registry, const std::shared_ptr<Entry>& entry) {
	return registry.lookupEntryByID(entry->id()) == entry &&
		registry.lookupEntryByNSID(entry->nsid()) == entry &&
		registry.lookupEntryByEternalID(entry->eternalID()) == entry;
}

static void registrationCompatibility() {
	{
		Registry registry{};
		auto original = std::make_shared<Entry>(1, 11);
		registry.registerEntry(original);
		const auto identity = original->eternalID();
		auto candidate = std::make_shared<Entry>(2, 11);
		bool called = false;
		auto returned = registry.registerIfAbsent(11, [&] {
			called = true;
			return candidate;
		});
		check(returned == original && !called && indexed(registry, original) &&
			original->eternalID() == identity && registry.size() == 1 && registry.copyEntries().size() == 1 &&
			!registry.lookupEntryByID(2) && !registry.lookupEntryByEternalID(identity + 1) &&
			candidate->eternalID() == DarlingServer::EternalIDInvalid,
			"an existing namespace ID returns its entry without invoking the factory or changing indexes");
		auto next = std::make_shared<Entry>(2, 22);
		check(registry.registerEntry(next) && indexed(registry, next) && next->eternalID() == identity + 1,
			"an existing namespace ID lookup consumes no eternal identity");
	}
	for (unsigned collision = 0; collision < 2; ++collision) {
		Registry registry{};
		auto original = std::make_shared<Entry>(1, 11);
		registry.registerEntry(original);
		const auto identity = original->eternalID();
		const bool nativeCollision = collision == 0;
		auto candidate = std::make_shared<Entry>(nativeCollision ? 1 : 2, nativeCollision ? 22 : 11);
		bool accepted = registry.registerEntry(candidate, false);
		bool otherIndexAbsent = nativeCollision ? !registry.lookupEntryByNSID(22) : !registry.lookupEntryByID(2);
		check(!accepted && indexed(registry, original) && original->eternalID() == identity &&
			registry.size() == 1 && registry.copyEntries().size() == 1 && otherIndexAbsent &&
			!registry.lookupEntryByEternalID(identity + 1) &&
			candidate->eternalID() == DarlingServer::EternalIDInvalid,
			nativeCollision ? "a native ID collision is rejected without changing indexes or candidate identity"
				: "a namespace ID collision is rejected without changing indexes or candidate identity");
		auto next = std::make_shared<Entry>(2, 22);
		check(registry.registerEntry(next) && indexed(registry, next) && next->eternalID() == identity + 1,
			nativeCollision ? "a rejected native ID collision consumes no eternal identity"
				: "a rejected namespace ID collision consumes no eternal identity");
	}
	{
		Registry registry{};
		auto original = std::make_shared<Entry>(1, 11);
		registry.registerEntry(original);
		const auto identity = original->eternalID();
		auto replacement = std::make_shared<Entry>(1, 11);
		check(registry.registerEntry(replacement, true) && indexed(registry, replacement) &&
			registry.size() == 1 && replacement->eternalID() == identity + 1,
			"successful replacement updates both ordinary indexes and publishes a new eternal identity");
		check(original->eternalID() == identity && registry.lookupEntryByEternalID(identity) == original &&
			registry.copyEntries().size() == 2,
			"successful replacement preserves the previous entry's eternal-ID mapping");
	}
}

// The worker explicitly announces its lookup boundary before the main thread
// holds the target registry lock and releases it to attempt that lookup.
static bool lookupWaits(Registry& target, const std::function<bool()>& lookup,
	const std::function<bool(const std::function<bool()>&)>& workerBody) {
	std::promise<void> ready, begin;
	std::promise<bool> done;
	auto readyEvent = ready.get_future();
	auto beginEvent = begin.get_future();
	auto completion = done.get_future();
	std::thread worker([&] {
		bool result = workerBody([&] {
			ready.set_value();
			beginEvent.wait();
			return lookup();
		});
		done.set_value(result);
	});
	readyEvent.wait();
	auto lock = target.scopedLock();
	begin.set_value();
	bool blocked = completion.wait_for(std::chrono::milliseconds(80)) == std::future_status::timeout;
	lock.unlock();
	bool result = completion.get();
	worker.join();
	return blocked && result;
}

static void scopedFactories() {
	Registry first{}, second{};
	auto one = std::make_shared<Entry>(1, 11), two = std::make_shared<Entry>(2, 22);
	first.registerEntry(one); second.registerEntry(two);
	const std::function<bool()> lookups[] = {
		[&] { return first.lookupEntryByID(1) == one; },
		[&] { return first.lookupEntryByNSID(11) == one; },
		[&] { return first.lookupEntryByEternalID(one->eternalID()) == one; },
	};
	for (const auto& lookup : lookups) {
		check(lookupWaits(first, lookup, [&](const auto& gatedLookup) {
			bool caught = false;
			try {
				first.registerIfAbsent(99, []() -> std::shared_ptr<Entry> {
					throw std::runtime_error("injected factory failure");
				});
			} catch (const std::runtime_error&) { caught = true; }
			return gatedLookup() && caught;
		}), "a throwing factory restores locking for a subsequent lookup");
	}
	check(first.size() == 1 && indexed(first, one), "factory failure preserves the original registry");
	check(lookupWaits(second, [&] { return indexed(second, two); }, [&](const auto& gatedLookup) {
		bool result = false;
		first.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
			result = gatedLookup();
			return nullptr;
		});
		return result;
	}), "a factory cannot skip another instance's native lock");
	bool reentrant = false;
	first.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
		reentrant = indexed(first, one);
		return nullptr;
	});
	check(reentrant && first.size() == 1, "a factory can look up its own existing entries without relocking");
}

static bool isolated(const std::function<bool()>& operation) {
	std::fflush(nullptr);
	pid_t child = fork();
	if (child < 0) return false;
	if (!child) {
		alarm(2);
		try { _exit(operation() ? 0 : 1); } catch (...) { _exit(1); }
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void nestedAndRelease() {
	check(isolated([] {
		Registry first{}, second{};
		auto one = std::make_shared<Entry>(1, 11), two = std::make_shared<Entry>(2, 22);
		first.registerEntry(one); second.registerEntry(two);
		bool during = false, after = false, afterThrow = false;
		first.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
			second.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
				during = indexed(first, one) && indexed(second, two);
				return nullptr;
			});
			after = indexed(first, one);
			try {
				second.registerIfAbsent(99, []() -> std::shared_ptr<Entry> { throw std::runtime_error("nested failure"); });
			} catch (const std::runtime_error&) { afterThrow = indexed(first, one); }
			return nullptr;
		});
		return during && after && afterThrow;
	}), "nested factories preserve every held instance and restore outer scope on return or throw");
	check(isolated([] {
		Registry registry{};
		bool destroyed = false, rejected = false;
		try {
			registry.registerIfAbsent(11, [&] {
				auto entry = std::make_shared<Entry>(1, 11);
				entry->onDestroy = [&] { destroyed = registry.size() == 0; };
				failAllocation = 1;
				return entry;
			});
		} catch (const std::bad_alloc&) { rejected = true; }
		failAllocation = 0;
		return rejected && destroyed && registry.size() == 0;
	}), "a rejected factory result is destroyed after the registry lock is released");
}

static void publicationFaults(bool factory, bool populated, bool replace) {
	unsigned rejected = 0;
	bool reachedNonthrowingAttempt = false;
	for (unsigned failure = 1; failure <= 20; ++failure) {
		Registry registry{};
		std::shared_ptr<Entry> original;
		if (populated) {
			original = std::make_shared<Entry>(1, 11);
			registry.registerEntry(original);
		}
		auto candidate = std::make_shared<Entry>(replace ? 1 : 2, replace ? 11 : 22);
		std::function<std::shared_ptr<Entry>()> create = [candidate] { return candidate; };
		bool failed = false, accepted = false;
		failAllocation = failure;
		try {
			accepted = factory ? registry.registerIfAbsent(candidate->nsid(), std::move(create)) == candidate
				: registry.registerEntry(candidate, replace);
		} catch (const std::bad_alloc&) { failed = true; }
		failAllocation = 0;
		if (!failed) {
			reachedNonthrowingAttempt = true;
			check(accepted && indexed(registry, candidate), "publication succeeds when no allocation is refused");
			break;
		}
		++rejected;
		bool unchanged = registry.size() == (populated ? 1 : 0) &&
			candidate->eternalID() == DarlingServer::EternalIDInvalid &&
			!registry.lookupEntryByEternalID(populated ? original->eternalID() + 1 : 0);
		if (original) unchanged = unchanged && indexed(registry, original);
		if (!replace) unchanged = unchanged && !registry.lookupEntryByID(2) && !registry.lookupEntryByNSID(22);
		check(unchanged, "an allocation failure preserves all indexes, prior values, and the unpublished identity");
		bool retried = factory ? registry.registerIfAbsent(candidate->nsid(), [candidate] { return candidate; }) == candidate
			: registry.registerEntry(candidate, replace);
		check(retried && indexed(registry, candidate) && candidate->eternalID() == (populated ? original->eternalID() + 1 : 0),
			"a failed publication consumes no identity and a clean retry publishes every index");
	}
	check(reachedNonthrowingAttempt, "allocation sweep reaches a nonthrowing publication attempt within its limit");
	check(rejected >= (replace ? 1U : 3U), "allocation injection exercises the minimum number of rejected publication attempts");
}

int main() {
	alarm(15);
	registrationCompatibility();
	scopedFactories();
	nestedAndRelease();
	publicationFaults(false, false, false);
	publicationFaults(true, false, false);
	publicationFaults(false, true, false);
	publicationFaults(true, true, false);
	publicationFaults(false, true, true);
	std::printf("%u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
