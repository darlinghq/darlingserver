#pragma once

#include <chrono>
#include <cstdlib>

namespace DarlingServer {

inline unsigned int parseSpinIntervalUs(const char* value) {
	if (!value)
		return 20;

	unsigned int parsed = 0;
	if (*value == '\0')
		return 20;
	for (const char* digit = value; *digit; ++digit) {
		if (*digit < '0' || *digit > '9')
			return 20;
		const unsigned int next = parsed * 10 + static_cast<unsigned int>(*digit - '0');
		if (next > 1000)
			return 20;
		parsed = next;
	}
	return parsed;
}

class SpinPolicy {
public:
	using Clock = std::chrono::steady_clock;

	explicit SpinPolicy(unsigned int intervalUs): _intervalUs(intervalUs) {}

	void listenerBecameReadable(Clock::time_point now) {
		if (_intervalUs == 0) {
			reset();
			return;
		}

		if (_havePrevious && now >= _lastReady &&
			now - _lastReady <= std::chrono::microseconds(_intervalUs)) {
			if (_shortGapCount < 3)
				++_shortGapCount;
		} else {
			_shortGapCount = 0;
		}
		_lastReady = now;
		_havePrevious = true;
		_armed = _shortGapCount >= 2;
		if (_armed)
			_deadline = now + std::chrono::microseconds(_intervalUs);
	}

	bool shouldPoll(Clock::time_point now) const {
		return _armed && now < _deadline;
	}

	void emptyPoll(Clock::time_point now) {
		if (!shouldPoll(now))
			_armed = false;
	}

private:
	void reset() {
		_havePrevious = false;
		_shortGapCount = 0;
		_armed = false;
	}

	unsigned int _intervalUs;
	unsigned int _shortGapCount = 0;
	bool _havePrevious = false;
	bool _armed = false;
	Clock::time_point _lastReady{};
	Clock::time_point _deadline{};
};

} // namespace DarlingServer
