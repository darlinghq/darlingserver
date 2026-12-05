#ifndef _DARLINGSERVER_DUCT_TAPE_LOG_H_
#define _DARLINGSERVER_DUCT_TAPE_LOG_H_

#include <darlingserver/duct-tape/types.h>

__attribute__((format(printf, 2, 3)))
extern void dtape_log(dtape_log_level_t level, const char* format, ...);

#define dtape_log_debug(format, ...) dtape_log(dtape_log_level_debug, format, ## __VA_ARGS__)
#define dtape_log_info(format, ...) dtape_log(dtape_log_level_info, format, ## __VA_ARGS__)
#define dtape_log_warning(format, ...) dtape_log(dtape_log_level_warning, format, ## __VA_ARGS__)
#define dtape_log_error(format, ...) dtape_log(dtape_log_level_error, format, ## __VA_ARGS__)

// for a message that a hot path can emit millions of times: logs the first DTAPE_LOG_LIMITED_FIRST occurrences at this call site,
// then every DTAPE_LOG_LIMITED_EVERY-th one, each with its running count appended. `format` must be a string literal.
#define DTAPE_LOG_LIMITED_FIRST 8
#define DTAPE_LOG_LIMITED_EVERY 100000

#define dtape_log_limited(level, format, ...) do { \
		static unsigned long dtape_log_limited_count; \
		unsigned long dtape_log_limited_n = __atomic_add_fetch(&dtape_log_limited_count, 1, __ATOMIC_RELAXED); \
		if (dtape_log_limited_n <= DTAPE_LOG_LIMITED_FIRST || dtape_log_limited_n % DTAPE_LOG_LIMITED_EVERY == 0) { \
			dtape_log(level, format " (occurrence %lu at this call site)", ## __VA_ARGS__, dtape_log_limited_n); \
		} \
	} while (0)

#define dtape_log_warning_limited(format, ...) dtape_log_limited(dtape_log_level_warning, format, ## __VA_ARGS__)

#endif // _DARLINGSERVER_DUCT_TAPE_LOG_H_
