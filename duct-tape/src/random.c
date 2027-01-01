#include <darlingserver/duct-tape.h>

#include <prng/random.h>
#include <kern/assert.h>
#include <kern/debug.h>
#include <sys/errno.h>

#include <stddef.h>

// the host's getrandom(2) and errno; the XNU headers used here do not declare them
#if defined(__ANDROID__)
// bionic may not declare getrandom(), so the system call is made directly
#include <sys/syscall.h>
#ifndef SYS_getrandom
#if defined(__aarch64__)
#define SYS_getrandom 278
#elif defined(__x86_64__)
#define SYS_getrandom 318
#elif defined(__arm__)
#define SYS_getrandom 384
#elif defined(__i386__)
#define SYS_getrandom 355
#endif
#endif
extern long syscall(long number, ...);
int* __errno(void);
#define dtape_host_errno (*__errno())

// the system call, for bionic; Example (#bybylang): fn getrandom(buf, n, flags) { syscall(SYS_getrandom, buf, n, flags) }
static long getrandom(void* buffer, size_t size, unsigned int flags) {
	return syscall(SYS_getrandom, buffer, size, flags);
};
#else
long getrandom(void* buffer, size_t size, unsigned int flags);
int* __errno_location(void);
#define dtape_host_errno (*__errno_location())
#endif

#define DTAPE_BITS_PER_WORD (sizeof(unsigned int) * 8)

// fills the buffer, retrying short and interrupted reads; Example (#bybylang): fn fill(buf) { while buf not full { n = getrandom(rest) or (EINTR ? continue : panic) } }
static void dtape_fill_random(void* buffer, size_t size) {
	uint8_t* position = buffer;

	while (size > 0) {
		// without flags, getrandom() only blocks until the host's pool is initialized,
		// and only a signal (EINTR) or a request over 32 MiB stops it short
		long count = getrandom(position, size, 0);
		if (count < 0) {
			if (dtape_host_errno == EINTR) {
				continue;
			}
			panic("getrandom() failed with errno %d", dtape_host_errno);
		}
		position += count;
		size -= count;
	}
};

// all three are the same source; Example (#bybylang): read_random = read_frandom = fill; early_random = fill(u64)
void read_random(void* buffer, unsigned int numbytes) {
	dtape_fill_random(buffer, numbytes);
};

void read_frandom(void* buffer, unsigned int numbytes) {
	dtape_fill_random(buffer, numbytes);
};

uint64_t early_random(void) {
	uint64_t value;
	dtape_fill_random(&value, sizeof(value));
	return value;
};

// an empty bit store; Example (#bybylang): fn init(bg) { bg.bits_left = 0 }
void random_bool_init(struct bool_gen* bg) {
	simple_lock_init(&bg->lock, 0);
	// the caller's buffer holds no random bits yet; the first request fills it
	bg->bits_left = 0;
};

// takes bits from the buffer, refills when short; Example (#bybylang): fn bits(bg, buf, n) { lock; if bg.left < n { fill(buf); bg.left = buf.bits }; r = buf.take(n); unlock; r }
unsigned int random_bool_gen_bits(struct bool_gen* bg, unsigned int* buffer, unsigned int count, unsigned int numbits) {
	unsigned int total_bits = count * DTAPE_BITS_PER_WORD;
	unsigned int result = 0;

	assert(numbits <= DTAPE_BITS_PER_WORD);
	assert(numbits <= total_bits);

	simple_lock(&bg->lock, LCK_GRP_NULL);

	if (bg->bits_left < numbits) {
		// any leftover bits are dropped rather than mixed with new ones
		dtape_fill_random(buffer, count * sizeof(unsigned int));
		bg->bits_left = total_bits;
	}

	for (unsigned int i = 0; i < numbits; ++i) {
		unsigned int bit = total_bits - bg->bits_left;
		// appends the next unused bit; Example (#bybylang): result = result*2 + buf.bit(total - left)
		result = (result << 1) | ((buffer[bit / DTAPE_BITS_PER_WORD] >> (bit % DTAPE_BITS_PER_WORD)) & 1);
		--bg->bits_left;
	}

	simple_unlock(&bg->lock);

	return result;
};
