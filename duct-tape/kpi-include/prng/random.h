#ifndef _PRNG_RANDOM_H_
#define _PRNG_RANDOM_H_

// the kernel random number interface for the XNU code compiled into darlingserver.
// it keeps the entry points kernel code calls, but every random byte comes from the
// host's getrandom(2); darlingserver has no random number generator of its own.

#include <sys/cdefs.h>
#include <stdint.h>
#include <kern/simple_lock.h>

__BEGIN_DECLS

// fill a buffer with random bytes suitable for cryptographic use
void read_random(void* buffer, unsigned int numbytes);

// fill a buffer with random bytes for uses that only need them to be unpredictable;
// served by the same source as read_random()
void read_frandom(void* buffer, unsigned int numbytes);

// a random 64-bit value; usable at any time, including during startup
uint64_t early_random(void);

// a generator of individual random bits for callers that need many of them (e.g. IPC name permutation).
// the caller owns the word buffer that keeps the unused random bits between calls.
struct bool_gen {
	decl_simple_lock_data(, lock);
	unsigned int bits_left;
};

void random_bool_init(struct bool_gen* bg);

// return `numbits` (at most 32) random bits, taken from `buffer` (`count` words) and refilling it when it runs out
unsigned int random_bool_gen_bits(struct bool_gen* bg, unsigned int* buffer, unsigned int count, unsigned int numbits);

__END_DECLS

#endif // _PRNG_RANDOM_H_
