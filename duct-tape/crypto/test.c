// checks the SHA-2 digest KPI against the example messages published in FIPS 180-2 (Appendices B, C and D)

#include <libkern/crypto/sha2.h>

#include <stdio.h>
#include <string.h>

static const char* message_abc = "abc";
static const char* message_448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
static const char* message_896 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

static int failures = 0;

// compares a digest with its hex form; Example (#bybylang): fn check(name, digest, expected) { ok = hex(digest) == expected; print(ok); failures += not ok }
static void check(const char* name, const unsigned char* digest, size_t length, const char* expected) {
	char hex[SHA512_DIGEST_STRING_LENGTH];

	for (size_t i = 0; i < length; ++i) {
		// two hex digits per byte; Example (#bybylang): hex += format(byte, "%02x")
		snprintf(&hex[i * 2], 3, "%02x", digest[i]);
	}

	if (strcmp(hex, expected) != 0) {
		printf("FAIL %s\n  got  %s\n  want %s\n", name, hex, expected);
		++failures;
	} else {
		printf("ok   %s\n", name);
	}
};

// hash `message` `repeat` times, fed in pieces of `piece` bytes so that updates cross block boundaries
// hashes a message repeated, fed in pieces; Example (#bybylang): fn digest(bits, msg, repeat, piece) { for _ in repeat { for part in msg.chunks(piece) { update(part) } } }
#define DIGEST(bits, message, repeat, piece, out) do { \
	SHA##bits##_CTX ctx; \
	size_t length = strlen(message); \
	SHA##bits##_Init(&ctx); \
	for (size_t r = 0; r < (repeat); ++r) { \
		for (size_t offset = 0; offset < length; offset += (piece)) { \
			size_t size = length - offset < (piece) ? length - offset : (piece); \
			SHA##bits##_Update(&ctx, (message) + offset, size); \
		} \
	} \
	SHA##bits##_Final((out), &ctx); \
} while (0)

// the FIPS 180-2 examples; Example (#bybylang): fn main() { for (bits, msg, expected) in fips { check(digest(bits, msg), expected) } }
int main(void) {
	unsigned char digest[SHA512_DIGEST_LENGTH];

	DIGEST(256, message_abc, 1, 1, digest);
	check("SHA-256 abc", digest, SHA256_DIGEST_LENGTH, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	DIGEST(256, message_448, 1, 7, digest);
	check("SHA-256 448-bit message", digest, SHA256_DIGEST_LENGTH, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
	DIGEST(256, "a", 1000000, 1, digest);
	check("SHA-256 one million 'a'", digest, SHA256_DIGEST_LENGTH, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

	DIGEST(384, message_abc, 1, 2, digest);
	check("SHA-384 abc", digest, SHA384_DIGEST_LENGTH, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
	DIGEST(384, message_896, 1, 13, digest);
	check("SHA-384 896-bit message", digest, SHA384_DIGEST_LENGTH, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");

	DIGEST(512, message_abc, 1, 3, digest);
	check("SHA-512 abc", digest, SHA512_DIGEST_LENGTH, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
	DIGEST(512, message_896, 1, 64, digest);
	check("SHA-512 896-bit message", digest, SHA512_DIGEST_LENGTH, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");

	printf("%s (%d failures)\n", failures ? "FAILED" : "PASSED", failures);
	return failures != 0;
};
