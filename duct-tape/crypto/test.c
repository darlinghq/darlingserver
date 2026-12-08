// checks the digest KPIs against the example messages published in FIPS 180-2 (Appendices A to D), and the
// AES-CBC KPI against the CBC examples of NIST SP 800-38A (F.2.1 to F.2.6)

#include <libkern/crypto/sha1.h>
#include <libkern/crypto/sha2.h>
#include <libkern/crypto/aes.h>

#include <stdio.h>
#include <string.h>

static const char* message_abc = "abc";
static const char* message_448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
static const char* message_896 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

static int failures = 0;

static void check(const char* name, const unsigned char* digest, size_t length, const char* expected) {
	char hex[SHA512_DIGEST_STRING_LENGTH];

	for (size_t i = 0; i < length; ++i) {
		snprintf(&hex[i * 2], 3, "%02x", digest[i]);
	}

	if (strcmp(hex, expected) != 0) {
		printf("FAIL %s\n  got  %s\n  want %s\n", name, hex, expected);
		++failures;
	} else {
		printf("ok   %s\n", name);
	}
};

static void unhex(const char* hex, unsigned char* out) {
	for (size_t i = 0; hex[i * 2]; ++i) {
		unsigned int byte;
		sscanf(&hex[i * 2], "%2x", &byte);
		out[i] = (unsigned char)byte;
	}
};

// the four plaintext blocks of SP 800-38A, F.2
static const char* aes_plaintext = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
static const char* aes_iv = "000102030405060708090a0b0c0d0e0f";

static void check_aes_cbc(const char* name, const char* key_hex, int key_len, const char* ciphertext_hex) {
	unsigned char key[32], iv[16], plaintext[64], ciphertext[64], out[64];
	char hex[129];
	aes_encrypt_ctx encrypt;
	aes_decrypt_ctx decrypt;

	unhex(key_hex, key);
	unhex(aes_iv, iv);
	unhex(aes_plaintext, plaintext);
	unhex(ciphertext_hex, ciphertext);

	if (aes_encrypt_key(key, key_len, &encrypt) != aes_good || aes_encrypt_cbc(plaintext, iv, 4, out, &encrypt) != aes_good) {
		printf("FAIL %s encryption returned an error\n", name);
		++failures;
		return;
	}
	for (size_t i = 0; i < sizeof(out); ++i) {
		snprintf(&hex[i * 2], 3, "%02x", out[i]);
	}
	if (strcmp(hex, ciphertext_hex) != 0) {
		printf("FAIL %s encrypt\n  got  %s\n  want %s\n", name, hex, ciphertext_hex);
		++failures;
	} else {
		printf("ok   %s encrypt\n", name);
	}

	// key length in bits this time
	if (aes_decrypt_key(key, key_len * 8, &decrypt) != aes_good || aes_decrypt_cbc(ciphertext, iv, 4, out, &decrypt) != aes_good || memcmp(out, plaintext, sizeof(out)) != 0) {
		printf("FAIL %s decrypt\n", name);
		++failures;
	} else {
		printf("ok   %s decrypt\n", name);
	}
};

// the SHA-1 KPI names its functions differently from the SHA-2 ones
#define SHA1_Init SHA1Init
#define SHA1_Update SHA1Update
#define SHA1_Final SHA1Final

// hash `message` `repeat` times, fed in pieces of `piece` bytes so that updates cross block boundaries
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

int main(void) {
	unsigned char digest[SHA512_DIGEST_LENGTH];

	DIGEST(1, message_abc, 1, 1, digest);
	check("SHA-1 abc", digest, SHA_DIGEST_LENGTH, "a9993e364706816aba3e25717850c26c9cd0d89d");
	DIGEST(1, message_448, 1, 5, digest);
	check("SHA-1 448-bit message", digest, SHA_DIGEST_LENGTH, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
	DIGEST(1, "a", 1000000, 1, digest);
	check("SHA-1 one million 'a'", digest, SHA_DIGEST_LENGTH, "34aa973cd4c4daa4f61eeb2bdbad27316534016f");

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

	check_aes_cbc("AES-128-CBC", "2b7e151628aed2a6abf7158809cf4f3c", 16, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
	check_aes_cbc("AES-192-CBC", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", 24, "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd");
	check_aes_cbc("AES-256-CBC", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", 32, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");

	unsigned char key[16] = { 0 };
	aes_encrypt_ctx bad;
	if (aes_encrypt_key(key, 20, &bad) == aes_error) {
		printf("ok   AES rejects a 20-byte key\n");
	} else {
		printf("FAIL AES accepted a 20-byte key\n");
		++failures;
	}

	printf("%s (%d failures)\n", failures ? "FAILED" : "PASSED", failures);
	return failures != 0;
};
