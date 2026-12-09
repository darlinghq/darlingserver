// the SHA-1 and SHA-2 digest KPIs (see kpi-include/libkern/crypto/sha1.h and sha2.h), implemented with the host's libcrypto.
// this file is built against the host's headers, not XNU's, so it lives in its own library.

#include <openssl/evp.h>

#include <libkern/crypto/sha1.h>
#include <libkern/crypto/sha2.h>

#include <stdio.h>
#include <stdlib.h>

static void dtape_digest_init(void** state, const EVP_MD* type) {
	EVP_MD_CTX* ctx = EVP_MD_CTX_new();

	// the KPI cannot report failures, and a missing digest would make callers use garbage
	if (!ctx || EVP_DigestInit_ex(ctx, type, NULL) != 1) {
		fprintf(stderr, "darlingserver: failed to initialize a %s digest\n", EVP_MD_get0_name(type));
		abort();
	}

	*state = ctx;
};

static void dtape_digest_update(void* state, const void* data, size_t len) {
	if (EVP_DigestUpdate(state, data, len) != 1) {
		fprintf(stderr, "darlingserver: failed to update a digest\n");
		abort();
	}
};

static void dtape_digest_final(void** state, void* digest) {
	if (EVP_DigestFinal_ex(*state, digest, NULL) != 1) {
		fprintf(stderr, "darlingserver: failed to finish a digest\n");
		abort();
	}

	EVP_MD_CTX_free(*state);
	*state = NULL;
};

void SHA1Init(SHA1_CTX* ctx) {
	dtape_digest_init(&ctx->state, EVP_sha1());
};

void SHA1Update(SHA1_CTX* ctx, const void* data, size_t len) {
	dtape_digest_update(ctx->state, data, len);
};

void SHA1Final(void* digest, SHA1_CTX* ctx) {
	dtape_digest_final(&ctx->state, digest);
};

void SHA256_Init(SHA256_CTX* ctx) {
	dtape_digest_init(&ctx->state, EVP_sha256());
};

void SHA256_Update(SHA256_CTX* ctx, const void* data, size_t len) {
	dtape_digest_update(ctx->state, data, len);
};

void SHA256_Final(void* digest, SHA256_CTX* ctx) {
	dtape_digest_final(&ctx->state, digest);
};

void SHA384_Init(SHA384_CTX* ctx) {
	dtape_digest_init(&ctx->state, EVP_sha384());
};

void SHA384_Update(SHA384_CTX* ctx, const void* data, size_t len) {
	dtape_digest_update(ctx->state, data, len);
};

void SHA384_Final(void* digest, SHA384_CTX* ctx) {
	dtape_digest_final(&ctx->state, digest);
};

void SHA512_Init(SHA512_CTX* ctx) {
	dtape_digest_init(&ctx->state, EVP_sha512());
};

void SHA512_Update(SHA512_CTX* ctx, const void* data, size_t len) {
	dtape_digest_update(ctx->state, data, len);
};

void SHA512_Final(void* digest, SHA512_CTX* ctx) {
	dtape_digest_final(&ctx->state, digest);
};
