#ifndef _CRYPTO_SHA2_H__
#define _CRYPTO_SHA2_H__

// the SHA-2 digest interface (libkern/crypto/sha2.h in Kernel.framework) for the XNU code compiled into darlingserver.
// the hashing itself is done by the host's libcrypto (see crypto/sha2.c); nothing here implements a primitive.

#include <sys/cdefs.h>
#include <stddef.h>
#include <stdint.h>

__BEGIN_DECLS

#define SHA256_BLOCK_LENGTH 64
#define SHA256_DIGEST_LENGTH 32
#define SHA256_DIGEST_STRING_LENGTH (SHA256_DIGEST_LENGTH * 2 + 1)
#define SHA384_BLOCK_LENGTH 128
#define SHA384_DIGEST_LENGTH 48
#define SHA384_DIGEST_STRING_LENGTH (SHA384_DIGEST_LENGTH * 2 + 1)
#define SHA512_BLOCK_LENGTH 128
#define SHA512_DIGEST_LENGTH 64
#define SHA512_DIGEST_STRING_LENGTH (SHA512_DIGEST_LENGTH * 2 + 1)

// a context only refers to the host library's hashing state, which `*_Init` creates and `*_Final` releases
typedef struct { void* state; } SHA256_CTX;
typedef struct { void* state; } SHA384_CTX;
typedef struct { void* state; } SHA512_CTX;

// the host's libcrypto, also linked into darlingserver, exports functions with the KPI's names.
// the KPI names are therefore mapped to darlingserver's own symbols.
#define SHA256_Init dtape_sha256_init
#define SHA256_Update dtape_sha256_update
#define SHA256_Final dtape_sha256_final
#define SHA384_Init dtape_sha384_init
#define SHA384_Update dtape_sha384_update
#define SHA384_Final dtape_sha384_final
#define SHA512_Init dtape_sha512_init
#define SHA512_Update dtape_sha512_update
#define SHA512_Final dtape_sha512_final

void SHA256_Init(SHA256_CTX* ctx);
void SHA256_Update(SHA256_CTX* ctx, const void* data, size_t len);
void SHA256_Final(void* digest, SHA256_CTX* ctx);

void SHA384_Init(SHA384_CTX* ctx);
void SHA384_Update(SHA384_CTX* ctx, const void* data, size_t len);
void SHA384_Final(void* digest, SHA384_CTX* ctx);

void SHA512_Init(SHA512_CTX* ctx);
void SHA512_Update(SHA512_CTX* ctx, const void* data, size_t len);
void SHA512_Final(void* digest, SHA512_CTX* ctx);

__END_DECLS

#endif // _CRYPTO_SHA2_H__
