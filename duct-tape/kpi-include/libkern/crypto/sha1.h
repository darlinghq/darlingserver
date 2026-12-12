#ifndef _CRYPTO_SHA1_H_
#define _CRYPTO_SHA1_H_

// the SHA-1 digest interface (libkern/crypto/sha1.h in Kernel.framework) for the XNU code compiled into darlingserver.
// the hashing itself is done by the host's libcrypto (see crypto/sha1.c); nothing here implements a primitive.

#include <sys/cdefs.h>
#include <stddef.h>
#include <stdint.h>

__BEGIN_DECLS

#define SHA_DIGEST_LENGTH 20
#define SHA1_RESULTLEN SHA_DIGEST_LENGTH

// a context only refers to the host library's hashing state, which SHA1Init() creates and SHA1Final() releases
typedef struct { void* state; } SHA1_CTX;

void SHA1Init(SHA1_CTX* ctx);
void SHA1Update(SHA1_CTX* ctx, const void* data, size_t len);
void SHA1Final(void* digest, SHA1_CTX* ctx);

__END_DECLS

#endif // _CRYPTO_SHA1_H_
