#ifndef _AES_H
#define _AES_H

// the AES interface (libkern/crypto/aes.h in Kernel.framework) for the XNU code compiled into darlingserver:
// key setup and CBC encryption/decryption of whole blocks. the cipher itself is the host's libcrypto
// (see crypto/aes.c); nothing here implements a primitive.

#include <sys/cdefs.h>
#include <stdint.h>

__BEGIN_DECLS

#define AES_BLOCK_SIZE 16

typedef int aes_rval;
#define aes_good 0
#define aes_error -1

// a context keeps a copy of the key; the host library expands it for every operation
typedef struct {
	uint8_t key[32];
	uint32_t key_length;
} aes_encrypt_ctx;

typedef struct {
	uint8_t key[32];
	uint32_t key_length;
} aes_decrypt_ctx;

typedef struct {
	aes_decrypt_ctx decrypt;
	aes_encrypt_ctx encrypt;
} aes_ctx;

// `key_len` is the key's length in bytes (16, 24 or 32) or in bits (128, 192 or 256)
aes_rval aes_encrypt_key(const unsigned char* key, int key_len, aes_encrypt_ctx cx[1]);
aes_rval aes_encrypt_key128(const unsigned char* key, aes_encrypt_ctx cx[1]);
aes_rval aes_encrypt_key256(const unsigned char* key, aes_encrypt_ctx cx[1]);
aes_rval aes_encrypt_cbc(const unsigned char* in_blk, const unsigned char* in_iv, unsigned int num_blk, unsigned char* out_blk, aes_encrypt_ctx cx[1]);

aes_rval aes_decrypt_key(const unsigned char* key, int key_len, aes_decrypt_ctx cx[1]);
aes_rval aes_decrypt_key128(const unsigned char* key, aes_decrypt_ctx cx[1]);
aes_rval aes_decrypt_key256(const unsigned char* key, aes_decrypt_ctx cx[1]);
aes_rval aes_decrypt_cbc(const unsigned char* in_blk, const unsigned char* in_iv, unsigned int num_blk, unsigned char* out_blk, aes_decrypt_ctx cx[1]);

__END_DECLS

#endif // _AES_H
