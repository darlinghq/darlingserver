// the AES KPI (see kpi-include/libkern/crypto/aes.h), implemented with the host's libcrypto.
// this file is built against the host's headers, not XNU's.

#include <openssl/evp.h>
#include <openssl/crypto.h>

#include <libkern/crypto/aes.h>

#include <string.h>

static aes_rval dtape_aes_set_key(const unsigned char* key, int key_len, uint8_t* stored_key, uint32_t* stored_length) {
	// the key length is given either in bytes or in bits
	if (key_len == 128 || key_len == 192 || key_len == 256) {
		key_len /= 8;
	}
	if (key_len != 16 && key_len != 24 && key_len != 32) {
		return aes_error;
	}

	OPENSSL_cleanse(stored_key, 32);
	memcpy(stored_key, key, key_len);
	*stored_length = key_len;
	return aes_good;
};

static const EVP_CIPHER* dtape_aes_cbc_cipher(uint32_t key_length) {
	switch (key_length) {
		case 16: return EVP_aes_128_cbc();
		case 24: return EVP_aes_192_cbc();
		case 32: return EVP_aes_256_cbc();
		default: return NULL;
	}
};

static aes_rval dtape_aes_cbc(int encrypt, const uint8_t* key, uint32_t key_length, const unsigned char* in_blk, const unsigned char* in_iv, unsigned int num_blk, unsigned char* out_blk) {
	const EVP_CIPHER* cipher = dtape_aes_cbc_cipher(key_length);
	EVP_CIPHER_CTX* ctx;
	aes_rval result = aes_error;
	int length = 0;

	if (!cipher) {
		return aes_error;
	}
	if (num_blk == 0) {
		return aes_good;
	}
	if (num_blk > (unsigned int)(INT32_MAX / AES_BLOCK_SIZE)) {
		return aes_error;
	}

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx) {
		return aes_error;
	}

	// the KPI works on whole blocks: no padding
	if (EVP_CipherInit_ex(ctx, cipher, NULL, key, in_iv, encrypt) == 1 &&
	    EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
	    EVP_CipherUpdate(ctx, out_blk, &length, in_blk, (int)(num_blk * AES_BLOCK_SIZE)) == 1 &&
	    length == (int)(num_blk * AES_BLOCK_SIZE)) {
		result = aes_good;
	}

	EVP_CIPHER_CTX_free(ctx);
	return result;
};

aes_rval aes_encrypt_key(const unsigned char* key, int key_len, aes_encrypt_ctx cx[1]) {
	return dtape_aes_set_key(key, key_len, cx->key, &cx->key_length);
};

aes_rval aes_encrypt_key128(const unsigned char* key, aes_encrypt_ctx cx[1]) {
	return aes_encrypt_key(key, 16, cx);
};

aes_rval aes_encrypt_key256(const unsigned char* key, aes_encrypt_ctx cx[1]) {
	return aes_encrypt_key(key, 32, cx);
};

aes_rval aes_encrypt_cbc(const unsigned char* in_blk, const unsigned char* in_iv, unsigned int num_blk, unsigned char* out_blk, aes_encrypt_ctx cx[1]) {
	return dtape_aes_cbc(1, cx->key, cx->key_length, in_blk, in_iv, num_blk, out_blk);
};

aes_rval aes_decrypt_key(const unsigned char* key, int key_len, aes_decrypt_ctx cx[1]) {
	return dtape_aes_set_key(key, key_len, cx->key, &cx->key_length);
};

aes_rval aes_decrypt_key128(const unsigned char* key, aes_decrypt_ctx cx[1]) {
	return aes_decrypt_key(key, 16, cx);
};

aes_rval aes_decrypt_key256(const unsigned char* key, aes_decrypt_ctx cx[1]) {
	return aes_decrypt_key(key, 32, cx);
};

aes_rval aes_decrypt_cbc(const unsigned char* in_blk, const unsigned char* in_iv, unsigned int num_blk, unsigned char* out_blk, aes_decrypt_ctx cx[1]) {
	return dtape_aes_cbc(0, cx->key, cx->key_length, in_blk, in_iv, num_blk, out_blk);
};
