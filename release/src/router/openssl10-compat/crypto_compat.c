/*
 * libcrypto.so.1.0.0 compatibility shim for prebuilt ASUS blobs (Blue Cave NG)
 *
 * Design (see docs/OPENSSL-ABI.md in mbshin/bluecave-ng):
 *  - This library has DT_NEEDED on libcrypto.so.3. Every OpenSSL 1.0 symbol
 *    that still exists in 3.x under the same name resolves directly from
 *    libcrypto.so.3 through normal by-name symbol lookup.
 *  - It exports ONLY the 1.0 symbols that OpenSSL 3.x removed, implemented on
 *    top of the 3.x API.
 *  - Stack-allocated context APIs (EVP_MD_CTX_init/cleanup, HMAC_CTX_init/
 *    cleanup) are deliberately NOT provided: they can't work with opaque 3.x
 *    structs. Their only users (Lantiq hostapd/wpa_supplicant) run against a
 *    private real OpenSSL 1.0.2u instead.
 *  - No dlopen and no environment checks: uClibc has no secure_getenv.
 *
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 */

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/stack.h>

/* 3.x headers map several removed names to their replacements with macros. */
#undef SSLeay
#undef SSLeay_version
#undef EVP_PKEY_id
#undef EVP_PKEY_bits
#undef EVP_CIPHER_CTX_block_size
#undef OPENSSL_add_all_algorithms_noconf
#undef get_rfc3526_prime_1536
#undef sk_num
#undef sk_value
#undef sk_new_null
#undef sk_free
#undef sk_push
#undef sk_pop
#undef sk_pop_free
#undef CRYPTO_num_locks
#undef CRYPTO_set_locking_callback
#undef CRYPTO_set_dynlock_create_callback
#undef CRYPTO_set_dynlock_lock_callback
#undef CRYPTO_set_dynlock_destroy_callback
#undef CRYPTO_THREADID_set_callback
#undef CRYPTO_THREADID_set_numeric
#undef CRYPTO_cleanup_all_ex_data
#undef ERR_free_strings
#undef EVP_cleanup
#undef ENGINE_cleanup
#undef ENGINE_load_dynamic
#undef OpenSSLDie

#define EXPORT __attribute__((visibility("default")))

/* ---- version: report a 1.0.2 number, because blobs may branch on it ---- */

#define COMPAT_SSLEAY_VERSION_NUMBER 0x1000215fUL	/* 1.0.2u */

EXPORT unsigned long SSLeay(void)
{
	return COMPAT_SSLEAY_VERSION_NUMBER;
}

/* 1.0: SSLEAY_VERSION 0, CFLAGS 2, BUILT_ON 3, PLATFORM 4, DIR 5
 * 3.x: OPENSSL_VERSION 0, CFLAGS 1, BUILT_ON 2, PLATFORM 3, DIR 4 */
EXPORT const char *SSLeay_version(int type)
{
	switch (type) {
	case 0: return "OpenSSL 1.0.2u-compat (OpenSSL 3 backend)";
	case 2: return OpenSSL_version(OPENSSL_CFLAGS);
	case 3: return OpenSSL_version(OPENSSL_BUILT_ON);
	case 4: return OpenSSL_version(OPENSSL_PLATFORM);
	case 5: return OpenSSL_version(OPENSSL_DIR);
	default: return "not available";
	}
}

/* ---- locking / threading: internal since 1.1, so these are no-ops ---- */

EXPORT int CRYPTO_num_locks(void) { return 1; }
EXPORT void CRYPTO_set_locking_callback(void (*f)(int, int, const char *, int)) { (void)f; }
EXPORT void CRYPTO_set_dynlock_create_callback(void *(*f)(const char *, int)) { (void)f; }
EXPORT void CRYPTO_set_dynlock_lock_callback(void (*f)(int, void *, const char *, int)) { (void)f; }
EXPORT void CRYPTO_set_dynlock_destroy_callback(void (*f)(void *, const char *, int)) { (void)f; }
EXPORT int CRYPTO_THREADID_set_callback(void (*f)(void *)) { (void)f; return 1; }
EXPORT void CRYPTO_THREADID_set_numeric(void *id, unsigned long val) { (void)id; (void)val; }

/* ---- init / cleanup: automatic since 1.1 ---- */

EXPORT void CRYPTO_cleanup_all_ex_data(void) { }
EXPORT void ERR_free_strings(void) { }
EXPORT void EVP_cleanup(void) { }
EXPORT void ENGINE_cleanup(void) { }
EXPORT void ENGINE_load_dynamic(void) { }

EXPORT void OPENSSL_add_all_algorithms_noconf(void)
{
	OPENSSL_init_crypto(OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS, NULL);
}

EXPORT void OpenSSLDie(const char *file, int line, const char *assertion)
{
	OPENSSL_die(assertion, file, line);
}

/* ---- renamed getters ---- */

EXPORT int EVP_PKEY_id(const EVP_PKEY *pkey) { return EVP_PKEY_get_id(pkey); }
EXPORT int EVP_PKEY_bits(const EVP_PKEY *pkey) { return EVP_PKEY_get_bits(pkey); }
EXPORT int EVP_CIPHER_CTX_block_size(const EVP_CIPHER_CTX *ctx) { return EVP_CIPHER_CTX_get_block_size(ctx); }
EXPORT BIGNUM *get_rfc3526_prime_1536(BIGNUM *bn) { return BN_get_rfc3526_prime_1536(bn); }

/* ---- 1.0 generic stack (_STACK) maps onto OPENSSL_STACK ---- */

EXPORT int sk_num(const OPENSSL_STACK *st) { return OPENSSL_sk_num(st); }
EXPORT void *sk_value(const OPENSSL_STACK *st, int i) { return OPENSSL_sk_value(st, i); }
EXPORT OPENSSL_STACK *sk_new_null(void) { return OPENSSL_sk_new_null(); }
EXPORT void sk_free(OPENSSL_STACK *st) { OPENSSL_sk_free(st); }
EXPORT int sk_push(OPENSSL_STACK *st, const void *data) { return OPENSSL_sk_push(st, data); }
EXPORT void *sk_pop(OPENSSL_STACK *st) { return OPENSSL_sk_pop(st); }
EXPORT void sk_pop_free(OPENSSL_STACK *st, void (*func)(void *)) { OPENSSL_sk_pop_free(st, func); }
