/*
 * libssl.so.1.0.0 compatibility shim for prebuilt ASUS blobs (Blue Cave NG)
 *
 * DT_NEEDED on libssl.so.3 and the libcrypto.so.1.0.0 shim. Exports only the
 * OpenSSL 1.0 libssl symbols that 3.x removed. Everything else resolves by
 * name from libssl.so.3. See crypto_compat.c.
 *
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 */

#include <openssl/crypto.h>
#include <openssl/ssl.h>

#undef SSL_library_init
#undef SSL_load_error_strings
#undef SSLv23_method
#undef SSLv23_server_method
#undef SSLv3_method
#undef SSLv3_server_method
#undef SSL_cache_hit
#undef SSL_get_peer_certificate
#undef SSL_get_ex_new_index
#undef SSL_SESSION_get_ex_new_index
#undef SSL_state

#define EXPORT __attribute__((visibility("default")))

EXPORT int SSL_library_init(void)
{
	return OPENSSL_init_ssl(0, NULL);
}

EXPORT void SSL_load_error_strings(void)
{
	OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
}

/* "SSLv23" meant "highest version both sides support", which is TLS_method in 1.1+ */
EXPORT const SSL_METHOD *SSLv23_method(void) { return TLS_method(); }
EXPORT const SSL_METHOD *SSLv23_server_method(void) { return TLS_server_method(); }

/* OpenSSL 3.5 is built no-ssl3-method, so these are gone. SSLv3 itself can't
 * be negotiated any more; hand back the TLS method rather than NULL so a blob
 * that doesn't check SSL_CTX_new() still gets a working (TLS) context. */
EXPORT const SSL_METHOD *SSLv3_method(void) { return TLS_method(); }
EXPORT const SSL_METHOD *SSLv3_server_method(void) { return TLS_server_method(); }

EXPORT int SSL_cache_hit(SSL *s) { return SSL_session_reused(s); }

/* 1.0's SSL_get_peer_certificate already returned a new reference
 * (the caller frees it), so it matches SSL_get1_peer_certificate exactly. */
EXPORT X509 *SSL_get_peer_certificate(const SSL *s) { return SSL_get1_peer_certificate(s); }

EXPORT int SSL_get_ex_new_index(long argl, void *argp, CRYPTO_EX_new *new_func,
				CRYPTO_EX_dup *dup_func, CRYPTO_EX_free *free_func)
{
	return CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL, argl, argp, new_func, dup_func, free_func);
}

EXPORT int SSL_SESSION_get_ex_new_index(long argl, void *argp, CRYPTO_EX_new *new_func,
					CRYPTO_EX_dup *dup_func, CRYPTO_EX_free *free_func)
{
	return CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL_SESSION, argl, argp, new_func, dup_func, free_func);
}

/* 1.0 numeric handshake states, approximated from the 3.x state machine.
 * Blobs only compare against SSL_ST_OK / SSL_ST_BEFORE / SSL_ST_INIT. */
#define ST10_CONNECT	0x1000
#define ST10_ACCEPT	0x2000
#define ST10_BEFORE	0x4000
#define ST10_OK		0x03

EXPORT int SSL_state(const SSL *s)
{
	int side = SSL_is_server((SSL *)s) ? ST10_ACCEPT : ST10_CONNECT;

	if (SSL_is_init_finished(s))
		return ST10_OK;
	if (SSL_in_before(s))
		return ST10_BEFORE | side;
	return side;
}
