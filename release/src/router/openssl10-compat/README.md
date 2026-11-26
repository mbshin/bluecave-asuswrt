# openssl10-compat (Blue Cave NG)

Provides `libcrypto.so.1.0.0` / `libssl.so.1.0.0` on top of **OpenSSL 3.5** for the prebuilt ASUS blobs (AiMesh `cfg_*`, `libvpn`, `libletsencrypt`, `libamas-utils`, `asd`, `aaews`, `nt_center`, AiCloud, …). Those blobs were linked against OpenSSL 1.0.2 and can't be rebuilt.

This replaces Merlin's `openssl10-compat`. Merlin's version calls `_Exit(127)` on non-glibc (uClibc), exports nothing from libssl, and hand-wraps each symbol.

| | |
|---|---|
| Same-name 1.0 symbols (≈128 for these blobs) | Resolved **directly from libcrypto.so.3 / libssl.so.3** through `DT_NEEDED` and by-name lookup |
| Symbols removed in 3.x (36) | Implemented in `crypto_compat.c` / `ssl_compat.c` |
| Stack-context APIs (`EVP_MD_CTX_init`, `HMAC_CTX_init`, …) | **Not provided.** Only Lantiq hostapd/wpa_supplicant use them, and those get a private real OpenSSL 1.0.2u |
| `required-symbols.txt` | Union of OpenSSL symbols imported by the non-Wi-Fi blobs (151). `make check` fails the build if any can't be resolved |

`SSLeay()` reports `0x1000215f` (1.0.2u), because blobs may branch on the version.

Known approximations: `SSL_state()` maps the 3.x state machine to the 1.0 values `SSL_ST_OK`, `SSL_ST_BEFORE` and `SSL_ST_CONNECT`/`SSL_ST_ACCEPT` only. The `CRYPTO_EX_dup` callback signature changed in 1.1 (`void *` → `void **`), so blobs that pass a non-NULL dup callback to `SSL_get_ex_new_index` would misbehave on `SSL_dup`. None is known.
