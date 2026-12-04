#ifndef PQ_QUIC_CRYPTO_H
#define PQ_QUIC_CRYPTO_H

#include "aes256_gcm.h"

/* AES-128 is restricted to RFC 9001 Initial/Retry, not negotiated TLS. */
void quic_initial_key(AesGcmKey *ctx, const uint8_t key[16]);
bool quic_initial_seal(uint8_t *ct, uint8_t tag[16], const uint8_t key[16], const uint8_t iv[12],
                       const void *aad, size_t aad_len, const uint8_t *text, size_t size);
bool quic_initial_open(uint8_t *text, const uint8_t tag[16], const uint8_t key[16], const uint8_t iv[12],
                       const void *aad, size_t aad_len, const uint8_t *ct, size_t size);
void quic_header_mask(uint8_t out[16], const uint8_t *key, bool initial, const uint8_t sample[16]);
void quic_initial_secret(uint8_t out[32], const uint8_t *dcid, size_t size);
void quic_initial_expand(uint8_t *out, size_t size, const uint8_t secret[32], const char *label, size_t n);

#endif
