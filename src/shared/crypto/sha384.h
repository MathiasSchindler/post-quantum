#ifndef PQ_SHA384_H
#define PQ_SHA384_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { SHA384_BYTES = 48, SHA384_BLOCK = 128 };
typedef struct {
    uint64_t state[8], length_low, length_high;
    uint8_t block[SHA384_BLOCK];
    size_t used;
} Sha384;

void sha384_init(Sha384 *ctx);
void sha384_update(Sha384 *ctx, const void *input, size_t length);
/* Finalization wipes the context. */
void sha384_final(Sha384 *ctx, uint8_t out[SHA384_BYTES]);
void sha384(const void *input, size_t length, uint8_t out[SHA384_BYTES]);
void hmac_sha384(const void *key, size_t key_len, const void *message, size_t length,
                 uint8_t out[SHA384_BYTES]);
void hkdf_sha384_extract(const void *salt, size_t salt_len, const void *ikm, size_t ikm_len,
                         uint8_t prk[SHA384_BYTES]);
/* Output must not overlap PRK or info. Rejects more than 255 digests. */
bool hkdf_sha384_expand(uint8_t *out, size_t length, const uint8_t prk[SHA384_BYTES],
                        const void *info, size_t info_len);

#endif
