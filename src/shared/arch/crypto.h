#ifndef PQ_ARCH_CRYPTO_H
#define PQ_ARCH_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t round[240]; size_t rounds; } ArchAes;
typedef struct { uint64_t hi, lo; } ArchGhash;

/* AES-128/256 only. Exact in-place block encryption is supported. */
void arch_aes_init(ArchAes *ctx, const uint8_t *key, size_t key_len);
void arch_aes_encrypt(const ArchAes *ctx, uint8_t out[16], const uint8_t in[16]);
void arch_aes_encrypt4(const ArchAes *ctx, uint8_t out[64], const uint8_t in[64]);
/* Operands use GCM's big-endian bit ordering. */
ArchGhash arch_ghash_mul(ArchGhash x, ArchGhash h);
/* powers = {H, H^2, H^3, H^4}; consumes only complete 16-byte blocks. */
ArchGhash arch_ghash_blocks(ArchGhash y, const ArchGhash powers[4],
                            const uint8_t *in, size_t blocks);

#endif
