#ifndef PQ_KECCAK_H
#define PQ_KECCAK_H

#include <stddef.h>
#include <stdint.h>

enum { SHAKE128_RATE = 168, SHAKE256_RATE = 136 };
typedef struct {
    uint64_t lanes[25];
    size_t rate, used;
} Keccak;

void keccak_init(Keccak *ctx, size_t rate);
void keccak_absorb(Keccak *ctx, const void *in, size_t length);
void keccak_pad(Keccak *ctx, uint8_t domain);
void keccak_squeeze(Keccak *ctx, void *out, size_t length);
void sha3_256(const void *in, size_t length, uint8_t out[32]);
void sha3_512(const void *in, size_t length, uint8_t out[64]);
void shake128(const void *in, size_t length, void *out, size_t out_len);
void shake256(const void *in, size_t length, void *out, size_t out_len);

#endif
