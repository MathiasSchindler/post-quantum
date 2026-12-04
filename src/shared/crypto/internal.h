#ifndef PQ_CRYPTO_INTERNAL_H
#define PQ_CRYPTO_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

static inline void crypto_copy(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; ++i) dst[i] = src[i];
}

static inline void crypto_zero(uint8_t *dst, size_t n)
{
    for (size_t i = 0; i < n; ++i) dst[i] = 0;
}

static inline void crypto_wipe(void *data, size_t n)
{
    volatile uint8_t *p = data;
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

/* All-ones on equality, zero otherwise. */
static inline uint8_t crypto_equal_mask(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t difference = 0;
    for (size_t i = 0; i < n; ++i) difference |= (uint32_t)(a[i] ^ b[i]);
    return (uint8_t)((difference - 1u) >> 8);
}

static inline void store_be64(uint8_t *out, uint64_t x)
{
    for (size_t i = 0; i < 8; ++i) out[i] = (uint8_t)(x >> (56 - 8 * i));
}

static inline uint64_t load_be64(const uint8_t *in)
{
    uint64_t x = 0;
    for (size_t i = 0; i < 8; ++i) x = (x << 8) | in[i];
    return x;
}

/* Fixed-width unsigned little-endian bit packing; each input fits in width. */
static inline void pack_bits(uint8_t *out, const uint32_t *in, size_t n, unsigned width)
{
    uint32_t bits = 0;
    unsigned have = 0;
    for (size_t i = 0; i < n; ++i) {
        bits |= in[i] << have;
        have += width;
        while (have >= 8) {
            *out++ = (uint8_t)bits;
            bits >>= 8;
            have -= 8;
        }
    }
    if (have) *out = (uint8_t)bits;
}

static inline void unpack_bits(uint32_t *out, const uint8_t *in, size_t n, unsigned width)
{
    uint32_t bits = 0, mask = (UINT32_C(1) << width) - 1;
    unsigned have = 0;
    for (size_t i = 0; i < n; ++i) {
        while (have < width) {
            bits |= (uint32_t)*in++ << have;
            have += 8;
        }
        out[i] = bits & mask;
        bits >>= width;
        have -= width;
    }
}

#endif
