#include "arch/crypto.h"
#include "crypto/internal.h"

#include <arm_neon.h>

static uint8_t substitute(uint8_t x)
{
    return vgetq_lane_u8(vaeseq_u8(vdupq_n_u8(x), vdupq_n_u8(0)), 0);
}

void arch_aes_init(ArchAes *ctx, const uint8_t *key, size_t key_len)
{
    ctx->rounds = key_len == 16 ? 10 : 14;
    crypto_copy(ctx->round, key, key_len);
    uint8_t temp[4], rcon = 1;
    for (size_t i = key_len; i < 16 * (ctx->rounds + 1); i += 4) {
        crypto_copy(temp, ctx->round + i - 4, 4);
        if (i % key_len == 0) {
            uint8_t first = temp[0];
            temp[0] = substitute(temp[1]) ^ rcon;
            temp[1] = substitute(temp[2]);
            temp[2] = substitute(temp[3]);
            temp[3] = substitute(first);
            rcon = (uint8_t)(((uint32_t)rcon << 1) ^ ((0u - ((uint32_t)rcon >> 7)) & 0x1b));
        } else if (key_len == 32 && i % key_len == 16) {
            for (size_t j = 0; j < 4; ++j) temp[j] = substitute(temp[j]);
        }
        for (size_t j = 0; j < 4; ++j) ctx->round[i + j] = ctx->round[i + j - key_len] ^ temp[j];
    }
    crypto_wipe(temp, sizeof temp);
}

void arch_aes_encrypt(const ArchAes *ctx, uint8_t out[16], const uint8_t in[16])
{
    uint8x16_t s = vld1q_u8(in);
    /* AESE adds the round key before SubBytes/ShiftRows. */
    for (size_t round = 0; round < ctx->rounds - 1; ++round)
        s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(ctx->round + 16 * round)));
    s = vaeseq_u8(s, vld1q_u8(ctx->round + 16 * (ctx->rounds - 1)));
    vst1q_u8(out, veorq_u8(s, vld1q_u8(ctx->round + 16 * ctx->rounds)));
}

void arch_aes_encrypt4(const ArchAes *ctx, uint8_t out[64], const uint8_t in[64])
{
    uint8x16_t a = vld1q_u8(in), b = vld1q_u8(in + 16);
    uint8x16_t c = vld1q_u8(in + 32), d = vld1q_u8(in + 48);
    for (size_t round = 0; round < ctx->rounds - 1; ++round) {
        uint8x16_t key = vld1q_u8(ctx->round + 16 * round);
        a = vaesmcq_u8(vaeseq_u8(a, key));
        b = vaesmcq_u8(vaeseq_u8(b, key));
        c = vaesmcq_u8(vaeseq_u8(c, key));
        d = vaesmcq_u8(vaeseq_u8(d, key));
    }
    uint8x16_t key = vld1q_u8(ctx->round + 16 * (ctx->rounds - 1));
    a = vaeseq_u8(a, key); b = vaeseq_u8(b, key);
    c = vaeseq_u8(c, key); d = vaeseq_u8(d, key);
    key = vld1q_u8(ctx->round + 16 * ctx->rounds);
    vst1q_u8(out, veorq_u8(a, key)); vst1q_u8(out + 16, veorq_u8(b, key));
    vst1q_u8(out + 32, veorq_u8(c, key)); vst1q_u8(out + 48, veorq_u8(d, key));
}

typedef struct { uint64x2_t low, high, cross; } Product;

static uint64x2_t coefficients(ArchGhash x)
{
    uint64x2_t words = vcombine_u64(vcreate_u64(x.hi), vcreate_u64(x.lo));
    return vreinterpretq_u64_u8(vrbitq_u8(vrev64q_u8(vreinterpretq_u8_u64(words))));
}

static Product multiply(ArchGhash x, ArchGhash h)
{
    uint64x2_t a = coefficients(x), b = coefficients(h);
    uint64_t a0 = vgetq_lane_u64(a, 0), a1 = vgetq_lane_u64(a, 1);
    uint64_t b0 = vgetq_lane_u64(b, 0), b1 = vgetq_lane_u64(b, 1);
    uint64x2_t low = vreinterpretq_u64_p128(vmull_p64(a0, b0));
    uint64x2_t high = vreinterpretq_u64_p128(vmull_p64(a1, b1));
    uint64x2_t cross = veorq_u64(vreinterpretq_u64_p128(vmull_p64(a0 ^ a1, b0 ^ b1)),
                                veorq_u64(low, high));
    return (Product){low, high, cross};
}

static ArchGhash reduce(Product p)
{
    uint64_t w0 = vgetq_lane_u64(p.low, 0);
    uint64_t w1 = vgetq_lane_u64(p.low, 1) ^ vgetq_lane_u64(p.cross, 0);
    uint64_t w2 = vgetq_lane_u64(p.high, 0) ^ vgetq_lane_u64(p.cross, 1);
    uint64_t w3 = vgetq_lane_u64(p.high, 1);
    /* Reverse bits within bytes to use coefficient-first polynomial arithmetic;
     * reduce the 256-bit product modulo x^128 + x^7 + x^2 + x + 1. */
    w0 ^= w2 ^ (w2 << 1) ^ (w2 << 2) ^ (w2 << 7);
    w1 ^= w3 ^ (w3 << 1) ^ (w3 << 2) ^ (w3 << 7) ^
          (w2 >> 63) ^ (w2 >> 62) ^ (w2 >> 57);
    uint64_t overflow = (w3 >> 63) ^ (w3 >> 62) ^ (w3 >> 57);
    w0 ^= overflow ^ (overflow << 1) ^ (overflow << 2) ^ (overflow << 7);
    uint64x2_t result = vcombine_u64(vcreate_u64(w0), vcreate_u64(w1));
    result = vreinterpretq_u64_u8(vrev64q_u8(vrbitq_u8(vreinterpretq_u8_u64(result))));
    return (ArchGhash){vgetq_lane_u64(result, 0), vgetq_lane_u64(result, 1)};
}

ArchGhash arch_ghash_mul(ArchGhash x, ArchGhash h)
{
    return reduce(multiply(x, h));
}

ArchGhash arch_ghash_blocks(ArchGhash y, const ArchGhash powers[4],
                            const uint8_t *in, size_t blocks)
{
    while (blocks >= 4) {
        /* (Y xor X0)H^4 xor X1 H^3 xor X2 H^2 xor X3 H:
         * four independent products, with just one reduction. */
        Product a = multiply((ArchGhash){y.hi ^ load_be64(in), y.lo ^ load_be64(in + 8)}, powers[3]);
        Product b = multiply((ArchGhash){load_be64(in + 16), load_be64(in + 24)}, powers[2]);
        Product c = multiply((ArchGhash){load_be64(in + 32), load_be64(in + 40)}, powers[1]);
        Product d = multiply((ArchGhash){load_be64(in + 48), load_be64(in + 56)}, powers[0]);
        y = reduce((Product){
            veorq_u64(veorq_u64(a.low, b.low), veorq_u64(c.low, d.low)),
            veorq_u64(veorq_u64(a.high, b.high), veorq_u64(c.high, d.high)),
            veorq_u64(veorq_u64(a.cross, b.cross), veorq_u64(c.cross, d.cross))});
        in += 64;
        blocks -= 4;
    }
    for (size_t i = 0; i < blocks; ++i, in += 16)
        y = arch_ghash_mul((ArchGhash){y.hi ^ load_be64(in), y.lo ^ load_be64(in + 8)}, powers[0]);
    return y;
}
