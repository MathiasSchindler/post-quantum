#include "arch/crypto.h"
#include "crypto/internal.h"

static uint8_t xtime(uint8_t x)
{
    uint32_t v = x;
    return (uint8_t)((v << 1) ^ ((0u - (v >> 7)) & 0x1b));
}

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint32_t x = 0;
    for (unsigned i = 0; i < 8; ++i) {
        x ^= (0u - (((uint32_t)b >> i) & 1u)) & a;
        a = xtime(a);
    }
    return (uint8_t)x;
}

static uint32_t rol_byte(uint32_t x, unsigned n) { return ((x << n) | (x >> (8 - n))) & 255u; }

static uint8_t substitute(uint8_t x)
{
    /* GF(2^8) inversion (including zero) and the FIPS 197 affine transform. */
    uint8_t p2 = gf_mul(x, x);
    uint8_t p3 = gf_mul(p2, x);
    uint8_t p6 = gf_mul(p3, p3);
    uint8_t p12 = gf_mul(p6, p6);
    uint8_t p15 = gf_mul(p12, p3);
    uint8_t p30 = gf_mul(p15, p15);
    uint8_t p60 = gf_mul(p30, p30);
    uint8_t p120 = gf_mul(p60, p60);
    uint8_t p240 = gf_mul(p120, p120);
    uint32_t y = gf_mul(gf_mul(p240, p12), p2);
    return (uint8_t)(y ^ rol_byte(y, 1) ^ rol_byte(y, 2) ^ rol_byte(y, 3) ^ rol_byte(y, 4) ^ 0x63u);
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
            rcon = xtime(rcon);
        } else if (key_len == 32 && i % key_len == 16) {
            for (size_t j = 0; j < 4; ++j) temp[j] = substitute(temp[j]);
        }
        for (size_t j = 0; j < 4; ++j) ctx->round[i + j] = ctx->round[i + j - key_len] ^ temp[j];
    }
    crypto_wipe(temp, sizeof temp);
}

void arch_aes_encrypt(const ArchAes *ctx, uint8_t out[16], const uint8_t in[16])
{
    uint8_t s[16], t[16];
    for (size_t i = 0; i < 16; ++i) s[i] = in[i] ^ ctx->round[i];
    for (size_t round = 1; round <= ctx->rounds; ++round) {
        for (size_t col = 0; col < 4; ++col)
            for (size_t row = 0; row < 4; ++row)
                t[4*col + row] = substitute(s[4*((col + row) % 4) + row]);
        if (round != ctx->rounds) {
            for (size_t i = 0; i < 16; i += 4) {
                uint8_t a = t[i], b = t[i+1], c = t[i+2], d = t[i+3];
                uint8_t sum = a ^ b ^ c ^ d;
                t[i] ^= sum ^ xtime(a ^ b);
                t[i+1] ^= sum ^ xtime(b ^ c);
                t[i+2] ^= sum ^ xtime(c ^ d);
                t[i+3] ^= sum ^ xtime(d ^ a);
            }
        }
        for (size_t i = 0; i < 16; ++i) s[i] = t[i] ^ ctx->round[16*round + i];
    }
    crypto_copy(out, s, 16);
    crypto_wipe(s, sizeof s);
    crypto_wipe(t, sizeof t);
}

ArchGhash arch_ghash_mul(ArchGhash x, ArchGhash h)
{
    ArchGhash z = {0, 0};
    for (unsigned i = 0; i < 128; ++i) {
        uint64_t mask = UINT64_C(0) - (x.hi >> 63);
        z.hi ^= h.hi & mask;
        z.lo ^= h.lo & mask;
        x.hi = x.hi << 1 | x.lo >> 63;
        x.lo <<= 1;
        uint64_t reduction = UINT64_C(0) - (h.lo & 1);
        h.lo = h.lo >> 1 | h.hi << 63;
        h.hi = h.hi >> 1 ^ (reduction & UINT64_C(0xe100000000000000));
    }
    return z;
}

void arch_aes_encrypt4(const ArchAes *ctx, uint8_t out[64], const uint8_t in[64])
{
    for (size_t i = 0; i < 4; ++i) arch_aes_encrypt(ctx, out + 16 * i, in + 16 * i);
}

ArchGhash arch_ghash_blocks(ArchGhash y, const ArchGhash powers[4],
                            const uint8_t *in, size_t blocks)
{
    for (size_t i = 0; i < blocks; ++i, in += 16)
        y = arch_ghash_mul((ArchGhash){y.hi ^ load_be64(in), y.lo ^ load_be64(in + 8)}, powers[0]);
    return y;
}

