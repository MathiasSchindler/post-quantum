#include "keccak.h"
#include "internal.h"

static uint64_t rol(uint64_t x, unsigned n) { return (x << n) | (x >> ((64 - n) & 63)); }

static void keccak_f(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    };
    static const uint8_t rotation[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
        41, 45, 15, 21, 8, 18, 2, 61, 56, 14
    };
    uint64_t c[5], b[25];
    for (size_t round = 0; round < 24; ++round) {
        for (size_t x = 0; x < 5; ++x) c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (size_t x = 0; x < 5; ++x) {
            uint64_t d = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
            for (size_t y = 0; y < 5; ++y)
                b[y + 5 * ((2*x + 3*y) % 5)] = rol(a[x + 5*y] ^ d, rotation[x + 5*y]);
        }
        for (size_t y = 0; y < 25; y += 5)
            for (size_t x = 0; x < 5; ++x)
                a[y+x] = b[y+x] ^ (~b[y + (x+1)%5] & b[y + (x+2)%5]);
        a[0] ^= rc[round];
    }
    crypto_wipe(c, sizeof c);
    crypto_wipe(b, sizeof b);
}

void keccak_init(Keccak *ctx, size_t rate)
{
    for (size_t i = 0; i < 25; ++i) ctx->lanes[i] = 0;
    ctx->used = 0;
    ctx->rate = rate;
}

void keccak_absorb(Keccak *ctx, const void *in, size_t length)
{
    const uint8_t *p = in;
    while (length--) {
        size_t i = ctx->used++;
        ctx->lanes[i / 8] ^= (uint64_t)*p++ << (8 * (i % 8));
        if (ctx->used == ctx->rate) {
            keccak_f(ctx->lanes);
            ctx->used = 0;
        }
    }
}

void keccak_pad(Keccak *ctx, uint8_t domain)
{
    size_t i = ctx->used;
    ctx->lanes[i / 8] ^= (uint64_t)domain << (8 * (i % 8));
    ctx->lanes[ctx->rate / 8 - 1] ^= UINT64_C(1) << 63;
    keccak_f(ctx->lanes);
    ctx->used = 0;
}

void keccak_squeeze(Keccak *ctx, void *out, size_t length)
{
    uint8_t *p = out;
    while (length--) {
        if (ctx->used == ctx->rate) {
            keccak_f(ctx->lanes);
            ctx->used = 0;
        }
        size_t i = ctx->used++;
        *p++ = (uint8_t)(ctx->lanes[i / 8] >> (8 * (i % 8)));
    }
}

static void sponge(size_t rate, uint8_t domain, const void *in, size_t n, void *out, size_t len)
{
    Keccak ctx;
    keccak_init(&ctx, rate);
    keccak_absorb(&ctx, in, n);
    keccak_pad(&ctx, domain);
    keccak_squeeze(&ctx, out, len);
    crypto_wipe(&ctx, sizeof ctx);
}

void sha3_256(const void *in, size_t length, uint8_t out[32])
{ sponge(136, 0x06, in, length, out, 32); }
void sha3_512(const void *in, size_t length, uint8_t out[64])
{ sponge(72, 0x06, in, length, out, 64); }
void shake128(const void *in, size_t length, void *out, size_t out_len)
{ sponge(SHAKE128_RATE, 0x1f, in, length, out, out_len); }
void shake256(const void *in, size_t length, void *out, size_t out_len)
{ sponge(SHAKE256_RATE, 0x1f, in, length, out, out_len); }
