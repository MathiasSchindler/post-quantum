#include "sha384.h"
#include "internal.h"

static const uint64_t round_key[80] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
};

static uint64_t rotate(uint64_t x, unsigned n) { return x >> n | x << (64 - n); }

static void compress(Sha384 *ctx, const uint8_t *block)
{
    uint64_t w[80];
    for (size_t i = 0; i < 16; ++i) w[i] = load_be64(block + 8 * i);
    for (size_t i = 16; i < 80; ++i) {
        uint64_t x = w[i - 15], y = w[i - 2];
        w[i] = (rotate(x, 1) ^ rotate(x, 8) ^ (x >> 7)) + w[i - 16] + w[i - 7] +
               (rotate(y, 19) ^ rotate(y, 61) ^ (y >> 6));
    }
    uint64_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint64_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (size_t i = 0; i < 80; ++i) {
        uint64_t t = h + (rotate(e, 14) ^ rotate(e, 18) ^ rotate(e, 41)) +
                     ((e & f) ^ (~e & g)) + round_key[i] + w[i];
        uint64_t u = (rotate(a, 28) ^ rotate(a, 34) ^ rotate(a, 39)) +
                     ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = t + u;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
    crypto_wipe(w, sizeof w);
}

void sha384_init(Sha384 *ctx)
{
    static const uint64_t iv[8] = {
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4
    };
    for (size_t i = 0; i < 8; ++i) ctx->state[i] = iv[i];
    ctx->length_low = ctx->length_high = 0;
    ctx->used = 0;
}

void sha384_update(Sha384 *ctx, const void *input, size_t length)
{
    const uint8_t *p = input;
    uint64_t previous = ctx->length_low;
    ctx->length_low += length;
    ctx->length_high += ctx->length_low < previous;
    while (length) {
        if (!ctx->used && length >= SHA384_BLOCK) {
            compress(ctx, p);
            p += SHA384_BLOCK;
            length -= SHA384_BLOCK;
            continue;
        }
        size_t n = SHA384_BLOCK - ctx->used;
        if (n > length) n = length;
        crypto_copy(ctx->block + ctx->used, p, n);
        p += n;
        length -= n;
        ctx->used += n;
        if (ctx->used == SHA384_BLOCK) {
            compress(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

void sha384_final(Sha384 *ctx, uint8_t out[SHA384_BYTES])
{
    ctx->block[ctx->used++] = 0x80;
    if (ctx->used > 112) {
        crypto_zero(ctx->block + ctx->used, SHA384_BLOCK - ctx->used);
        compress(ctx, ctx->block);
        ctx->used = 0;
    }
    crypto_zero(ctx->block + ctx->used, 112 - ctx->used);
    store_be64(ctx->block + 112, ctx->length_high << 3 | ctx->length_low >> 61);
    store_be64(ctx->block + 120, ctx->length_low << 3);
    compress(ctx, ctx->block);
    for (size_t i = 0; i < 6; ++i) store_be64(out + 8 * i, ctx->state[i]);
    crypto_wipe(ctx, sizeof *ctx);
}

void sha384(const void *input, size_t length, uint8_t out[SHA384_BYTES])
{
    Sha384 ctx;
    sha384_init(&ctx);
    sha384_update(&ctx, input, length);
    sha384_final(&ctx, out);
}

typedef struct { Sha384 inner, outer; } Hmac384;

static void hmac_init(Hmac384 *ctx, const void *key, size_t len)
{
    uint8_t block[SHA384_BLOCK];
    crypto_zero(block, sizeof block);
    if (len > SHA384_BLOCK) sha384(key, len, block);
    else crypto_copy(block, key, len);
    for (size_t i = 0; i < sizeof block; ++i) block[i] ^= 0x36;
    sha384_init(&ctx->inner);
    sha384_update(&ctx->inner, block, sizeof block);
    for (size_t i = 0; i < sizeof block; ++i) block[i] ^= 0x36 ^ 0x5c;
    sha384_init(&ctx->outer);
    sha384_update(&ctx->outer, block, sizeof block);
    crypto_wipe(block, sizeof block);
}

static void hmac_final(Hmac384 *ctx, uint8_t out[SHA384_BYTES])
{
    uint8_t digest[SHA384_BYTES];
    sha384_final(&ctx->inner, digest);
    sha384_update(&ctx->outer, digest, sizeof digest);
    sha384_final(&ctx->outer, out);
    crypto_wipe(digest, sizeof digest);
}

void hmac_sha384(const void *key, size_t key_len, const void *message, size_t length,
                 uint8_t out[SHA384_BYTES])
{
    Hmac384 ctx;
    hmac_init(&ctx, key, key_len);
    sha384_update(&ctx.inner, message, length);
    hmac_final(&ctx, out);
}

void hkdf_sha384_extract(const void *salt, size_t salt_len, const void *ikm, size_t ikm_len,
                         uint8_t prk[SHA384_BYTES])
{
    hmac_sha384(salt, salt_len, ikm, ikm_len, prk);
}

bool hkdf_sha384_expand(uint8_t *out, size_t length, const uint8_t prk[SHA384_BYTES],
                        const void *info, size_t info_len)
{
    if (length > 255 * SHA384_BYTES) return false;
    uint8_t last[SHA384_BYTES];
    for (unsigned block = 1; length; ++block) {
        Hmac384 ctx;
        uint8_t counter = (uint8_t)block;
        hmac_init(&ctx, prk, SHA384_BYTES);
        if (block != 1) sha384_update(&ctx.inner, last, sizeof last);
        sha384_update(&ctx.inner, info, info_len);
        sha384_update(&ctx.inner, &counter, 1);
        hmac_final(&ctx, last);
        size_t n = length < sizeof last ? length : sizeof last;
        crypto_copy(out, last, n);
        out += n;
        length -= n;
    }
    crypto_wipe(last, sizeof last);
    return true;
}
