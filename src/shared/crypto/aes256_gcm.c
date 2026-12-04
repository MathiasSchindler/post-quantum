#include "aes256_gcm.h"
#include "internal.h"
#include "quic_crypto.h"
#include "arch/crypto.h"

static ArchGhash ghash_update(ArchGhash y, const ArchGhash powers[4], const uint8_t *in, size_t length)
{
    uint8_t block[16];
    size_t full = length / 16;
    if (full) {
        y = arch_ghash_blocks(y, powers, in, full);
        in += full * 16;
        length -= full * 16;
    }
    if (length) {
        crypto_zero(block, sizeof block);
        crypto_copy(block, in, length);
        y = arch_ghash_mul((ArchGhash){y.hi ^ load_be64(block), y.lo ^ load_be64(block + 8)}, powers[0]);
    }
    crypto_wipe(block, sizeof block);
    return y;
}

static void authenticate(const AesGcmKey *ctx, uint8_t tag[16], const uint8_t initial[16],
                         const void *aad, size_t aad_len, const uint8_t *ciphertext, size_t length)
{
    uint8_t block[16];
    ArchGhash h = ctx->powers[0];
    ArchGhash y = ghash_update((ArchGhash){0, 0}, ctx->powers, aad, aad_len);
    y = ghash_update(y, ctx->powers, ciphertext, length);
    y = arch_ghash_mul((ArchGhash){y.hi ^ ((uint64_t)aad_len * 8), y.lo ^ ((uint64_t)length * 8)}, h);
    arch_aes_encrypt(&ctx->aes, block, initial);
    store_be64(tag, y.hi ^ load_be64(block));
    store_be64(tag + 8, y.lo ^ load_be64(block + 8));
    crypto_wipe(block, sizeof block);
    crypto_wipe(&h, sizeof h);
    crypto_wipe(&y, sizeof y);
}

static void counter_xor(const ArchAes *ctx, uint8_t *out, const uint8_t *in, size_t len,
                        const uint8_t initial[16])
{
    uint8_t counter[64], stream[64];
    for (size_t i = 0; i < 4; ++i) crypto_copy(counter + 16 * i, initial, 16);
    uint32_t index = 2;
    while (len >= 64) {
        for (size_t block = 0; block < 4; ++block, ++index)
            for (size_t i = 0; i < 4; ++i)
                counter[16 * block + 12 + i] = (uint8_t)(index >> (24 - 8 * i));
        arch_aes_encrypt4(ctx, stream, counter);
        for (size_t i = 0; i < 64; ++i) out[i] = in[i] ^ stream[i];
        len -= 64;
        in += 64;
        out += 64;
    }
    for (; len; ++index) {
        for (size_t i = 0; i < 4; ++i) counter[12+i] = (uint8_t)(index >> (24 - 8*i));
        arch_aes_encrypt(ctx, stream, counter);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; ++i) out[i] = in[i] ^ stream[i];
        len -= n;
        in += n;
        out += n;
    }
    crypto_wipe(counter, sizeof counter);
    crypto_wipe(stream, sizeof stream);
}

static void initial_counter(uint8_t counter[16], const uint8_t nonce[12])
{
    crypto_copy(counter, nonce, 12);
    counter[12] = counter[13] = counter[14] = 0;
    counter[15] = 1;
}

static bool lengths_valid(size_t aad, size_t text)
{
    return (uint64_t)aad <= UINT64_MAX / 8 &&
           (uint64_t)text <= (UINT64_C(0x100000000) - 2) * 16;
}

bool aes_gcm_seal(const AesGcmKey *ctx, uint8_t *ciphertext, uint8_t tag[16],
                     const uint8_t nonce[12], const void *aad, size_t aad_len,
                     const uint8_t *plaintext, size_t length)
{
    if (!lengths_valid(aad_len, length)) return false;
    uint8_t counter[16];
    initial_counter(counter, nonce);
    counter_xor(&ctx->aes, ciphertext, plaintext, length, counter);
    authenticate(ctx, tag, counter, aad, aad_len, ciphertext, length);
    return true;
}

bool aes_gcm_open(const AesGcmKey *ctx, uint8_t *plaintext, const uint8_t tag[16],
                     const uint8_t nonce[12], const void *aad, size_t aad_len,
                     const uint8_t *ciphertext, size_t length)
{
    if (!lengths_valid(aad_len, length)) return false;
    uint8_t counter[16], expected[16];
    initial_counter(counter, nonce);
    authenticate(ctx, expected, counter, aad, aad_len, ciphertext, length);
    bool valid = crypto_equal_mask(tag, expected, sizeof expected) == 255;
    if (valid) counter_xor(&ctx->aes, plaintext, ciphertext, length, counter);
    crypto_wipe(expected, sizeof expected);
    return valid;
}

static void gcm_key(AesGcmKey *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t block[16] = {0};
    arch_aes_init(&ctx->aes, key, key_len);
    arch_aes_encrypt(&ctx->aes, block, block);
    ctx->powers[0] = (ArchGhash){load_be64(block), load_be64(block + 8)};
    for (size_t i = 1; i < 4; ++i)
        ctx->powers[i] = arch_ghash_mul(ctx->powers[i - 1], ctx->powers[0]);
    crypto_wipe(block, sizeof block);
}

void aes256_gcm_key(AesGcmKey *ctx, const uint8_t key[32])
{ gcm_key(ctx, key, 32); }

void quic_initial_key(AesGcmKey *ctx, const uint8_t key[16])
{ gcm_key(ctx, key, 16); }

static bool gcm_seal(uint8_t *ciphertext, uint8_t tag[16], const uint8_t *key, size_t key_len,
                     const uint8_t nonce[12], const void *aad, size_t aad_len,
                     const uint8_t *plaintext, size_t length)
{
    if (!lengths_valid(aad_len, length)) return false;
    AesGcmKey ctx;
    gcm_key(&ctx, key, key_len);
    bool ok = aes_gcm_seal(&ctx, ciphertext, tag, nonce, aad, aad_len, plaintext, length);
    crypto_wipe(&ctx, sizeof ctx);
    return ok;
}

static bool gcm_open(uint8_t *plaintext, const uint8_t tag[16], const uint8_t *key, size_t key_len,
                     const uint8_t nonce[12], const void *aad, size_t aad_len,
                     const uint8_t *ciphertext, size_t length)
{
    if (!lengths_valid(aad_len, length)) return false;
    AesGcmKey ctx;
    gcm_key(&ctx, key, key_len);
    bool ok = aes_gcm_open(&ctx, plaintext, tag, nonce, aad, aad_len, ciphertext, length);
    crypto_wipe(&ctx, sizeof ctx);
    return ok;
}

bool aes256_gcm_seal(uint8_t *ct, uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                     const void *aad, size_t aad_len, const uint8_t *text, size_t length)
{ return gcm_seal(ct, tag, key, 32, nonce, aad, aad_len, text, length); }

bool aes256_gcm_open(uint8_t *text, const uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                     const void *aad, size_t aad_len, const uint8_t *ct, size_t length)
{ return gcm_open(text, tag, key, 32, nonce, aad, aad_len, ct, length); }

bool quic_initial_seal(uint8_t *ct, uint8_t tag[16], const uint8_t key[16], const uint8_t iv[12],
                       const void *aad, size_t aad_len, const uint8_t *text, size_t size)
{ return gcm_seal(ct, tag, key, 16, iv, aad, aad_len, text, size); }

bool quic_initial_open(uint8_t *text, const uint8_t tag[16], const uint8_t key[16], const uint8_t iv[12],
                       const void *aad, size_t aad_len, const uint8_t *ct, size_t size)
{ return gcm_open(text, tag, key, 16, iv, aad, aad_len, ct, size); }

void quic_header_mask(uint8_t out[16], const uint8_t *key, bool initial, const uint8_t sample[16])
{
    ArchAes ctx;
    arch_aes_init(&ctx, key, initial ? 16 : 32);
    arch_aes_encrypt(&ctx, out, sample);
    crypto_wipe(&ctx, sizeof ctx);
}
