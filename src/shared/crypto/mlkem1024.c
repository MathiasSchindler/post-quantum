#include "mlkem1024.h"
#include "internal.h"
#include "keccak.h"

enum { N = 256, Q = 3329, K = 4, POLY12 = 384, U_BYTES = 352 };
typedef uint32_t Poly[N];

static void roots(uint32_t *zeta)
{
    uint32_t power = 1;
    for (unsigned i = 0; i < 128; ++i) {
        unsigned j = 0;
        for (unsigned b = 0; b < 7; ++b) j = (j << 1) | ((i >> b) & 1);
        zeta[j] = power;
        power = power * 17 % Q;
    }
}

static void ntt(Poly p, const uint32_t *zeta)
{
    size_t i = 1;
    for (size_t len = 128; len >= 2; len /= 2)
        for (size_t start = 0; start < N; start += 2 * len) {
            uint32_t w = zeta[i++];
            for (size_t j = start; j < start + len; ++j) {
                uint32_t t = w * p[j + len] % Q;
                p[j + len] = (p[j] + Q - t) % Q;
                p[j] = (p[j] + t) % Q;
            }
        }
}

static void invntt(Poly p, const uint32_t *zeta)
{
    size_t i = 127;
    for (size_t len = 2; len <= 128; len *= 2)
        for (size_t start = 0; start < N; start += 2 * len) {
            uint32_t w = zeta[i--];
            for (size_t j = start; j < start + len; ++j) {
                uint32_t t = p[j], u = p[j + len];
                p[j] = (t + u) % Q;
                p[j + len] = w * (u + Q - t) % Q;
            }
        }
    for (size_t j = 0; j < N; ++j) p[j] = p[j] * 3303 % Q;
}

static void mul_add(Poly sum, const Poly a, const Poly b, const uint32_t *zeta)
{
    for (size_t i = 0; i < 128; ++i) {
        size_t j = 2*i;
        uint32_t gamma = (zeta[i] * zeta[i] % Q) * 17 % Q;
        uint32_t x = a[j]*b[j] + (a[j+1]*b[j+1] % Q)*gamma;
        uint32_t y = a[j]*b[j+1] + a[j+1]*b[j];
        sum[j] = (sum[j] + x) % Q;
        sum[j+1] = (sum[j+1] + y) % Q;
    }
}

/* SampleNTT absorbs the column first, followed by the row (FIPS 203, Alg. 7). */
static void sample_matrix(Poly p, const uint8_t *rho, uint8_t column, uint8_t row)
{
    Keccak ctx;
    uint8_t suffix[2] = {column, row}, block[SHAKE128_RATE];
    keccak_init(&ctx, SHAKE128_RATE);
    keccak_absorb(&ctx, rho, 32);
    keccak_absorb(&ctx, suffix, sizeof suffix);
    keccak_pad(&ctx, 0x1f);
    size_t n = 0;
    while (n < N) {
        keccak_squeeze(&ctx, block, sizeof block);
        for (size_t i = 0; i < sizeof block && n < N; i += 3) {
            uint32_t a = block[i] | ((uint32_t)(block[i+1] & 15u) << 8);
            uint32_t b = ((uint32_t)block[i+2] << 4) | ((uint32_t)block[i+1] >> 4);
            if (a < Q) p[n++] = a;
            if (b < Q && n < N) p[n++] = b;
        }
    }
    crypto_wipe(&ctx, sizeof ctx);
    crypto_wipe(block, sizeof block);
}

static void sample_noise(Poly p, const uint8_t *seed, uint8_t nonce)
{
    uint8_t input[33], output[128];
    crypto_copy(input, seed, 32);
    input[32] = nonce;
    shake256(input, sizeof input, output, sizeof output);
    for (size_t i = 0; i < N; ++i) {
        uint32_t nibble = ((uint32_t)output[i/2] >> (4*(i%2))) & 15u;
        uint32_t positive = (nibble & 1u) + ((nibble >> 1) & 1u);
        uint32_t negative = ((nibble >> 2) & 1u) + (nibble >> 3);
        p[i] = (Q + positive - negative) % Q;
    }
    crypto_wipe(input, sizeof input);
    crypto_wipe(output, sizeof output);
}

static void zero_poly(Poly p)
{
    for (size_t i = 0; i < N; ++i) p[i] = 0;
}

static uint32_t compress(uint32_t x, unsigned width)
{
    return (((x << width) + Q/2) / Q) & ((1u << width) - 1);
}

static void unpack_compressed(Poly p, const uint8_t *in, unsigned width)
{
    unpack_bits(p, in, N, width);
    for (size_t i = 0; i < N; ++i) p[i] = (Q*p[i] + (1u << (width - 1))) >> width;
}

static void pack_compressed(uint8_t *out, Poly p, unsigned width)
{
    for (size_t i = 0; i < N; ++i) p[i] = compress(p[i], width);
    pack_bits(out, p, N, width);
}

static void unpack_key(Poly p, const uint8_t *in)
{
    unpack_bits(p, in, N, 12);
    for (size_t i = 0; i < N; ++i) p[i] %= Q;
}

static bool check_ek(const uint8_t *ek, size_t length, unsigned k)
{
    if (!ek || length != k * POLY12 + 32) return false;
    for (size_t i = 0; i < k * POLY12; i += 3) {
        uint32_t a = ek[i] | ((uint32_t)(ek[i+1] & 15u) << 8);
        uint32_t b = ((uint32_t)ek[i+2] << 4) | ((uint32_t)ek[i+1] >> 4);
        if (a >= Q || b >= Q) return false;
    }
    return true;
}

bool mlkem1024_check_ek(const uint8_t *ek, size_t length) { return check_ek(ek, length, K); }
bool mlkem768_check_ek(const uint8_t *ek, size_t length) { return check_ek(ek, length, 3); }

static void pke_keygen(MlKem1024Scratch *w, uint8_t *ek, uint8_t *dk, const uint8_t *d)
{
    uint8_t input[33], seeds[64];
    crypto_copy(input, d, 32);
    input[32] = K;
    sha3_512(input, sizeof input, seeds);
    for (uint8_t i = 0; i < K; ++i) {
        sample_noise(w->poly[i], seeds + 32, i);
        ntt(w->poly[i], w->roots);
        pack_bits(dk + i*POLY12, w->poly[i], N, 12);
    }
    for (uint8_t row = 0; row < K; ++row) {
        sample_noise(w->poly[4], seeds + 32, (uint8_t)(K + row));
        ntt(w->poly[4], w->roots);
        for (uint8_t col = 0; col < K; ++col) {
            sample_matrix(w->poly[5], seeds, col, row);
            mul_add(w->poly[4], w->poly[5], w->poly[col], w->roots);
        }
        pack_bits(ek + row*POLY12, w->poly[4], N, 12);
    }
    crypto_copy(ek + K*POLY12, seeds, 32);
    crypto_wipe(input, sizeof input);
    crypto_wipe(seeds, sizeof seeds);
}

static void pke_encrypt(MlKem1024Scratch *w, uint8_t *ct, const uint8_t *ek,
                         const uint8_t *m, const uint8_t *r, uint8_t k)
{
    unsigned du = k == 4 ? 11u : 10u, dv = k == 4 ? 5u : 4u;
    size_t u_bytes = 32 * du;
    uint32_t *sum = w->poly[4], *poly = w->poly[5];
    const uint8_t *rho = ek + k*POLY12;
    for (uint8_t i = 0; i < k; ++i) {
        sample_noise(w->poly[i], r, i);
        ntt(w->poly[i], w->roots);
    }
    for (uint8_t row = 0; row < k; ++row) {
        zero_poly(sum);
        for (uint8_t col = 0; col < k; ++col) {
            sample_matrix(poly, rho, row, col);
            mul_add(sum, poly, w->poly[col], w->roots);
        }
        invntt(sum, w->roots);
        sample_noise(poly, r, (uint8_t)(k + row));
        for (size_t i = 0; i < N; ++i) sum[i] = (sum[i] + poly[i]) % Q;
        pack_compressed(ct + row*u_bytes, sum, du);
    }
    zero_poly(sum);
    for (size_t j = 0; j < k; ++j) {
        unpack_key(poly, ek + j*POLY12);
        mul_add(sum, poly, w->poly[j], w->roots);
    }
    invntt(sum, w->roots);
    sample_noise(poly, r, (uint8_t)(2*k));
    for (size_t i = 0; i < N; ++i) {
        uint32_t bit = ((uint32_t)m[i/8] >> (i%8)) & 1;
        sum[i] = (sum[i] + poly[i] + bit * ((Q + 1)/2)) % Q;
    }
    pack_compressed(ct + k*u_bytes, sum, dv);
}

static void pke_decrypt(MlKem1024Scratch *w, uint8_t *m, const uint8_t *dk, const uint8_t *ct)
{
    uint32_t *sum = w->poly[2], *u = w->poly[0], *s = w->poly[1];
    zero_poly(sum);
    for (size_t j = 0; j < K; ++j) {
        unpack_compressed(u, ct + j*U_BYTES, 11);
        ntt(u, w->roots);
        unpack_key(s, dk + j*POLY12);
        mul_add(sum, s, u, w->roots);
    }
    invntt(sum, w->roots);
    unpack_compressed(u, ct + K*U_BYTES, 5);
    for (size_t i = 0; i < N; ++i) u[i] = (u[i] + Q - sum[i]) % Q;
    pack_compressed(m, u, 1);
}

bool mlkem1024_keygen(MlKem1024Scratch *work, uint8_t ek[MLKEM1024_EK_BYTES],
                      uint8_t dk[MLKEM1024_DK_BYTES], CryptoRandom rng)
{
    uint8_t seed[64];
    bool ok = rng.fill && rng.fill(rng.context, seed, sizeof seed);
    if (ok) {
        roots(work->roots);
        pke_keygen(work, ek, dk, seed);
        crypto_copy(dk + K*POLY12, ek, MLKEM1024_EK_BYTES);
        sha3_256(ek, MLKEM1024_EK_BYTES, dk + K*POLY12 + MLKEM1024_EK_BYTES);
        crypto_copy(dk + MLKEM1024_DK_BYTES - 32, seed + 32, 32);
        crypto_wipe(work, sizeof *work);
    }
    crypto_wipe(seed, sizeof seed);
    return ok;
}

static bool encaps(MlKem1024Scratch *work, uint8_t *ct, uint8_t *secret, const uint8_t *ek,
                   size_t ek_len, CryptoRandom rng, uint8_t k)
{
    if (!check_ek(ek, ek_len, k)) return false;
    uint8_t m_hash[64], kr[64];
    bool ok = rng.fill && rng.fill(rng.context, m_hash, 32);
    if (ok) {
        sha3_256(ek, ek_len, m_hash + 32);
        sha3_512(m_hash, sizeof m_hash, kr);
        roots(work->roots);
        pke_encrypt(work, ct, ek, m_hash, kr + 32, k);
        crypto_copy(secret, kr, 32);
        crypto_wipe(kr, sizeof kr);
        crypto_wipe(work, sizeof *work);
    }
    crypto_wipe(m_hash, sizeof m_hash);
    return ok;
}

bool mlkem1024_encaps(MlKem1024Scratch *work, uint8_t ct[MLKEM1024_CT_BYTES],
                      uint8_t secret[32], const uint8_t *ek, size_t ek_len, CryptoRandom rng)
{ return encaps(work, ct, secret, ek, ek_len, rng, K); }

bool mlkem768_encaps(MlKem1024Scratch *work, uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t secret[32], const uint8_t *ek, size_t ek_len, CryptoRandom rng)
{ return encaps(work, ct, secret, ek, ek_len, rng, 3); }

bool mlkem1024_decaps(MlKem1024Scratch *work, uint8_t secret[MLKEM1024_SECRET_BYTES],
                      const uint8_t *dk, size_t dk_len, const uint8_t *ct, size_t ct_len)
{
    if (!dk || !ct || dk_len != MLKEM1024_DK_BYTES || ct_len != MLKEM1024_CT_BYTES) return false;
    const uint8_t *ek = dk + K*POLY12, *h = ek + MLKEM1024_EK_BYTES, *z = h + 32;
    uint8_t m_hash[64], kr[64], rejection[32], candidate[MLKEM1024_CT_BYTES];
    sha3_256(ek, MLKEM1024_EK_BYTES, m_hash + 32);
    if (crypto_equal_mask(m_hash + 32, h, 32) != 255) {
        crypto_wipe(m_hash, sizeof m_hash);
        return false;
    }
    roots(work->roots);
    pke_decrypt(work, m_hash, dk, ct);
    sha3_512(m_hash, sizeof m_hash, kr);
    Keccak ctx;
    keccak_init(&ctx, SHAKE256_RATE);
    keccak_absorb(&ctx, z, 32);
    keccak_absorb(&ctx, ct, ct_len);
    keccak_pad(&ctx, 0x1f);
    keccak_squeeze(&ctx, rejection, sizeof rejection);
    crypto_wipe(&ctx, sizeof ctx);
    pke_encrypt(work, candidate, ek, m_hash, kr + 32, K);
    uint8_t match = crypto_equal_mask(ct, candidate, ct_len);
    for (size_t i = 0; i < 32; ++i) secret[i] = (kr[i] & match) | (rejection[i] & (uint8_t)~match);
    crypto_wipe(&match, sizeof match);
    crypto_wipe(work, sizeof *work);
    crypto_wipe(m_hash, sizeof m_hash);
    crypto_wipe(kr, sizeof kr);
    crypto_wipe(rejection, sizeof rejection);
    crypto_wipe(candidate, sizeof candidate);
    return true;
}
