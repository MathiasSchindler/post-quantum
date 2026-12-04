#include "mldsa87.h"
#include "internal.h"
#include "keccak.h"

enum {
    N = 256, Q = 8380417, K = 8, L = 7, D = 13, ETA = 2, TAU = 60,
    BETA = TAU * ETA, GAMMA1 = 1 << 19, GAMMA2 = (Q - 1) / 32, OMEGA = 75,
    ETA_BYTES = 96, T0_BYTES = 416, T1_BYTES = 320, Z_BYTES = 640,
    CHALLENGE_BYTES = 64, W1_BYTES = 128, HINT_OFFSET = CHALLENGE_BYTES + L * Z_BYTES,
    MAX_ATTEMPTS = 821
};
typedef uint32_t Poly[N];

static uint32_t mul(uint32_t a, uint32_t b) { return (uint32_t)((uint64_t)a * b % Q); }

static void roots(uint32_t *zeta)
{
    uint32_t power = 1;
    for (unsigned i = 0; i < N; ++i) {
        unsigned j = 0;
        for (unsigned b = 0; b < 8; ++b) j = (j << 1) | ((i >> b) & 1);
        zeta[j] = power;
        power = mul(power, 1753);
    }
}

static void ntt(Poly p, const uint32_t *zeta)
{
    size_t i = 1;
    for (size_t len = N/2; len; len /= 2)
        for (size_t start = 0; start < N; start += 2*len) {
            uint32_t w = zeta[i++];
            for (size_t j = start; j < start + len; ++j) {
                uint32_t t = mul(w, p[j + len]);
                p[j + len] = (p[j] + Q - t) % Q;
                p[j] = (p[j] + t) % Q;
            }
        }
}

static void invntt(Poly p, const uint32_t *zeta)
{
    size_t i = N - 1;
    for (size_t len = 1; len < N; len *= 2)
        for (size_t start = 0; start < N; start += 2*len) {
            uint32_t w = zeta[i--];
            for (size_t j = start; j < start + len; ++j) {
                uint32_t t = p[j], u = p[j + len];
                p[j] = (t + u) % Q;
                p[j + len] = mul(w, (u + Q - t) % Q);
            }
        }
    for (size_t i2 = 0; i2 < N; ++i2) p[i2] = mul(p[i2], 8347681);
}

static uint32_t residue(int32_t x) { return (uint32_t)(x + Q * (x < 0)); }
static int32_t centered(uint32_t x) { return (int32_t)x - Q * (x > Q/2); }

static uint32_t magnitude(int32_t x)
{
    uint32_t mask = 0u - ((uint32_t)x >> 31);
    return (((uint32_t)x) ^ mask) - mask;
}

static void start_xof(Keccak *xof, size_t rate, const uint8_t *seed, size_t n, unsigned nonce)
{
    uint8_t suffix[2] = {(uint8_t)nonce, (uint8_t)(nonce >> 8)};
    keccak_init(xof, rate);
    keccak_absorb(xof, seed, n);
    keccak_absorb(xof, suffix, sizeof suffix);
    keccak_pad(xof, 0x1f);
}

static void sample_matrix(Poly out, const uint8_t *rho, unsigned row, unsigned col)
{
    Keccak ctx;
    uint8_t block[SHAKE128_RATE];
    start_xof(&ctx, SHAKE128_RATE, rho, 32, col | (row << 8));
    size_t n = 0;
    while (n < N) {
        keccak_squeeze(&ctx, block, sizeof block);
        for (size_t i = 0; i < sizeof block && n < N; i += 3) {
            uint32_t x = block[i] | ((uint32_t)block[i+1] << 8) | ((uint32_t)(block[i+2] & 127u) << 16);
            if (x < Q) out[n++] = x;
        }
    }
    crypto_wipe(&ctx, sizeof ctx);
    crypto_wipe(block, sizeof block);
}

static void matrix_row(MlDsa87Scratch *work, Poly out, Poly v[L], const uint8_t *rho, unsigned row)
{
    for (size_t i = 0; i < N; ++i) out[i] = 0;
    for (unsigned j = 0; j < L; ++j) {
        sample_matrix(work->matrix_entry, rho, row, j);
        for (size_t i = 0; i < N; ++i)
            out[i] = (out[i] + mul(work->matrix_entry[i], v[j][i])) % Q;
    }
}

static void matrix_expand(uint32_t matrix[K][L][N], const uint8_t *rho)
{
    for (unsigned row = 0; row < K; ++row)
        for (unsigned col = 0; col < L; ++col)
            sample_matrix(matrix[row][col], rho, row, col);
}

static void matrix_row_cached(Poly out, Poly v[L], const uint32_t matrix[L][N])
{
    for (size_t i = 0; i < N; ++i) out[i] = 0;
    for (unsigned j = 0; j < L; ++j)
        for (size_t i = 0; i < N; ++i)
            out[i] = (out[i] + mul(matrix[j][i], v[j][i])) % Q;
}

bool mldsa87_matrix_cache_init(MlDsa87MatrixCache *cache, const uint8_t *sk, size_t sk_len)
{
    if (!cache || !sk || sk_len != MLDSA87_SK_BYTES) return false;
    crypto_copy(cache->rho, sk, sizeof cache->rho);
    matrix_expand(cache->matrix, cache->rho);
    return true;
}

/* ExpandS returns the encoded form of eta-bounded coefficients (FIPS 204, Alg. 33). */
static void sample_secret(Poly out, const uint8_t *rho, unsigned nonce)
{
    Keccak ctx;
    start_xof(&ctx, SHAKE256_RATE, rho, 64, nonce);
    size_t n = 0;
    while (n < N) {
        uint8_t x;
        keccak_squeeze(&ctx, &x, 1);
        if ((x & 15u) < 15u) out[n++] = (x & 15u) % 5u;
        if (x < 240u && n < N) out[n++] = (x >> 4) % 5u;
        crypto_wipe(&x, sizeof x);
    }
    crypto_wipe(&ctx, sizeof ctx);
}

static void sample_mask(Poly out, const uint8_t *rho, unsigned nonce)
{
    Keccak ctx;
    uint8_t encoded[Z_BYTES];
    start_xof(&ctx, SHAKE256_RATE, rho, 64, nonce);
    keccak_squeeze(&ctx, encoded, sizeof encoded);
    unpack_bits(out, encoded, N, 20);
    for (size_t i = 0; i < N; ++i) out[i] = residue(GAMMA1 - (int32_t)out[i]);
    crypto_wipe(encoded, sizeof encoded);
    crypto_wipe(&ctx, sizeof ctx);
}

static void sample_challenge(Poly out, const uint8_t *hash)
{
    Keccak ctx;
    uint8_t sign[8];
    for (size_t i = 0; i < N; ++i) out[i] = 0;
    keccak_init(&ctx, SHAKE256_RATE);
    keccak_absorb(&ctx, hash, CHALLENGE_BYTES);
    keccak_pad(&ctx, 0x1f);
    keccak_squeeze(&ctx, sign, sizeof sign);
    for (size_t i = N - TAU; i < N; ++i) {
        uint8_t j;
        do keccak_squeeze(&ctx, &j, 1); while ((size_t)j > i);
        size_t n = i - (N - TAU);
        uint32_t bit = ((uint32_t)sign[n/8] >> (n%8)) & 1;
        uint32_t replacement = 1 + (Q - 2) * bit, old = 0;
        /* During signing this challenge might never be published. */
        for (size_t at = 0; at < N; ++at) {
            uint32_t mask = 0u - (uint32_t)(at == j);
            old |= out[at] & mask;
            out[at] ^= (out[at] ^ replacement) & mask;
        }
        uint32_t same = 0u - (uint32_t)(i == j);
        out[i] = (old & ~same) | (replacement & same);
    }
    crypto_wipe(sign, sizeof sign);
    crypto_wipe(&ctx, sizeof ctx);
}

static uint32_t decompose(uint32_t x, int32_t *low)
{
    uint32_t high = (x + GAMMA2 - 1) / (2 * GAMMA2);
    *low = (int32_t)x - (int32_t)(high * (2 * GAMMA2)) - (high == 16);
    return high & 15;
}

static void absorb_high(Keccak *ctx, const Poly high)
{
    uint8_t encoded[W1_BYTES];
    pack_bits(encoded, high, N, 4);
    keccak_absorb(ctx, encoded, sizeof encoded);
    crypto_wipe(encoded, sizeof encoded);
}

static void representative(uint8_t mu[64], const uint8_t tr[64], const void *message, size_t length,
                            const void *context, size_t context_len)
{
    Keccak ctx;
    const uint8_t domain[2] = {0, (uint8_t)context_len};
    keccak_init(&ctx, SHAKE256_RATE);
    keccak_absorb(&ctx, tr, 64);
    keccak_absorb(&ctx, domain, sizeof domain);
    keccak_absorb(&ctx, context, context_len);
    keccak_absorb(&ctx, message, length);
    keccak_pad(&ctx, 0x1f);
    keccak_squeeze(&ctx, mu, 64);
    crypto_wipe(&ctx, sizeof ctx);
}

bool mldsa87_keygen(MlDsa87Scratch *work, uint8_t pk[MLDSA87_PK_BYTES],
                    uint8_t sk[MLDSA87_SK_BYTES], CryptoRandom rng)
{
    uint8_t seed[34], expanded[128];
    if (!rng.fill || !rng.fill(rng.context, seed, 32)) {
        crypto_wipe(seed, sizeof seed);
        return false;
    }
    seed[32] = K;
    seed[33] = L;
    shake256(seed, sizeof seed, expanded, sizeof expanded);
    crypto_copy(pk, expanded, 32);
    crypto_copy(sk, expanded, 32);
    crypto_copy(sk + 32, expanded + 96, 32);
    roots(work->roots);
    for (unsigned j = 0; j < L; ++j) {
        uint32_t *p = work->s1[j];
        sample_secret(p, expanded + 32, j);
        pack_bits(sk + 128 + j*ETA_BYTES, p, N, 3);
        for (size_t i = 0; i < N; ++i) p[i] = residue(ETA - (int32_t)p[i]);
        ntt(p, work->roots);
    }
    for (unsigned row = 0; row < K; ++row) {
        uint32_t *t = work->w[row], *low = work->temporary;
        matrix_row(work, t, work->s1, expanded, row);
        invntt(t, work->roots);
        sample_secret(low, expanded + 32, L + row);
        pack_bits(sk + 128 + (L+row)*ETA_BYTES, low, N, 3);
        for (size_t i = 0; i < N; ++i) {
            uint32_t x = (t[i] + Q + ETA - low[i]) % Q;
            uint32_t high = (x + (1u << (D-1)) - 1) >> D;
            low[i] = (1u << (D-1)) + (high << D) - x;
            t[i] = high;
        }
        pack_bits(pk + 32 + row*T1_BYTES, t, N, 10);
        pack_bits(sk + 128 + (K+L)*ETA_BYTES + row*T0_BYTES, low, N, D);
    }
    shake256(pk, MLDSA87_PK_BYTES, sk + 64, 64);
    crypto_wipe(seed, sizeof seed);
    crypto_wipe(expanded, sizeof expanded);
    crypto_wipe(work, sizeof *work);
    return true;
}

static bool load_secrets(MlDsa87Scratch *work, const uint8_t *sk)
{
    uint32_t invalid = 0;
    for (size_t j = 0; j < L + K; ++j) {
        uint32_t *p = j < L ? work->s1[j] : work->s2[j - L];
        unpack_bits(p, sk + 128 + j*ETA_BYTES, N, 3);
        for (size_t i = 0; i < N; ++i) {
            invalid |= p[i] > 2*ETA;
            p[i] = residue(ETA - (int32_t)p[i]);
        }
        ntt(p, work->roots);
    }
    for (size_t row = 0; row < K; ++row) {
        uint32_t *p = work->t0[row];
        unpack_bits(p, sk + 128 + (K+L)*ETA_BYTES + row*T0_BYTES, N, D);
        for (size_t i = 0; i < N; ++i) p[i] = residue((1 << (D-1)) - (int32_t)p[i]);
        ntt(p, work->roots);
    }
    return invalid == 0;
}

static void challenge_product(MlDsa87Scratch *work, Poly out, const Poly secret)
{
    for (size_t i = 0; i < N; ++i) out[i] = mul(work->challenge[i], secret[i]);
    invntt(out, work->roots);
}

static bool sign_attempt(MlDsa87Scratch *work, uint8_t challenge[CHALLENGE_BYTES],
                          const uint32_t matrix[K][L][N], const uint8_t mu[64],
                          const uint8_t seed[64], unsigned nonce)
{
    for (unsigned j = 0; j < L; ++j) {
        sample_mask(work->y[j], seed, nonce + j);
        for (size_t i = 0; i < N; ++i) work->z[j][i] = work->y[j][i];
        ntt(work->z[j], work->roots);
    }
    Keccak ctx;
    keccak_init(&ctx, SHAKE256_RATE);
    keccak_absorb(&ctx, mu, 64);
    for (unsigned row = 0; row < K; ++row) {
        matrix_row_cached(work->w[row], work->z, matrix[row]);
        invntt(work->w[row], work->roots);
        for (size_t i = 0; i < N; ++i) {
            int32_t low;
            work->temporary[i] = decompose(work->w[row][i], &low);
        }
        absorb_high(&ctx, work->temporary);
    }
    keccak_pad(&ctx, 0x1f);
    keccak_squeeze(&ctx, challenge, CHALLENGE_BYTES);
    crypto_wipe(&ctx, sizeof ctx);
    sample_challenge(work->challenge, challenge);
    ntt(work->challenge, work->roots);

    uint32_t bad = 0, weight = 0;
    for (size_t j = 0; j < L; ++j) {
        challenge_product(work, work->z[j], work->s1[j]);
        for (size_t i = 0; i < N; ++i) {
            int32_t z = centered((work->z[j][i] + work->y[j][i]) % Q);
            bad |= magnitude(z) >= GAMMA1 - BETA;
            work->z[j][i] = (uint32_t)(GAMMA1 - z);
        }
    }
    for (size_t row = 0; row < K; ++row) {
        challenge_product(work, work->temporary, work->s2[row]);
        challenge_product(work, work->matrix_entry, work->t0[row]);
        for (size_t i = 0; i < N; ++i) {
            uint32_t r = (work->w[row][i] + Q - work->temporary[i]) % Q;
            uint32_t ct0 = work->matrix_entry[i];
            int32_t low, unused;
            uint32_t high = decompose(r, &low);
            uint32_t hint = high != decompose((r + ct0) % Q, &unused);
            bad |= magnitude(low) >= GAMMA2 - BETA;
            bad |= magnitude(centered(ct0)) >= GAMMA2;
            work->w[row][i] = hint;
            weight += hint;
        }
    }
    return (bad | (weight > OMEGA)) == 0;
}

static void pack_signature(MlDsa87Scratch *work, uint8_t *signature, const uint8_t *challenge)
{
    crypto_copy(signature, challenge, CHALLENGE_BYTES);
    for (size_t j = 0; j < L; ++j)
        pack_bits(signature + CHALLENGE_BYTES + j*Z_BYTES, work->z[j], N, 20);
    uint8_t *hint = signature + HINT_OFFSET;
    crypto_zero(hint, OMEGA);
    size_t weight = 0;
    for (size_t row = 0; row < K; ++row) {
        for (unsigned i = 0; i < N; ++i)
            if (work->w[row][i]) hint[weight++] = (uint8_t)i;
        hint[OMEGA + row] = (uint8_t)weight;
    }
}

static bool sign_arguments_valid(const uint8_t *sk, size_t sk_len, uint8_t *signature,
                                 const void *message, size_t message_len,
                                 const void *context, size_t context_len)
{
    return sk && sk_len == MLDSA87_SK_BYTES && signature &&
           context_len <= MLDSA87_CONTEXT_MAX && (!context_len || context) &&
           (!message_len || message);
}

static bool sign_matrix(MlDsa87Scratch *work, const uint32_t matrix[K][L][N],
                        uint8_t signature[MLDSA87_SIG_BYTES], const uint8_t *sk,
                        const void *message, size_t message_len, const void *context,
                        size_t context_len, CryptoRandom rng)
{
    uint8_t input[128], nonce_seed[64], challenge[CHALLENGE_BYTES];
    if (!rng.fill || !rng.fill(rng.context, input + 32, 32)) {
        crypto_wipe(input, sizeof input);
        return false;
    }
    roots(work->roots);
    bool ok = false;
    if (load_secrets(work, sk)) {
        crypto_copy(input, sk + 32, 32);
        representative(input + 64, sk + 64, message, message_len, context, context_len);
        shake256(input, sizeof input, nonce_seed, sizeof nonce_seed);
        for (unsigned attempt = 0; attempt < MAX_ATTEMPTS; ++attempt) {
            if (sign_attempt(work, challenge, matrix, input + 64, nonce_seed, attempt*L)) {
                pack_signature(work, signature, challenge);
                ok = true;
                break;
            }
        }
    }
    crypto_wipe(work, sizeof *work);
    crypto_wipe(challenge, sizeof challenge);
    crypto_wipe(input, sizeof input);
    crypto_wipe(nonce_seed, sizeof nonce_seed);
    return ok;
}

bool mldsa87_sign(MlDsa87Scratch *work, uint8_t signature[MLDSA87_SIG_BYTES],
                  const uint8_t *sk, size_t sk_len, const void *message, size_t message_len,
                  const void *context, size_t context_len, CryptoRandom rng)
{
    if (!work || !sign_arguments_valid(sk, sk_len, signature, message, message_len, context, context_len))
        return false;
    uint32_t matrix[K][L][N];
    matrix_expand(matrix, sk);
    bool ok = sign_matrix(work, (const uint32_t (*)[L][N])matrix, signature, sk,
                          message, message_len, context, context_len, rng);
    crypto_wipe(matrix, sizeof matrix);
    return ok;
}

bool mldsa87_sign_cached(MlDsa87Scratch *work, const MlDsa87MatrixCache *cache,
                         uint8_t signature[MLDSA87_SIG_BYTES], const uint8_t *sk, size_t sk_len,
                         const void *message, size_t message_len, const void *context,
                         size_t context_len, CryptoRandom rng)
{
    if (!work || !cache ||
        !sign_arguments_valid(sk, sk_len, signature, message, message_len, context, context_len) ||
        crypto_equal_mask(cache->rho, sk, sizeof cache->rho) != 255)
        return false;
    return sign_matrix(work, (const uint32_t (*)[L][N])cache->matrix, signature, sk,
                       message, message_len, context, context_len, rng);
}

static bool unpack_signature(MlDsa87Scratch *work, const uint8_t *signature)
{
    const uint8_t *hint = signature + HINT_OFFSET;
    unsigned last = 0;
    for (size_t row = 0; row < K; ++row) {
        unsigned end = hint[OMEGA + row];
        if (end < last || end > OMEGA) return false;
        for (size_t i = 0; i < N; ++i) work->w[row][i] = 0;
        for (unsigned i = last; i < end; ++i) {
            if (i > last && hint[i] <= hint[i-1]) return false;
            work->w[row][hint[i]] = 1;
        }
        last = end;
    }
    for (unsigned i = last; i < OMEGA; ++i) if (hint[i]) return false;
    for (size_t j = 0; j < L; ++j) {
        uint32_t *p = work->z[j];
        unpack_bits(p, signature + CHALLENGE_BYTES + j*Z_BYTES, N, 20);
        for (size_t i = 0; i < N; ++i) {
            int32_t z = GAMMA1 - (int32_t)p[i];
            if (magnitude(z) >= GAMMA1 - BETA) return false;
            p[i] = residue(z);
        }
        ntt(p, work->roots);
    }
    return true;
}

bool mldsa87_verify(MlDsa87Scratch *work, const uint8_t *pk, size_t pk_len,
                    const void *message, size_t message_len, const void *context, size_t context_len,
                    const uint8_t *signature, size_t signature_len)
{
    if (!pk || pk_len != MLDSA87_PK_BYTES || !signature || signature_len != MLDSA87_SIG_BYTES ||
        context_len > MLDSA87_CONTEXT_MAX || (!context && context_len) || (!message && message_len))
        return false;
    roots(work->roots);
    if (!unpack_signature(work, signature)) {
        crypto_wipe(work, sizeof *work);
        return false;
    }
    uint8_t tr[64], mu[64], expected[CHALLENGE_BYTES];
    shake256(pk, pk_len, tr, sizeof tr);
    representative(mu, tr, message, message_len, context, context_len);
    sample_challenge(work->challenge, signature);
    ntt(work->challenge, work->roots);
    Keccak ctx;
    keccak_init(&ctx, SHAKE256_RATE);
    keccak_absorb(&ctx, mu, sizeof mu);
    for (unsigned row = 0; row < K; ++row) {
        uint32_t *sum = work->temporary, *t = work->t0[0];
        matrix_row(work, sum, work->z, pk, row);
        unpack_bits(t, pk + 32 + row*T1_BYTES, N, 10);
        for (size_t i = 0; i < N; ++i) t[i] <<= D;
        ntt(t, work->roots);
        for (size_t i = 0; i < N; ++i)
            sum[i] = (sum[i] + Q - mul(work->challenge[i], t[i])) % Q;
        invntt(sum, work->roots);
        for (size_t i = 0; i < N; ++i) {
            int32_t low;
            uint32_t high = decompose(sum[i], &low);
            if (work->w[row][i]) high = (high + (low > 0 ? 1u : 15u)) & 15u;
            sum[i] = high;
        }
        absorb_high(&ctx, sum);
    }
    keccak_pad(&ctx, 0x1f);
    keccak_squeeze(&ctx, expected, sizeof expected);
    bool valid = crypto_equal_mask(signature, expected, sizeof expected) == 255;
    crypto_wipe(&ctx, sizeof ctx);
    crypto_wipe(tr, sizeof tr);
    crypto_wipe(mu, sizeof mu);
    crypto_wipe(expected, sizeof expected);
    crypto_wipe(work, sizeof *work);
    return valid;
}
