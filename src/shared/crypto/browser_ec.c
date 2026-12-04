#include "browser_ec.h"
#include "internal.h"
#include "sha384.h"

enum { LIMBS = 12 };
typedef uint32_t Number[LIMBS];
typedef struct { size_t n; uint32_t inv; Number mod, r2; } Field;

static const Field curve25519 = {
    8, 0x286bca1b, {0xffffffed,0xffffffff,0xffffffff,0xffffffff,0xffffffff,0xffffffff,0xffffffff,0x7fffffff},
    {0x5a4}
};
static const Field curve384 = {
    12, 1, {0xffffffff,0,0,0xffffffff,0xfffffffe,0xffffffff,0xffffffff,0xffffffff,
            0xffffffff,0xffffffff,0xffffffff,0xffffffff},
    {1,0xfffffffe,0,2,0,0xfffffffe,0,2,1}
};
static const Field order384 = {
    12, 0xe88fdc45, {0xccc52973,0xecec196a,0x48b0a77a,0x581a0db2,0xf4372ddf,0xc7634d81,
                     0xffffffff,0xffffffff,0xffffffff,0xffffffff,0xffffffff,0xffffffff},
    {0x19b409a9,0x2d319b24,0xdf1aa419,0xff3d81e5,0xfcb82947,0xbc3e483a,
     0x4aab1cc5,0xd40d4917,0x28266895,0x3fb05b7a,0x2b39bf21,0x0c84ee01}
};
static const Number one = {1};
static const Number gx = {0x72760ab7,0x3a545e38,0xbf55296c,0x5502f25d,0x82542a38,0x59f741e0,
                          0x8ba79b98,0x6e1d3b62,0xf320ad74,0x8eb1c71e,0xbe8b0537,0xaa87ca22};
static const Number gy = {0x90ea0e5f,0x7a431d7c,0x1d7e819d,0x0a60b1ce,0xb5f0b8c0,0xe9da3113,
                          0x289a147c,0xf8f41dbd,0x9292dc29,0x5d9e98bf,0x96262c6f,0x3617de4a};

static uint32_t subtract(const Field *f, Number out, const Number a, const Number b)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < f->n; ++i) {
        uint64_t x = (uint64_t)a[i] - b[i] - borrow;
        out[i] = (uint32_t)x;
        borrow = x >> 63;
    }
    return (uint32_t)borrow;
}

static void select_number(const Field *f, Number out, const Number a, const Number b, uint32_t mask)
{
    for (size_t i = 0; i < f->n; ++i) out[i] = a[i] ^ ((a[i] ^ b[i]) & mask);
}

static void copy_number(const Field *f, Number out, const Number a)
{
    for (size_t i = 0; i < f->n; ++i) out[i] = a[i];
}

static void reduce(const Field *f, Number out, const Number a, uint32_t high)
{
    Number minus;
    uint32_t borrow = subtract(f, minus, a, f->mod);
    select_number(f, out, a, minus, 0u - ((borrow ^ 1u) | high));
    crypto_wipe(minus, sizeof minus);
}

/* Montgomery multiplication with a fixed-width schoolbook product and REDC. */
static void multiply(const Field *f, Number out, const Number a, const Number b)
{
    uint32_t w[2*LIMBS + 1];
    size_t n = f->n;
    for (size_t i = 0; i <= 2*n; ++i) w[i] = 0;
    for (size_t i = 0; i < n; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < n; ++j) {
            uint64_t acc = (uint64_t)a[i] * b[j] + w[i+j] + carry;
            w[i+j] = (uint32_t)acc;
            carry = acc >> 32;
        }
        w[i+n] = (uint32_t)carry;
    }
    for (size_t i = 0; i < n; ++i) {
        uint32_t factor = w[i] * f->inv;
        uint64_t carry = 0;
        for (size_t j = 0; j < n; ++j) {
            uint64_t acc = (uint64_t)factor * f->mod[j] + w[i+j] + carry;
            w[i+j] = (uint32_t)acc;
            carry = acc >> 32;
        }
        for (size_t j = i+n; j <= 2*n; ++j) {
            uint64_t acc = (uint64_t)w[j] + carry;
            w[j] = (uint32_t)acc;
            carry = acc >> 32;
        }
    }
    reduce(f, out, w + n, w[2*n]);
    crypto_wipe(w, sizeof w);
}

static void add(const Field *f, Number out, const Number a, const Number b)
{
    Number sum;
    uint64_t carry = 0;
    for (size_t i = 0; i < f->n; ++i) {
        uint64_t x = (uint64_t)a[i] + b[i] + carry;
        sum[i] = (uint32_t)x;
        carry = x >> 32;
    }
    reduce(f, out, sum, (uint32_t)carry);
    crypto_wipe(sum, sizeof sum);
}

static void sub(const Field *f, Number out, const Number a, const Number b)
{
    uint32_t mask = 0u - subtract(f, out, a, b);
    uint64_t carry = 0;
    for (size_t i = 0; i < f->n; ++i) {
        uint64_t x = (uint64_t)out[i] + (f->mod[i] & mask) + carry;
        out[i] = (uint32_t)x;
        carry = x >> 32;
    }
}

static uint32_t zero_mask(const Field *f, const Number a)
{
    uint32_t v = 0;
    for (size_t i = 0; i < f->n; ++i) v |= a[i];
    return ((v | (0u - v)) >> 31) - 1u;
}

static void invert(const Field *f, Number out, const Number a)
{
    Number z, e, two = {2};
    (void)subtract(f, e, f->mod, two);
    multiply(f, z, one, f->r2);
    for (size_t i = 32*f->n; i-- > 0;) {
        multiply(f, z, z, z);
        if ((e[i/32] >> (i%32)) & 1u) multiply(f, z, z, a);
    }
    copy_number(f, out, z);
    crypto_wipe(z, sizeof z);
}

static void from_bytes(Number out, const uint8_t *bytes, size_t n, bool big)
{
    for (size_t i = 0; i < n/4; ++i) out[i] = 0;
    for (size_t i = 0; i < n; ++i)
        out[i/4] |= (uint32_t)bytes[big ? n-1-i : i] << (8*(i%4));
}

static void to_bytes(uint8_t *out, const Number a, size_t n, bool big)
{
    for (size_t i = 0; i < n; ++i) out[big ? n-1-i : i] = (uint8_t)(a[i/4] >> (8*(i%4)));
}

static void swap(const Field *f, Number a, Number b, uint32_t bit)
{
    uint32_t mask = 0u - bit;
    for (size_t i = 0; i < f->n; ++i) {
        uint32_t v = (a[i] ^ b[i]) & mask;
        a[i] ^= v;
        b[i] ^= v;
    }
}

bool x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t peer[32])
{
    const Field *f = &curve25519;
    struct { Number x, x2, z2, x3, z3, a24, a, b, aa, bb, e, c, d, da, cb; } q;
    uint8_t key[32];
    crypto_copy(key, scalar, 32);
    key[0] &= 248;
    key[31] = (uint8_t)((key[31] & 127u) | 64u);
    from_bytes(q.x, peer, 32, false);
    q.x[7] &= 0x7fffffff;
    reduce(f, q.x, q.x, 0);
    multiply(f, q.x, q.x, f->r2);
    multiply(f, q.x2, one, f->r2);
    for (size_t j = 0; j < f->n; ++j) q.z2[j] = 0;
    copy_number(f, q.x3, q.x);
    copy_number(f, q.z3, q.x2);
    const Number a24 = {121665};
    multiply(f, q.a24, a24, f->r2);
    uint32_t previous = 0;
    for (size_t i = 255; i-- > 0;) {
        uint32_t bit = (uint32_t)(key[i/8] >> (i%8)) & 1;
        swap(f, q.x2, q.x3, bit ^ previous);
        swap(f, q.z2, q.z3, bit ^ previous);
        previous = bit;
        add(f, q.a, q.x2, q.z2); sub(f, q.b, q.x2, q.z2);
        multiply(f, q.aa, q.a, q.a); multiply(f, q.bb, q.b, q.b);
        sub(f, q.e, q.aa, q.bb);
        add(f, q.c, q.x3, q.z3); sub(f, q.d, q.x3, q.z3);
        multiply(f, q.da, q.d, q.a); multiply(f, q.cb, q.c, q.b);
        add(f, q.x3, q.da, q.cb); multiply(f, q.x3, q.x3, q.x3);
        sub(f, q.z3, q.da, q.cb); multiply(f, q.z3, q.z3, q.z3); multiply(f, q.z3, q.z3, q.x);
        multiply(f, q.x2, q.aa, q.bb);
        multiply(f, q.z2, q.a24, q.e); add(f, q.z2, q.aa, q.z2); multiply(f, q.z2, q.e, q.z2);
    }
    swap(f, q.x2, q.x3, previous);
    swap(f, q.z2, q.z3, previous);
    invert(f, q.z2, q.z2);
    multiply(f, q.x2, q.x2, q.z2);
    multiply(f, q.x2, q.x2, one);
    bool valid = zero_mask(f, q.x2) == 0;
    to_bytes(out, q.x2, 32, false);
    crypto_wipe(key, sizeof key);
    crypto_wipe(&q, sizeof q);
    return valid;
}

typedef struct { Number x, y, z; } Point;

static void double_point(Point *out, const Point *p)
{
    const Field *f = &curve384;
    struct { Number delta, gamma, beta, alpha, t, u; } q;
    multiply(f, q.delta, p->z, p->z);
    multiply(f, q.gamma, p->y, p->y);
    multiply(f, q.beta, p->x, q.gamma);
    sub(f, q.t, p->x, q.delta); add(f, q.u, p->x, q.delta);
    multiply(f, q.alpha, q.t, q.u);
    add(f, q.t, q.alpha, q.alpha); add(f, q.alpha, q.alpha, q.t);
    add(f, q.beta, q.beta, q.beta); add(f, q.beta, q.beta, q.beta);
    multiply(f, out->x, q.alpha, q.alpha);
    add(f, q.t, q.beta, q.beta); sub(f, out->x, out->x, q.t);
    add(f, out->z, p->y, p->z); multiply(f, out->z, out->z, out->z);
    sub(f, out->z, out->z, q.gamma); sub(f, out->z, out->z, q.delta);
    sub(f, q.t, q.beta, out->x); multiply(f, out->y, q.alpha, q.t);
    multiply(f, q.t, q.gamma, q.gamma);
    add(f, q.t, q.t, q.t); add(f, q.t, q.t, q.t); add(f, q.t, q.t, q.t);
    sub(f, out->y, out->y, q.t);
    crypto_wipe(&q, sizeof q);
}

static void choose_point(Point *p, const Point *a, const Point *b, uint32_t mask)
{
    select_number(&curve384, p->x, a->x, b->x, mask);
    select_number(&curve384, p->y, a->y, b->y, mask);
    select_number(&curve384, p->z, a->z, b->z, mask);
}

static void add_generator(Point *out, const Point *p, const Point *g)
{
    const Field *f = &curve384;
    struct { Number zz, h, hh, i, j, r, v, t; Point twice; } q;
    multiply(f, q.zz, p->z, p->z);
    multiply(f, q.h, g->x, q.zz); sub(f, q.h, q.h, p->x);
    multiply(f, q.r, g->y, p->z); multiply(f, q.r, q.r, q.zz);
    sub(f, q.r, q.r, p->y); add(f, q.r, q.r, q.r);
    multiply(f, q.hh, q.h, q.h); add(f, q.i, q.hh, q.hh); add(f, q.i, q.i, q.i);
    multiply(f, q.j, q.h, q.i); multiply(f, q.v, p->x, q.i);
    multiply(f, out->x, q.r, q.r);
    sub(f, out->x, out->x, q.j); sub(f, out->x, out->x, q.v); sub(f, out->x, out->x, q.v);
    sub(f, out->y, q.v, out->x); multiply(f, out->y, out->y, q.r);
    multiply(f, q.t, p->y, q.j); add(f, q.t, q.t, q.t); sub(f, out->y, out->y, q.t);
    add(f, out->z, p->z, q.h); multiply(f, out->z, out->z, out->z);
    sub(f, out->z, out->z, q.zz); sub(f, out->z, out->z, q.hh);
    double_point(&q.twice, p);
    choose_point(out, out, &q.twice, zero_mask(f, q.h) & zero_mask(f, q.r));
    choose_point(out, out, g, zero_mask(f, p->z));
    crypto_wipe(&q, sizeof q);
}

static void generator(Point *out, const Number scalar)
{
    const Field *f = &curve384;
    Point g, p, twice, sum;
    multiply(f, g.x, gx, f->r2); multiply(f, g.y, gy, f->r2); multiply(f, g.z, one, f->r2);
    for (size_t i = 0; i < f->n; ++i) { p.x[i] = 0; p.y[i] = g.z[i]; p.z[i] = 0; }
    for (size_t i = 384; i-- > 0;) {
        double_point(&twice, &p);
        add_generator(&sum, &twice, &g);
        choose_point(&p, &twice, &sum, 0u - ((scalar[i/32] >> (i%32)) & 1u));
    }
    invert(f, p.z, p.z);
    multiply(f, g.z, p.z, p.z);
    multiply(f, g.x, p.x, g.z);
    multiply(f, g.y, p.y, g.z); multiply(f, g.y, g.y, p.z);
    multiply(f, out->x, g.x, one); multiply(f, out->y, g.y, one);
    crypto_wipe(&p, sizeof p); crypto_wipe(&twice, sizeof twice);
    crypto_wipe(&sum, sizeof sum); crypto_wipe(&g, sizeof g);
}

static bool scalar_valid(const Number scalar)
{
    Number ignored;
    uint32_t below = subtract(&order384, ignored, scalar, order384.mod);
    crypto_wipe(ignored, sizeof ignored);
    return (below & (zero_mask(&order384, scalar) + 1)) != 0;
}

bool p384_public(uint8_t out[P384_POINT_BYTES], const uint8_t secret[P384_KEY_BYTES])
{
    Number d;
    Point q;
    from_bytes(d, secret, P384_KEY_BYTES, true);
    bool valid = scalar_valid(d);
    if (valid) {
        generator(&q, d);
        out[0] = 4;
        to_bytes(out + 1, q.x, P384_KEY_BYTES, true);
        to_bytes(out + 1 + P384_KEY_BYTES, q.y, P384_KEY_BYTES, true);
    }
    crypto_wipe(d, sizeof d);
    crypto_wipe(&q, sizeof q);
    return valid;
}

static size_t encode_integer(uint8_t *out, const Number a)
{
    uint8_t bytes[48];
    to_bytes(bytes, a, sizeof bytes, true);
    size_t start = 0;
    while (start < sizeof bytes - 1 && bytes[start] == 0) ++start;
    size_t pad = bytes[start] >> 7, len = sizeof bytes - start;
    out[0] = 2;
    out[1] = (uint8_t)(len + pad);
    out[2] = 0;
    crypto_copy(out + 2 + pad, bytes + start, len);
    return 2 + pad + len;
}

size_t p384_sign(uint8_t der[P384_SIG_MAX], const uint8_t secret[P384_KEY_BYTES],
                 const void *message, size_t length, CryptoRandom rng)
{
    const Field *f = &order384;
    struct { uint8_t bytes[48]; Number d, k, z, r, s; Point point; } q;
    from_bytes(q.d, secret, P384_KEY_BYTES, true);
    size_t len = 0;
    if (rng.fill && scalar_valid(q.d)) {
        multiply(f, q.d, q.d, f->r2);
        sha384(message, length, q.bytes);
        from_bytes(q.z, q.bytes, sizeof q.bytes, true);
        reduce(f, q.z, q.z, 0); multiply(f, q.z, q.z, f->r2);
        for (unsigned attempt = 0; attempt < 128; ++attempt) {
            if (!rng.fill(rng.context, q.bytes, sizeof q.bytes)) break;
            from_bytes(q.k, q.bytes, sizeof q.bytes, true);
            if (!scalar_valid(q.k)) continue;
            generator(&q.point, q.k);
            reduce(f, q.r, q.point.x, 0);
            if (zero_mask(f, q.r)) continue;
            multiply(f, q.k, q.k, f->r2); invert(f, q.k, q.k);
            multiply(f, q.s, q.r, f->r2); multiply(f, q.s, q.s, q.d); add(f, q.s, q.s, q.z);
            multiply(f, q.s, q.s, q.k); multiply(f, q.s, q.s, one);
            if (zero_mask(f, q.s)) continue;
            len = encode_integer(der + 2, q.r);
            len += encode_integer(der + 2 + len, q.s);
            der[0] = 0x30;
            der[1] = (uint8_t)len;
            len += 2;
            break;
        }
    }
    crypto_wipe(&q, sizeof q);
    return len;
}
