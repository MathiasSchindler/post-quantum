#include "quic_wire.h"
#include "tls_keys.h"
#include "crypto/internal.h"
#include "crypto/quic_crypto.h"

bool quic_varint(TlsSpan *in, uint64_t *value)
{
    if (!in->n) return false;
    size_t n = (size_t)1 << (in->p[0] >> 6);
    if (n > in->n) return false;
    uint64_t x = in->p[0] & 63u;
    for (size_t i = 1; i < n; ++i) x = x << 8 | in->p[i];
    *value = x;
    return tls_take(in, n, NULL);
}

bool quic_bytes(QuicWriter *out, const void *data, size_t size)
{
    if (size > out->cap - out->len) return false;
    crypto_copy(out->p + out->len, data, size);
    out->len += size;
    return true;
}

bool quic_put(QuicWriter *out, uint64_t value)
{
    if (value >= (UINT64_C(1) << 62)) return false;
    size_t n = value < 64 ? 1 : value < 16384 ? 2 : value < (UINT64_C(1) << 30) ? 4 : 8;
    uint8_t data[8];
    store_be64(data, value);
    data[8 - n] |= n == 1 ? 0 : n == 2 ? 0x40 : n == 4 ? 0x80 : 0xc0;
    return quic_bytes(out, data + 8 - n, n);
}

bool quic_slice(TlsSpan *in, uint64_t size, TlsSpan *out)
{
    return size <= in->n && tls_take(in, (size_t)size, out);
}

bool quic_id_equal(const QuicId *a, TlsSpan b)
{
    return a->len == b.n && crypto_equal_mask(a->bytes, b.p, b.n) == 255;
}

void quic_id_copy(QuicId *out, TlsSpan in)
{
    out->len = in.n;
    crypto_copy(out->bytes, in.p, in.n);
}

bool quic_header(const uint8_t *packet, size_t size, QuicHeader *head)
{
    if (size < 1 || !(packet[0] & 0x40)) return false;
    TlsSpan in = {packet + 1, size - 1};
    head->dcid = head->scid = head->token = (TlsSpan){0};
    if (!(packet[0] & 128)) {
        head->level = QUIC_APP;
        if (!tls_take(&in, QUIC_CID, &head->dcid)) return false;
        head->pn_at = 1 + QUIC_CID;
        head->packet_len = size;
        return in.n >= 20;
    }
    if (size < 7 || packet[1] || packet[2] || packet[3] || packet[4] != 1) return false;
    unsigned type = (packet[0] >> 4) & 3u;
    if (type != 0 && type != 2) return false;
    head->level = type == 0 ? QUIC_INITIAL : QUIC_HANDSHAKE;
    if (!tls_take(&in, 4, NULL) || !tls_vector(&in, 1, &head->dcid) ||
        !tls_vector(&in, 1, &head->scid) || head->dcid.n > 20 || head->scid.n > 20) return false;
    uint64_t n;
    if (type == 0 && (!quic_varint(&in, &n) || !quic_slice(&in, n, &head->token))) return false;
    if (!quic_varint(&in, &n) || n > in.n || n < 20) return false;
    head->pn_at = size - in.n;
    head->packet_len = head->pn_at + (size_t)n;
    return true;
}

#define Q_INITIAL(out, size, secret, label) quic_initial_expand(out, size, secret, label, sizeof(label) - 1)

static void initial_keys(QuicKeys *keys, const uint8_t initial[32], bool server)
{
    if (server) Q_INITIAL(keys->secret, 32, initial, "server in");
    else Q_INITIAL(keys->secret, 32, initial, "client in");
    Q_INITIAL(keys->key, 16, keys->secret, "quic key");
    Q_INITIAL(keys->iv, 12, keys->secret, "quic iv");
    Q_INITIAL(keys->hp, 16, keys->secret, "quic hp");
    quic_initial_key(&keys->gcm, keys->key);
    arch_aes_init(&keys->header, keys->hp, 16);
}

void quic_initial_keys(QuicKeys *read, QuicKeys *write, const QuicId *dcid)
{
    uint8_t initial[32];
    quic_initial_secret(initial, dcid->bytes, dcid->len);
    initial_keys(read, initial, false);
    initial_keys(write, initial, true);
    crypto_wipe(initial, sizeof initial);
}

static void packet_keys(QuicKeys *keys)
{
    TLS_EXPAND(keys->key, sizeof keys->key, keys->secret, "quic key", NULL, 0);
    TLS_EXPAND(keys->iv, sizeof keys->iv, keys->secret, "quic iv", NULL, 0);
    aes256_gcm_key(&keys->gcm, keys->key);
}

void quic_traffic_keys(QuicKeys *keys, const uint8_t secret[48])
{
    crypto_copy(keys->secret, secret, sizeof keys->secret);
    packet_keys(keys);
    TLS_EXPAND(keys->hp, sizeof keys->hp, secret, "quic hp", NULL, 0);
    arch_aes_init(&keys->header, keys->hp, sizeof keys->hp);
}

void quic_update_key(QuicKeys *next, const QuicKeys *current)
{
    TLS_EXPAND(next->secret, sizeof next->secret, current->secret, "quic ku", NULL, 0);
    packet_keys(next);
    crypto_copy(next->hp, current->hp, sizeof next->hp);
    crypto_copy((uint8_t *)&next->header, (const uint8_t *)&current->header, sizeof next->header);
}

static void nonce_for(const QuicKeys *keys, uint64_t pn, uint8_t nonce[12])
{
    crypto_copy(nonce, keys->iv, 12);
    for (size_t i = 0; i < 8; ++i) nonce[11 - i] ^= (uint8_t)(pn >> (8*i));
}

bool quic_unprotect(uint8_t *pkt, const QuicHeader *head, const QuicKeys *hp,
                    uint64_t expected, uint64_t *pn, size_t *aad)
{
    uint8_t mask[16];
    arch_aes_encrypt(&hp->header, mask, pkt + head->pn_at + 4);
    pkt[0] ^= mask[0] & (head->level == QUIC_APP ? 31u : 15u);
    unsigned width = (pkt[0] & 3u) + 1;
    uint64_t truncated = 0;
    for (unsigned i = 0; i < width; ++i) {
        pkt[head->pn_at + i] ^= mask[i+1];
        truncated = truncated << 8 | pkt[head->pn_at + i];
    }
    uint64_t window = UINT64_C(1) << (8 * width), half = window / 2;
    uint64_t candidate = (expected & ~(window - 1)) | truncated;
    if (candidate + half <= expected && candidate + window < (UINT64_C(1) << 62)) candidate += window;
    else if (candidate > expected + half && candidate >= window) candidate -= window;
    *pn = candidate;
    *aad = head->pn_at + width;
    return candidate < (UINT64_C(1) << 62);
}

bool quic_decrypt(uint8_t *pkt, const QuicHeader *head, const QuicKeys *keys,
                  uint64_t pn, size_t aad, TlsSpan *frames)
{
    uint8_t nonce[12], *ciphertext = pkt + aad;
    size_t length = head->packet_len - aad - 16;
    nonce_for(keys, pn, nonce);
    bool ok = aes_gcm_open(&keys->gcm, ciphertext, ciphertext + length, nonce, pkt, aad, ciphertext, length);
    if (ok) *frames = (TlsSpan){ciphertext, length};
    crypto_wipe(nonce, sizeof nonce);
    return ok;
}

static bool cid(QuicWriter *out, const QuicId *id)
{
    uint8_t length = (uint8_t)id->len;
    return quic_bytes(out, &length, 1) && quic_bytes(out, id->bytes, id->len);
}

size_t quic_encrypt(uint8_t out[QUIC_MTU], QuicLevel level, const QuicId *dcid, const QuicId *scid,
                    const QuicKeys *keys, uint64_t pn, unsigned phase, const uint8_t *frames,
                    size_t length, bool pad)
{
    QuicWriter h = {out, 0, QUIC_MTU};
    if (level != QUIC_APP) {
        uint8_t prefix[] = {level == QUIC_INITIAL ? 0xc3 : 0xe3, 0, 0, 0, 1};
        if (!quic_bytes(&h, prefix, sizeof prefix) || !cid(&h, dcid) || !cid(&h, scid)) return 0;
        if (level == QUIC_INITIAL && !quic_put(&h, 0)) return 0;
        size_t body = pad ? QUIC_MTU - h.len - 2 : length + 4 + 16;
        uint8_t field[2];
        tls_put16(field, body | 0x4000);
        if (!quic_bytes(&h, field, sizeof field)) return 0;
    } else {
        uint8_t prefix = (uint8_t)(0x43 | (phase << 2));
        if (!quic_bytes(&h, &prefix, 1) || !quic_bytes(&h, dcid->bytes, dcid->len)) return 0;
    }
    size_t pn_at = h.len;
    uint8_t trunc[4];
    tls_put16(trunc, (size_t)(pn >> 16));
    tls_put16(trunc + 2, (size_t)pn);
    if (!quic_bytes(&h, trunc, sizeof trunc) || length > QUIC_MTU - h.len - 16) return 0;
    uint8_t *encrypted = out + h.len, nonce[12], mask[16];
    crypto_copy(encrypted, frames, length);
    if (pad) {
        size_t padded = QUIC_MTU - h.len - 16;
        crypto_zero(encrypted + length, padded - length);
        length = padded;
    }
    nonce_for(keys, pn, nonce);
    bool ok = aes_gcm_seal(&keys->gcm, encrypted, encrypted + length, nonce, out, h.len, encrypted, length);
    crypto_wipe(nonce, sizeof nonce);
    if (!ok) return 0;
    arch_aes_encrypt(&keys->header, mask, encrypted);
    out[0] ^= mask[0] & (level == QUIC_APP ? 31u : 15u);
    for (size_t i = 0; i < 4; ++i) out[pn_at + i] ^= mask[i+1];
    return h.len + length + 16;
}

size_t quic_retry_packet(uint8_t out[QUIC_MTU], const QuicId *original, const QuicId *client,
                         const QuicId *retry, const uint8_t *token, size_t token_len)
{
    static const uint8_t key[16] = {0xbe,0x0c,0x69,0x0b,0x9f,0x66,0x57,0x5a,0x1d,0x76,0x6b,0x54,0xe3,0x68,0xc8,0x4e};
    static const uint8_t nonce[12] = {0x46,0x15,0x99,0xd3,0x5d,0x63,0x2b,0xf2,0x23,0x98,0x25,0xbb};
    uint8_t pseudo[256];
    QuicWriter p = {pseudo, 0, sizeof pseudo - 16};
    uint8_t prefix[] = {0xff, 0, 0, 0, 1};
    if (!cid(&p, original)) return 0;
    size_t start = p.len;
    if (!quic_bytes(&p, prefix, sizeof prefix) || !cid(&p, client) || !cid(&p, retry) ||
        !quic_bytes(&p, token, token_len) ||
        !quic_initial_seal(NULL, pseudo + p.len, key, nonce, pseudo, p.len, NULL, 0)) return 0;
    crypto_copy(out, pseudo + start, p.len - start + 16);
    return p.len - start + 16;
}
