#include "tls_record.h"
#include "tls_keys.h"
#include "tls_wire.h"
#include "crypto/internal.h"

void tls_record_key(TlsRecordKey *key, const uint8_t secret[SHA384_BYTES])
{
    crypto_copy(key->secret, secret, SHA384_BYTES);
    TLS_EXPAND(key->key, sizeof key->key, secret, "key", NULL, 0);
    TLS_EXPAND(key->iv, sizeof key->iv, secret, "iv", NULL, 0);
    aes256_gcm_key(&key->gcm, key->key);
    key->sequence = 0;
}

void tls_record_rekey(TlsRecordKey *key)
{
    uint8_t next[SHA384_BYTES];
    TLS_EXPAND(next, sizeof next, key->secret, "traffic upd", NULL, 0);
    tls_record_key(key, next);
    crypto_wipe(next, sizeof next);
}

static void nonce_for(const TlsRecordKey *key, uint8_t out[GCM_NONCE_BYTES])
{
    crypto_copy(out, key->iv, GCM_NONCE_BYTES);
    for (size_t i = 0; i < 8; ++i) out[GCM_NONCE_BYTES - 1 - i] ^= (uint8_t)(key->sequence >> (8*i));
}

static void header(uint8_t *out, uint8_t type, size_t size)
{
    out[0] = type;
    tls_put16(out + 1, 0x0303);
    tls_put16(out + 3, size);
}

size_t tls_record_clear(uint8_t *out, uint8_t type, const uint8_t *content, size_t length)
{
    if (length > TLS_CONTENT_MAX) return 0;
    header(out, type, length);
    crypto_copy(out + TLS_HEADER, content, length);
    return TLS_HEADER + length;
}

size_t tls_record_seal(TlsRecordKey *key, uint8_t *out, uint8_t type, const uint8_t *content, size_t length)
{
    if (length > TLS_CONTENT_MAX || key->sequence >= TLS_RECORD_LIMIT) return 0;
    size_t inner_len = length + 1, size = inner_len + GCM_TAG_BYTES;
    header(out, TLS_APPLICATION, size);
    uint8_t *fragment = out + TLS_HEADER, nonce[GCM_NONCE_BYTES];
    crypto_copy(fragment, content, length);
    fragment[length] = type;
    nonce_for(key, nonce);
    bool ok = aes_gcm_seal(&key->gcm, fragment, fragment + inner_len, nonce, out, TLS_HEADER,
                              fragment, inner_len);
    crypto_wipe(nonce, sizeof nonce);
    if (!ok) return 0;
    ++key->sequence;
    return TLS_HEADER + size;
}

uint8_t tls_record_open(TlsRecordKey *key, uint8_t *record, size_t length,
                         uint8_t *type, size_t *content_len)
{
    if (length < TLS_HEADER || length != TLS_HEADER + (size_t)tls_u16(record + 3))
        return TLS_DECODE_ERROR;
    if (record[0] != TLS_APPLICATION) return TLS_UNEXPECTED_MESSAGE;
    if (length > TLS_WIRE_MAX) return TLS_RECORD_OVERFLOW;
    if (length < TLS_HEADER + GCM_TAG_BYTES + 1) return TLS_BAD_RECORD_MAC;
    if (key->sequence >= TLS_RECORD_LIMIT) return TLS_INTERNAL_ERROR;
    size_t n = length - TLS_HEADER - GCM_TAG_BYTES;
    uint8_t *fragment = record + TLS_HEADER, nonce[GCM_NONCE_BYTES];
    nonce_for(key, nonce);
    bool ok = aes_gcm_open(&key->gcm, fragment, fragment + n, nonce, record, TLS_HEADER, fragment, n);
    crypto_wipe(nonce, sizeof nonce);
    if (!ok) return TLS_BAD_RECORD_MAC;
    ++key->sequence;
    if (n > TLS_CONTENT_MAX + 1) return TLS_RECORD_OVERFLOW;
    while (n && !fragment[n-1]) --n;
    if (!n) return TLS_UNEXPECTED_MESSAGE;
    *type = fragment[n-1];
    *content_len = n - 1;
    return TLS_OK;
}
