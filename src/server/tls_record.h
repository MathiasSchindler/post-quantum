#ifndef PQ_TLS_RECORD_H
#define PQ_TLS_RECORD_H

#include "tls.h"
#include "crypto/aes256_gcm.h"

enum {
    TLS_HEADER = 5, TLS_CONTENT_MAX = 16384, TLS_CIPHERTEXT_MAX = TLS_CONTENT_MAX + 256,
    TLS_WIRE_MAX = TLS_HEADER + TLS_CIPHERTEXT_MAX,
    TLS_RECORD_LIMIT = 1u << 24
};

typedef struct {
    uint8_t secret[SHA384_BYTES], key[AES256_KEY_BYTES], iv[GCM_NONCE_BYTES];
    AesGcmKey gcm;
    uint64_t sequence;
} TlsRecordKey;

void tls_record_key(TlsRecordKey *key, const uint8_t secret[SHA384_BYTES]);
void tls_record_rekey(TlsRecordKey *key);
size_t tls_record_clear(uint8_t *out, uint8_t type, const uint8_t *content, size_t length);
size_t tls_record_seal(TlsRecordKey *key, uint8_t *out, uint8_t type, const uint8_t *content, size_t length);
uint8_t tls_record_open(TlsRecordKey *key, uint8_t *record, size_t length,
                         uint8_t *type, size_t *content_len);

#endif
