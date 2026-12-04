#ifndef PQ_QUIC_WIRE_H
#define PQ_QUIC_WIRE_H

#include "tls_wire.h"
#include "crypto/aes256_gcm.h"

enum { QUIC_CID = 8, QUIC_MTU = 1200, QUIC_RX_MAX = 4096 };
typedef enum { QUIC_INITIAL, QUIC_HANDSHAKE, QUIC_APP } QuicLevel;
typedef struct { uint8_t bytes[20]; size_t len; } QuicId;
typedef struct { uint8_t *p; size_t len, cap; } QuicWriter;
typedef struct {
    uint8_t secret[48], key[32], hp[32], iv[12];
    AesGcmKey gcm;
    ArchAes header;
} QuicKeys;

typedef struct {
    QuicLevel level;
    TlsSpan dcid, scid, token;
    size_t packet_len, pn_at;
} QuicHeader;

bool quic_varint(TlsSpan *in, uint64_t *value);
bool quic_bytes(QuicWriter *out, const void *data, size_t size);
bool quic_put(QuicWriter *out, uint64_t value);
bool quic_slice(TlsSpan *in, uint64_t size, TlsSpan *out);
bool quic_id_equal(const QuicId *a, TlsSpan b);
void quic_id_copy(QuicId *out, TlsSpan in);
bool quic_header(const uint8_t *packet, size_t size, QuicHeader *header);
void quic_initial_keys(QuicKeys *read, QuicKeys *write, const QuicId *dcid);
void quic_traffic_keys(QuicKeys *key, const uint8_t secret[48]);
void quic_update_key(QuicKeys *next, const QuicKeys *current);
bool quic_unprotect(uint8_t *packet, const QuicHeader *header, const QuicKeys *hp,
                    uint64_t expected, uint64_t *pn, size_t *aad);
bool quic_decrypt(uint8_t *packet, const QuicHeader *header, const QuicKeys *keys,
                  uint64_t pn, size_t aad, TlsSpan *frames);
size_t quic_encrypt(uint8_t out[QUIC_MTU], QuicLevel level, const QuicId *dcid, const QuicId *scid,
                    const QuicKeys *keys, uint64_t pn, unsigned phase, const uint8_t *frames,
                    size_t size, bool pad);
size_t quic_retry_packet(uint8_t out[QUIC_MTU], const QuicId *original, const QuicId *client,
                         const QuicId *retry, const uint8_t *token, size_t token_len);

#endif
