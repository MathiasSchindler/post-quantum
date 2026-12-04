#ifndef PQ_TLS_WIRE_H
#define PQ_TLS_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    TLS_CHANGE_CIPHER_SPEC = 20, TLS_ALERT = 21, TLS_HANDSHAKE = 22, TLS_APPLICATION = 23,
    TLS_CLIENT_HELLO = 1, TLS_SERVER_HELLO = 2, TLS_ENCRYPTED_EXTENSIONS = 8,
    TLS_CERTIFICATE = 11, TLS_CERTIFICATE_VERIFY = 15, TLS_FINISHED = 20, TLS_KEY_UPDATE = 24
};

static inline uint16_t tls_u16(const uint8_t *p)
{ return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }

static inline size_t tls_u24(const uint8_t *p)
{ return (size_t)p[0] << 16 | (size_t)p[1] << 8 | p[2]; }

static inline void tls_put16(uint8_t *p, size_t x)
{ p[0] = (uint8_t)(x >> 8); p[1] = (uint8_t)x; }

static inline void tls_put24(uint8_t *p, size_t x)
{ p[0] = (uint8_t)(x >> 16); p[1] = (uint8_t)(x >> 8); p[2] = (uint8_t)x; }

static inline void tls_message(uint8_t *p, uint8_t type, size_t size)
{ p[0] = type; tls_put24(p + 1, size); }

typedef struct { const uint8_t *p; size_t n; } TlsSpan;

static inline bool tls_take(TlsSpan *span, size_t n, TlsSpan *out)
{
    if (n > span->n) return false;
    if (out) *out = (TlsSpan){span->p, n};
    span->p += n;
    span->n -= n;
    return true;
}

static inline bool tls_vector(TlsSpan *span, size_t width, TlsSpan *out)
{
    if (span->n < width) return false;
    size_t n = width == 1 ? span->p[0] : tls_u16(span->p);
    return tls_take(span, width, NULL) && tls_take(span, n, out);
}

#endif
