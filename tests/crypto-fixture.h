#ifndef PQ_CRYPTO_FIXTURE_H
#define PQ_CRYPTO_FIXTURE_H

#include "crypto/random.h"

typedef struct { const uint8_t *bytes; size_t length; } TestRandom;

static inline bool fill_fixture(void *context, uint8_t *out, size_t length)
{
    TestRandom *input = context;
    if (length != input->length) return false;
    for (size_t i = 0; i < length; ++i) out[i] = input->bytes[i];
    return true;
}

static inline unsigned unhex(char c)
{
    if (c >= '0' && c <= '9') return (unsigned)(c - '0');
    if (c >= 'A' && c <= 'F') return (unsigned)(c - 'A') + 10;
    if (c >= 'a' && c <= 'f') return (unsigned)(c - 'a') + 10;
    return 256;
}

static inline bool decode_hex(uint8_t *out, size_t length, const char *hex)
{
    for (size_t i = 0; i < length; ++i) {
        unsigned hi = unhex(*hex++);
        if (hi > 15) return false;
        unsigned lo = unhex(*hex++);
        if (lo > 15) return false;
        out[i] = (uint8_t)(hi*16 + lo);
    }
    return *hex == '\0';
}

static inline bool match_hex(const uint8_t *in, size_t length, const char *hex)
{
    for (size_t i = 0; i < length; ++i) {
        unsigned hi = unhex(*hex++);
        if (hi > 15) return false;
        unsigned lo = unhex(*hex++);
        if (lo > 15 || in[i] != hi*16 + lo) return false;
    }
    return *hex == '\0';
}

#endif
