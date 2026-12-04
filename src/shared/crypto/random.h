#ifndef PQ_CRYPTO_RANDOM_H
#define PQ_CRYPTO_RANDOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A successful call fills the entire span with cryptographic randomness. */
typedef struct {
    bool (*fill)(void *context, uint8_t *out, size_t length);
    void *context;
} CryptoRandom;

#endif
