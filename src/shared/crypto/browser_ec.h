#ifndef PQ_BROWSER_EC_H
#define PQ_BROWSER_EC_H

#include "random.h"

enum { P384_KEY_BYTES = 48, P384_POINT_BYTES = 97, P384_SIG_MAX = 104, X25519_BYTES = 32 };

bool x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t peer[32]);
bool p384_public(uint8_t out[P384_POINT_BYTES], const uint8_t secret[P384_KEY_BYTES]);
size_t p384_sign(uint8_t der[P384_SIG_MAX], const uint8_t secret[P384_KEY_BYTES],
                 const void *message, size_t length, CryptoRandom rng);

#endif
