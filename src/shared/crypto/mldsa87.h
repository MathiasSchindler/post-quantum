#ifndef PQ_MLDSA87_H
#define PQ_MLDSA87_H

#include "random.h"

enum { MLDSA87_PK_BYTES = 2592, MLDSA87_SK_BYTES = 4896, MLDSA87_SIG_BYTES = 4627,
       MLDSA87_CONTEXT_MAX = 255 };

typedef struct {
    uint8_t rho[32];
    uint32_t matrix[8][7][256];
} MlDsa87MatrixCache;

typedef struct {
    uint32_t s1[7][256], s2[8][256], t0[8][256], y[7][256], z[7][256], w[8][256];
    uint32_t matrix_entry[256], challenge[256], temporary[256], roots[256];
} MlDsa87Scratch;

/* The public matrix cache is derived from rho and may be shared read-only. */
bool mldsa87_matrix_cache_init(MlDsa87MatrixCache *cache, const uint8_t *sk, size_t sk_len);
/* Pure ML-DSA only. Use separate input/output buffers and scratch;
 * scratch is wiped after use. Signing requires fresh randomness. */
bool mldsa87_keygen(MlDsa87Scratch *work, uint8_t pk[MLDSA87_PK_BYTES],
                    uint8_t sk[MLDSA87_SK_BYTES], CryptoRandom rng);
bool mldsa87_sign(MlDsa87Scratch *work, uint8_t signature[MLDSA87_SIG_BYTES],
                  const uint8_t *sk, size_t sk_len, const void *message, size_t message_len,
                  const void *context, size_t context_len, CryptoRandom rng);
bool mldsa87_sign_cached(MlDsa87Scratch *work, const MlDsa87MatrixCache *cache,
                         uint8_t signature[MLDSA87_SIG_BYTES], const uint8_t *sk, size_t sk_len,
                         const void *message, size_t message_len, const void *context,
                         size_t context_len, CryptoRandom rng);
bool mldsa87_verify(MlDsa87Scratch *work, const uint8_t *pk, size_t pk_len,
                    const void *message, size_t message_len, const void *context, size_t context_len,
                    const uint8_t *signature, size_t signature_len);

#endif
