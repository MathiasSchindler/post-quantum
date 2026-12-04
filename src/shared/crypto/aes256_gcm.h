#ifndef PQ_AES256_GCM_H
#define PQ_AES256_GCM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "arch/crypto.h"

enum { AES256_KEY_BYTES = 32, GCM_NONCE_BYTES = 12, GCM_TAG_BYTES = 16 };

/* Key material: initialize once per traffic key and wipe with its owner. */
typedef struct {
    ArchAes aes;
    ArchGhash powers[4];
} AesGcmKey;

void aes256_gcm_key(AesGcmKey *ctx, const uint8_t key[AES256_KEY_BYTES]);
bool aes_gcm_seal(const AesGcmKey *ctx, uint8_t *ciphertext, uint8_t tag[GCM_TAG_BYTES],
                   const uint8_t nonce[GCM_NONCE_BYTES], const void *aad, size_t aad_len,
                   const uint8_t *plaintext, size_t length);
/* On authentication or length failure, does not write plaintext. */
bool aes_gcm_open(const AesGcmKey *ctx, uint8_t *plaintext, const uint8_t tag[GCM_TAG_BYTES],
                   const uint8_t nonce[GCM_NONCE_BYTES], const void *aad, size_t aad_len,
                   const uint8_t *ciphertext, size_t length);

/* Nonces must be unique for a key. Exact in-place operation is supported. */
bool aes256_gcm_seal(uint8_t *ciphertext, uint8_t tag[GCM_TAG_BYTES],
                     const uint8_t key[AES256_KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                     const void *aad, size_t aad_len, const uint8_t *plaintext, size_t length);
/* On authentication or length failure, does not write plaintext. */
bool aes256_gcm_open(uint8_t *plaintext, const uint8_t tag[GCM_TAG_BYTES],
                     const uint8_t key[AES256_KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                     const void *aad, size_t aad_len, const uint8_t *ciphertext, size_t length);

#endif
