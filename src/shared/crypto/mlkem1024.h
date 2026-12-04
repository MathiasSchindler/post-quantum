#ifndef PQ_MLKEM1024_H
#define PQ_MLKEM1024_H

#include "random.h"

enum { MLKEM1024_EK_BYTES = 1568, MLKEM1024_DK_BYTES = 3168,
       MLKEM1024_CT_BYTES = 1568, MLKEM1024_SECRET_BYTES = 32 };

typedef struct { uint32_t poly[6][256], roots[128]; } MlKem1024Scratch;

bool mlkem1024_check_ek(const uint8_t *ek, size_t length);
enum { MLKEM768_EK_BYTES = 1184, MLKEM768_CT_BYTES = 1088 };
bool mlkem768_check_ek(const uint8_t *ek, size_t length);
bool mlkem768_encaps(MlKem1024Scratch *work, uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t secret[32], const uint8_t *ek, size_t ek_len, CryptoRandom rng);
/* Use disjoint input, output, and scratch buffers. Scratch is wiped after use. */
bool mlkem1024_keygen(MlKem1024Scratch *work, uint8_t ek[MLKEM1024_EK_BYTES],
                      uint8_t dk[MLKEM1024_DK_BYTES], CryptoRandom rng);
bool mlkem1024_encaps(MlKem1024Scratch *work, uint8_t ct[MLKEM1024_CT_BYTES],
                      uint8_t secret[MLKEM1024_SECRET_BYTES], const uint8_t *ek,
                      size_t ek_len, CryptoRandom rng);
/* Correctly sized ciphertexts use implicit rejection without a validity flag.
 * False means that an input length or the decapsulation key hash was invalid. */
bool mlkem1024_decaps(MlKem1024Scratch *work, uint8_t secret[MLKEM1024_SECRET_BYTES],
                      const uint8_t *dk, size_t dk_len, const uint8_t *ct, size_t ct_len);

#endif
