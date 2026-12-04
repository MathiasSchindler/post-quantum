#include "crypto-fixture.h"
#include "crypto/aes256_gcm.h"
#include "crypto/quic_crypto.h"
#include "crypto/keccak.h"
#include "crypto/mldsa87.h"
#include "crypto/mlkem1024.h"
#include "crypto/sha384.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static MlKem1024Scratch kem;
static MlDsa87Scratch dsa;
static uint8_t ek[MLKEM1024_EK_BYTES], dk[MLKEM1024_DK_BYTES], ct[MLKEM1024_CT_BYTES];
static uint8_t pk[MLDSA87_PK_BYTES], sk[MLDSA87_SK_BYTES], sig[MLDSA87_SIG_BYTES];
static const char *test_case = "OpenSSL cross-check", *case_id = "";

static void require(bool condition, const char *message)
{
    if (condition) return;
    fprintf(stderr, "FAIL [%s %s]: %s\n", test_case, case_id, message);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static bool all_zero(const void *in, size_t size)
{
    const uint8_t *p = in;
    for (size_t i = 0; i < size; ++i) if (p[i]) return false;
    return true;
}

static void symmetric(void)
{
    uint8_t data[511], out[400], reference[400], ciphertext[511], tag[16], want_tag[16];
    for (size_t i = 0; i < sizeof data; ++i) data[i] = (uint8_t)(i * 193u + 67u);
    const size_t lengths[] = {0, 111, 112, 127, 128, 129, sizeof data};
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
        size_t length = lengths[i], n = 0, prefix = length / 3;
        Sha384 sha;
        sha384_init(&sha);
        sha384_update(&sha, data, prefix);
        sha384_update(&sha, data + prefix, length - prefix);
        sha384_final(&sha, out);
        require(EVP_Q_digest(NULL, "SHA384", NULL, data, length, reference, &n) == 1 &&
                n == SHA384_BYTES && memcmp(out, reference, n) == 0 && all_zero(&sha, sizeof sha),
                "streaming SHA-384, padding, and wiped context");
    }

    size_t n = 0;
    hmac_sha384(data, 199, data + 197, 200, out);
    require(EVP_Q_mac(NULL, "HMAC", NULL, "SHA384", NULL, data, 199, data + 197, 200,
                      reference, sizeof reference, &n) != NULL && n == 48 &&
            memcmp(out, reference, n) == 0, "HMAC-SHA-384 with a long key");
    char digest_name[] = "SHA384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, data, 32),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, data + 32, 99),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, data + 150, 100),
        OSSL_PARAM_construct_end()
    };
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    require(kctx && EVP_KDF_derive(kctx, reference, sizeof reference, params) == 1, "OpenSSL HKDF");
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    uint8_t prk[48];
    hkdf_sha384_extract(data + 32, 99, data, 32, prk);
    require(hkdf_sha384_expand(out, sizeof out, prk, data + 150, 100) &&
            memcmp(out, reference, sizeof out) == 0, "HKDF across multiple digests");

    for (int i = 0; i < 4; ++i) {
        static const char *names[] = {"SHA3-256", "SHA3-512", "SHAKE-128", "SHAKE-256"};
        EVP_MD *md = EVP_MD_fetch(NULL, names[i], NULL);
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        require(md && ctx && EVP_DigestInit_ex2(ctx, md, NULL) == 1 &&
                EVP_DigestUpdate(ctx, data, sizeof data) == 1, "OpenSSL Keccak absorb");
        if (i < 2) {
            unsigned bytes = 0;
            if (i == 0) sha3_256(data, sizeof data, out);
            else sha3_512(data, sizeof data, out);
            require(EVP_DigestFinal_ex(ctx, reference, &bytes) == 1 &&
                    bytes == (i == 0 ? 32u : 64u) && memcmp(out, reference, bytes) == 0,
                    "SHA-3 multi-block cross-check");
        } else {
            if (i == 2) shake128(data, sizeof data, out, sizeof out);
            else shake256(data, sizeof data, out, sizeof out);
            require(EVP_DigestFinalXOF(ctx, reference, sizeof reference) == 1 &&
                    memcmp(out, reference, sizeof out) == 0, "SHAKE multi-block absorb and squeeze");
        }
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int bytes = 0, final = 0;
    memcpy(ciphertext, data + 100, sizeof reference - 1);
    require(ctx && EVP_EncryptInit_ex2(ctx, EVP_aes_256_gcm(), data, data + 32, NULL) == 1 &&
            EVP_EncryptUpdate(ctx, NULL, &bytes, data + 44, 37) == 1 &&
            EVP_EncryptUpdate(ctx, reference, &bytes, ciphertext, (int)sizeof reference - 1) == 1 &&
            EVP_EncryptFinal_ex(ctx, reference + bytes, &final) == 1 &&
            bytes + final == (int)sizeof reference - 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, want_tag) == 1,
            "OpenSSL AES-256-GCM");
    EVP_CIPHER_CTX_free(ctx);
    require(aes256_gcm_seal(ciphertext, tag, data, data + 32, data + 44, 37,
                           ciphertext, (size_t)bytes) &&
            memcmp(ciphertext, reference, (size_t)bytes) == 0 && memcmp(tag, want_tag, 16) == 0,
            "GCM in-place seal with partial AAD and payload blocks");
    ciphertext[0] ^= 1;
    memset(out, 0, sizeof out);
    require(!aes256_gcm_open(out, tag, data, data + 32, data + 44, 37, ciphertext, (size_t)bytes) &&
            all_zero(out, sizeof out), "forged GCM ciphertext leaves the output untouched");
    ciphertext[0] ^= 1;
    require(aes256_gcm_open(out, tag, data, data + 32, data + 44, 37, ciphertext, (size_t)bytes) &&
            memcmp(out, data + 100, (size_t)bytes) == 0, "GCM open after successful authentication");
}

static void aes_backend(void)
{
    static const size_t lengths[] = {
        0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 79, 80, 81,
        127, 128, 129, 255, 256, 257, 1200, 4097, 16384, 16385
    };
    static const size_t aad_lengths[] = {0, 1, 15, 16, 17, 33, 63, 64, 65, 129};
    uint8_t key[33], nonce[13], aad[130], input[16387], output[16387], reference[16385];
    uint8_t tag[16], want_tag[16], mask[16], want_mask[16];
    uint32_t random = 0x7491c3a5;
    for (unsigned initial = 0; initial < 2; ++initial) {
        for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
            for (size_t j = 0; j < sizeof aad_lengths / sizeof aad_lengths[0]; ++j) {
                uint8_t *buffers[] = {key, nonce, aad, input};
                const size_t sizes[] = {sizeof key, sizeof nonce, sizeof aad, sizeof input};
                for (size_t b = 0; b < sizeof buffers / sizeof buffers[0]; ++b)
                    for (size_t k = 0; k < sizes[b]; ++k) {
                        random ^= random << 13;
                        random ^= random >> 17;
                        random ^= random << 5;
                        buffers[b][k] = (uint8_t)random;
                    }
                size_t n = lengths[i], a = aad_lengths[j];
                EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
                int bytes = 0, final = 0;
                require(ctx && EVP_EncryptInit_ex2(ctx, initial ? EVP_aes_128_gcm() : EVP_aes_256_gcm(),
                                                  key + 1, nonce + 1, NULL) == 1 &&
                        EVP_EncryptUpdate(ctx, NULL, &bytes, aad + 1, (int)a) == 1 &&
                        EVP_EncryptUpdate(ctx, reference, &bytes, input + 1, (int)n) == 1 &&
                        EVP_EncryptFinal_ex(ctx, reference + bytes, &final) == 1 &&
                        bytes + final == (int)n &&
                        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, want_tag) == 1,
                        "OpenSSL AES-GCM backend reference");
                EVP_CIPHER_CTX_free(ctx);
                memcpy(output + 1, input + 1, n);
                bool sealed = initial ?
                    quic_initial_seal(output + 1, tag, key + 1, nonce + 1, aad + 1, a, output + 1, n) :
                    aes256_gcm_seal(output + 1, tag, key + 1, nonce + 1, aad + 1, a, output + 1, n);
                require(sealed && memcmp(output + 1, reference, n) == 0 &&
                        memcmp(tag, want_tag, 16) == 0,
                        "AES-128/256-GCM: unaligned in-place seal, empty/partial/full blocks");
                tag[15] ^= 0x80;
                bool opened = initial ?
                    quic_initial_open(output + 1, tag, key + 1, nonce + 1, aad + 1, a, output + 1, n) :
                    aes256_gcm_open(output + 1, tag, key + 1, nonce + 1, aad + 1, a, output + 1, n);
                require(!opened && memcmp(output + 1, reference, n) == 0,
                        "AES-128/256-GCM: forged tag leaves in-place ciphertext untouched");
                tag[15] ^= 0x80;
                opened = initial ?
                    quic_initial_open(output + 1, tag, key + 1, nonce + 1, aad + 1, a, output + 1, n) :
                    aes256_gcm_open(output + 1, tag, key + 1, nonce + 1, aad + 1, a, output + 1, n);
                require(opened && memcmp(output + 1, input + 1, n) == 0,
                        "AES-128/256-GCM: authenticated in-place open");

                AesGcmKey cached;
                if (initial) quic_initial_key(&cached, key + 1);
                else aes256_gcm_key(&cached, key + 1);
                output[0] = output[n + 1] = 0xa5;
                for (unsigned reuse = 0; reuse < 2; ++reuse) {
                    if (reuse) {
                        nonce[12] ^= 1;
                        sealed = initial ?
                            quic_initial_seal(reference, want_tag, key + 1, nonce + 1, aad + 1, a, input + 1, n) :
                            aes256_gcm_seal(reference, want_tag, key + 1, nonce + 1, aad + 1, a, input + 1, n);
                        require(sealed, "reference for cached key reused with another nonce");
                    }
                    memcpy(output + 1, input + 1, n);
                    require(aes_gcm_seal(&cached, output + 1, tag, nonce + 1, aad + 1, a, output + 1, n) &&
                            memcmp(output + 1, reference, n) == 0 && memcmp(tag, want_tag, 16) == 0,
                            "cached key: reusable in-place seal agrees with reference");
                    tag[0] ^= 1;
                    require(!aes_gcm_open(&cached, output + 1, tag, nonce + 1, aad + 1, a, output + 1, n) &&
                            memcmp(output + 1, reference, n) == 0,
                            "cached key: forged tag preserves ciphertext");
                    tag[0] ^= 1;
                    require(aes_gcm_open(&cached, output + 1, tag, nonce + 1, aad + 1, a, output + 1, n) &&
                            memcmp(output + 1, input + 1, n) == 0 &&
                            output[0] == 0xa5 && output[n + 1] == 0xa5,
                            "cached key: in-place open and batch boundaries");
                }
                require(!aes_gcm_seal(&cached, NULL, NULL, nonce + 1, NULL, SIZE_MAX, NULL, 0) &&
                        !aes_gcm_open(&cached, NULL, tag, nonce + 1, NULL, 0, NULL,
                                      (size_t)(UINT64_C(0x100000000) - 2) * 16 + 1),
                        "cached key: invalid lengths rejected before touching buffers");
                memset(&cached, 0, sizeof cached);

                ctx = EVP_CIPHER_CTX_new();
                require(ctx && EVP_EncryptInit_ex2(ctx, initial ? EVP_aes_128_ecb() : EVP_aes_256_ecb(),
                                                  key + 1, NULL, NULL) == 1 &&
                        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
                        EVP_EncryptUpdate(ctx, want_mask, &bytes, input + 1, 16) == 1 && bytes == 16 &&
                        EVP_EncryptFinal_ex(ctx, want_mask + bytes, &final) == 1 && final == 0,
                        "OpenSSL AES header-protection reference");
                EVP_CIPHER_CTX_free(ctx);
                quic_header_mask(mask, key + 1, initial != 0, input + 1);
                require(memcmp(mask, want_mask, 16) == 0, "QUIC AES-128/256 header protection");
            }
        }
    }
    puts("PASS: 540 AES-128/256-GCM and header-protection cases; cached key reuse and batch boundaries");
}

static EVP_PKEY *from_seed(const char *algorithm, uint8_t *seed, size_t length)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("seed", seed, length), OSSL_PARAM_construct_end()
    };
    require(ctx && EVP_PKEY_fromdata_init(ctx) == 1 &&
            EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) == 1, "OpenSSL key from seed");
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void kem_oracle(uint8_t *seed)
{
    EVP_PKEY *key = from_seed("ML-KEM-1024", seed, 64);
    uint8_t public_key[sizeof ek], a[32], b[32], ciphertext[sizeof ct];
    size_t n = 0, text_len = sizeof ciphertext, secret_len = sizeof a;
    require(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public_key, sizeof public_key, &n) &&
            n == sizeof ek && memcmp(ek, public_key, n) == 0, "OpenSSL ML-KEM public key");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    require(ctx && EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
            EVP_PKEY_encapsulate(ctx, ciphertext, &text_len, a, &secret_len) == 1 &&
            text_len == sizeof ct && secret_len == sizeof a &&
            mlkem1024_decaps(&kem, b, dk, sizeof dk, ciphertext, text_len) && memcmp(a, b, sizeof a) == 0,
            "our ML-KEM decapsulation of OpenSSL ciphertext");
    TestRandom random = {seed + 32, 32};
    secret_len = sizeof b;
    require(mlkem1024_encaps(&kem, ciphertext, a, ek, sizeof ek, (CryptoRandom){fill_fixture, &random}) &&
            EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
            EVP_PKEY_decapsulate(ctx, b, &secret_len, ciphertext, text_len) == 1 &&
            secret_len == sizeof b && memcmp(a, b, sizeof a) == 0, "OpenSSL decapsulates our ML-KEM ciphertext");
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
}

static void dsa_oracle(uint8_t *seed)
{
    EVP_PKEY *key = from_seed("ML-DSA-87", seed, 32);
    uint8_t public_key[sizeof pk], signature[sizeof sig], context[] = {0, 1, 0x7f, 0xff};
    const uint8_t message[] = "independent implementation";
    size_t n = 0;
    require(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public_key, sizeof public_key, &n) &&
            n == sizeof pk && memcmp(pk, public_key, n) == 0, "OpenSSL ML-DSA public key");
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof context),
        OSSL_PARAM_construct_end()
    };
    TestRandom random = {seed, 32};
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    require(ctx && mldsa87_sign(&dsa, sig, sk, sizeof sk, message, sizeof message, context, sizeof context,
                                 (CryptoRandom){fill_fixture, &random}) &&
            EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) == 1 &&
            EVP_DigestVerify(ctx, sig, sizeof sig, message, sizeof message) == 1,
            "OpenSSL verifies our context-bound ML-DSA signature");
    EVP_MD_CTX_free(ctx);
    ctx = EVP_MD_CTX_new();
    n = sizeof signature;
    require(ctx && EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) == 1 &&
            EVP_DigestSign(ctx, signature, &n, message, sizeof message) == 1 &&
            mldsa87_verify(&dsa, pk, sizeof pk, message, sizeof message, context, sizeof context, signature, n),
            "our verifier accepts an OpenSSL context-bound ML-DSA signature");
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
}

enum { MAX_BYTES = 8192, VECTOR_FIELDS = 5 };
typedef struct { uint8_t bytes[MAX_BYTES]; size_t len; } Field;
static Field fields[VECTOR_FIELDS];

static void parse_field(Field *field, const char *token)
{
    if (strcmp(token, "-") == 0) {
        field->len = 0;
        return;
    }
    size_t len = strlen(token);
    require(len % 2 == 0 && len / 2 <= sizeof field->bytes, "invalid field length");
    field->len = len / 2;
    require(decode_hex(field->bytes, field->len, token), "invalid vector hex");
}

static bool same(const void *out, size_t len, const Field *field)
{
    return len == field->len && memcmp(out, field->bytes, len) == 0;
}

static size_t vector(const char *type, size_t count)
{
    uint8_t k[32];
    TestRandom random = {fields[0].bytes, fields[0].len};
    CryptoRandom rng = {fill_fixture, &random};
    static bool kem_checked, dsa_checked;
    if (strcmp(type, "kem-keygen") == 0) {
        require(count == 3 && mlkem1024_keygen(&kem, ek, dk, rng) &&
                same(ek, sizeof ek, &fields[1]) && same(dk, sizeof dk, &fields[2]),
                "ML-KEM KeyGen output bytes");
        if (!kem_checked) { kem_oracle(fields[0].bytes); kem_checked = true; }
    } else if (strcmp(type, "kem-encaps") == 0) {
        require(count == 4 && mlkem1024_encaps(&kem, ct, k, fields[1].bytes, fields[1].len, rng) &&
                same(ct, sizeof ct, &fields[2]) && same(k, sizeof k, &fields[3]), "ML-KEM encapsulation bytes");
    } else if (strcmp(type, "kem-encaps-768") == 0) {
        require(count == 4 && mlkem768_encaps(&kem, ct, k, fields[1].bytes, fields[1].len, rng) &&
                same(ct, MLKEM768_CT_BYTES, &fields[2]) && same(k, sizeof k, &fields[3]), "ML-KEM-768 encapsulation bytes");
    } else if (strcmp(type, "kem-decaps") == 0) {
        require(count == 3 && mlkem1024_decaps(&kem, k, fields[0].bytes, fields[0].len,
                                              fields[1].bytes, fields[1].len) &&
                same(k, sizeof k, &fields[2]), "ML-KEM shared key including implicit rejection");
    } else if (strcmp(type, "kem-ek-check") == 0) {
        uint8_t seed[32] = {0};
        random = (TestRandom){seed, sizeof seed};
        require(count == 2 && fields[1].len == 1 &&
                mlkem1024_encaps(&kem, ct, k, fields[0].bytes, fields[0].len, rng) == (fields[1].bytes[0] == 1),
                "ML-KEM modulus check");
    } else if (strcmp(type, "kem-dk-check") == 0) {
        uint8_t ciphertext[sizeof ct] = {0};
        require(count == 2 && fields[1].len == 1 &&
                mlkem1024_decaps(&kem, k, fields[0].bytes, fields[0].len, ciphertext, sizeof ciphertext) ==
                (fields[1].bytes[0] == 1), "ML-KEM decapsulation key hash check");
    } else if (strcmp(type, "dsa-keygen") == 0) {
        require(count == 3 && mldsa87_keygen(&dsa, pk, sk, rng) &&
                same(pk, sizeof pk, &fields[1]) && same(sk, sizeof sk, &fields[2]), "ML-DSA KeyGen output bytes");
        if (!dsa_checked) { dsa_oracle(fields[0].bytes); dsa_checked = true; }
    } else if (strcmp(type, "dsa-sign") == 0) {
        require(count == 5 && mldsa87_sign(&dsa, sig, fields[1].bytes, fields[1].len,
                                           fields[2].bytes, fields[2].len, fields[3].bytes, fields[3].len, rng) &&
                same(sig, sizeof sig, &fields[4]), "pure ML-DSA signature bytes");
    } else if (strcmp(type, "dsa-verify") == 0) {
        require(count == 5 && fields[4].len == 1 &&
                mldsa87_verify(&dsa, fields[0].bytes, fields[0].len, fields[1].bytes, fields[1].len,
                              fields[2].bytes, fields[2].len, fields[3].bytes, fields[3].len) ==
                (fields[4].bytes[0] == 1), "pure ML-DSA verification result");
    } else {
        require(false, "unknown vector");
    }
    require(all_zero(&kem, sizeof kem) && all_zero(&dsa, sizeof dsa), "caller scratch was not wiped");
    return strcmp(type, "kem-encaps-768") == 0 ? 2u : type[0] == 'k' ? 0u : 1u;
}

static void malformed_inputs(void)
{
    uint8_t out[32];
    memset(out, 0x42, sizeof out);
    require(!mlkem1024_decaps(&kem, out, dk, sizeof dk, ct, sizeof ct - 1) && out[0] == 0x42,
            "ML-KEM rejects a short ciphertext without writing shared key bytes");
    require(!mlkem1024_encaps(&kem, ct, out, ek, sizeof ek, (CryptoRandom){0}) && out[0] == 0x42,
            "ML-KEM rejects missing entropy without exposing a result");
    uint8_t context[256] = {0};
    uint8_t sentinel = sig[0];
    require(!mldsa87_sign(&dsa, sig, sk, sizeof sk, "", 0, context, sizeof context, (CryptoRandom){0}) &&
            sig[0] == sentinel, "ML-DSA rejects an oversized context");
    require(!mldsa87_sign(&dsa, sig, sk, sizeof sk, "", 0, NULL, 0, (CryptoRandom){0}) &&
            sig[0] == sentinel, "ML-DSA rejects missing entropy");
    require(!mldsa87_verify(&dsa, pk, sizeof pk, "", 0, NULL, 0, sig, sizeof sig - 1),
            "ML-DSA rejects a short signature");
}

int main(void)
{
    require(strstr(OpenSSL_version(OPENSSL_VERSION), "OpenSSL 3.5.9 ") == OpenSSL_version(OPENSSL_VERSION),
            "expected the pinned OpenSSL 3.5.9 reference library");
    symmetric();
    aes_backend();
    puts("PASS: OpenSSL cross-checks for SHA-384, HMAC/HKDF, AES-256-GCM, SHA-3 and SHAKE");
    static char line[2 * MAX_BYTES * VECTOR_FIELDS + 100];
    size_t count[3] = {0, 0, 0};
    while (fgets(line, sizeof line, stdin)) {
        require(strchr(line, '\n') != NULL, "incomplete vector line");
        test_case = strtok(line, "\t\n");
        case_id = strtok(NULL, "\t\n");
        require(test_case && case_id, "missing vector header");
        size_t n = 0;
        for (const char *token = strtok(NULL, "\t\n"); token; token = strtok(NULL, "\t\n")) {
            require(n < VECTOR_FIELDS, "too many vector fields");
            parse_field(&fields[n++], token);
        }
        ++count[vector(test_case, n)];
    }
    test_case = "ACVP coverage";
    case_id = "";
    require(!ferror(stdin) && count[0] == 80 && count[1] == 70 && count[2] == 25, "missing pinned ACVP cases");
    printf("PASS: %zu ML-KEM-1024 and %zu pure ML-DSA-87 ACVP cases and OpenSSL interoperability in both directions\n",
           count[0], count[1]);
    printf("PASS: %zu ML-KEM-768 encapsulation cases\n", count[2]);
    test_case = "malformed inputs";
    malformed_inputs();
    puts("PASS: malformed lengths, missing entropy, and oversized-context rejection");
    return 0;
}
