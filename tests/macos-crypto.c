#include "macos-check.h"
#include "crypto-fixture.h"
#include "crypto/aes256_gcm.h"
#include "crypto/browser_ec.h"
#include "crypto/keccak.h"
#include "crypto/mldsa87.h"
#include "crypto/mlkem1024.h"
#include "crypto/sha384.h"

static MlKem1024Scratch kem;
static MlDsa87Scratch dsa;
static MlDsa87MatrixCache dsa_matrix;
static uint8_t kem_ek[MLKEM1024_EK_BYTES], kem_dk[MLKEM1024_DK_BYTES], kem_ct[MLKEM1024_CT_BYTES];
static uint8_t dsa_pk[MLDSA87_PK_BYTES], dsa_sk[MLDSA87_SK_BYTES], signature[MLDSA87_SIG_BYTES];

static void check_wiped(const void *in, size_t size)
{
    const volatile uint8_t *p = in;
    for (size_t i = 0; i < size; ++i) require(p[i] == 0, "crypto workspace is wiped");
}

static void symmetric(void)
{
    uint8_t out[64], prk[48], ikm[22], salt[13], info[10];
    sha384("abc", 3, out);
    require(match_hex(out, 48, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                     "8086072ba1e7cc2358baeca134c825a7"), "SHA-384 known answer");
    for (size_t i = 0; i < sizeof ikm; ++i) ikm[i] = 0x0b;
    hmac_sha384(ikm, 20, "Hi There", 8, out);
    require(match_hex(out, 48, "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
                     "faea9ea9076ede7f4af152e8b2fa9cb6"), "RFC 4231 HMAC-SHA-384");
    for (size_t i = 0; i < sizeof salt; ++i) salt[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof info; ++i) info[i] = (uint8_t)(0xf0 + i);
    hkdf_sha384_extract(salt, sizeof salt, ikm, sizeof ikm, prk);
    require(hkdf_sha384_expand(out, sizeof out, prk, info, sizeof info) &&
            match_hex(out, sizeof out, "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7"
                      "48b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6"),
            "HKDF-SHA-384 known answer crossing an output block");
    require(!hkdf_sha384_expand(out, 255*48 + 1, prk, info, sizeof info), "HKDF output limit");

    uint8_t key[32], nonce[12], plaintext[16], tag[16];
    for (size_t i = 0; i < sizeof key; ++i) key[i] = 0;
    for (size_t i = 0; i < sizeof nonce; ++i) nonce[i] = 0;
    for (size_t i = 0; i < sizeof plaintext; ++i) plaintext[i] = 0;
    require(aes256_gcm_seal(out, tag, key, nonce, NULL, 0, plaintext, sizeof plaintext) &&
            match_hex(out, 16, "cea7403d4d606b6e074ec5d3baf39d18") &&
            match_hex(tag, 16, "d0d1c8a799996bf0265b98b5d48ab919"), "AES-256-GCM known answer");
    tag[0] ^= 1;
    plaintext[0] = 0xf1;
    require(!aes256_gcm_open(plaintext, tag, key, nonce, NULL, 0, out, sizeof plaintext) &&
            plaintext[0] == 0xf1, "GCM releases no plaintext on tag failure");
    tag[0] ^= 1;
    require(aes256_gcm_open(out, tag, key, nonce, NULL, 0, out, 16) &&
            match_hex(out, 16, "00000000000000000000000000000000"), "GCM authenticates in place");

    sha3_256(NULL, 0, out);
    require(match_hex(out, 32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
            "SHA3-256 known answer");
    sha3_512(NULL, 0, out);
    require(match_hex(out, 64, "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b"
                     "2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
            "SHA3-512 known answer");
    shake128(NULL, 0, out, 32);
    require(match_hex(out, 32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
            "SHAKE128 known answer");
    shake256(NULL, 0, out, 32);
    require(match_hex(out, 32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
            "SHAKE256 known answer");
}

static void compare_digest(const uint8_t *bytes, size_t len, const char *expected)
{
    uint8_t digest[SHA384_BYTES];
    sha384(bytes, len, digest);
    require(match_hex(digest, sizeof digest, expected), "lattice key SHA-384 digest agrees with the ACVP vector");
}

static void lattice(void)
{
    uint8_t seed[64], first[32], second[32];
    TestRandom input = {seed, 64};
    CryptoRandom rng = {fill_fixture, &input};
    require(decode_hex(seed, 64, "7c8871d318c2c067887104c7e51c86d10f91ce1ebbf"
                       "dc1c05584468e878d1114ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"),
            "read ML-KEM key generation seed");
    require(mlkem1024_keygen(&kem, kem_ek, kem_dk, rng), "ML-KEM key generation");
    check_wiped(&kem, sizeof kem);
    compare_digest(kem_ek, sizeof kem_ek, "d367615c2dd2a05e765c5791260b46ef31f6713dbd64adf70b89f7c168af8ace2"
                   "bd34bfed92756e4d4d2a108897da689");
    compare_digest(kem_dk, sizeof kem_dk, "a2f77a85f079f1a6ff38e234e6191eef4d17c8f285c024fd6c5249b3794f4506"
                   "402d3140288d4d0eae017a0cfa4e5e4c");
    input.length = 32;
    require(mlkem1024_encaps(&kem, kem_ct, first, kem_ek, sizeof kem_ek, rng) &&
            mlkem1024_decaps(&kem, second, kem_dk, sizeof kem_dk, kem_ct, sizeof kem_ct),
            "ML-KEM encapsulation and decapsulation");
    check_wiped(&kem, sizeof kem);
    for (size_t i = 0; i < sizeof first; ++i) require(first[i] == second[i], "ML-KEM shared key");

    require(decode_hex(seed, 32, "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8"),
            "read ML-DSA key generation seed");
    require(mldsa87_keygen(&dsa, dsa_pk, dsa_sk, rng), "ML-DSA key generation");
    require(mldsa87_matrix_cache_init(&dsa_matrix, dsa_sk, sizeof dsa_sk),
            "ML-DSA signing matrix cache");
    require(!mldsa87_matrix_cache_init(&dsa_matrix, dsa_sk, sizeof dsa_sk - 1),
            "ML-DSA cache rejects invalid key length");
    check_wiped(&dsa, sizeof dsa);
    compare_digest(dsa_pk, sizeof dsa_pk, "5632aa2e66ad82d46ad1cbb9dbcfee6ccc0c00300897e1d13d3764a4abf8a4c9a"
                   "abef3dcd0754d32f1502c8953b0b39f");
    compare_digest(dsa_sk, sizeof dsa_sk, "33bca350957efedc0ce8b0062ba9dc84f9a26176128078db13f2cd015c7d44c39"
                   "321f4154e9435f7924aa58eba8e452f");
    require(mldsa87_sign_cached(&dsa, &dsa_matrix, signature, dsa_sk, sizeof dsa_sk,
                                "message", 7, NULL, 0, rng),
            "pure ML-DSA signature");
    dsa_sk[0] ^= 1;
    require(!mldsa87_sign_cached(&dsa, &dsa_matrix, signature, dsa_sk, sizeof dsa_sk,
                                 "message", 7, NULL, 0, rng),
            "ML-DSA cache rejects a different signing key");
    dsa_sk[0] ^= 1;
    check_wiped(&dsa, sizeof dsa);
    require(mldsa87_verify(&dsa, dsa_pk, sizeof dsa_pk, "message", 7, NULL, 0, signature, sizeof signature) &&
            !mldsa87_verify(&dsa, dsa_pk, sizeof dsa_pk, "wrong", 5, NULL, 0, signature, sizeof signature),
            "ML-DSA verification and wrong-message rejection");
}

_Noreturn void runtime_entry(void)
{
    symmetric();
    lattice();
    uint8_t scalar[48], peer[32], public_key[97];
    require(decode_hex(scalar, 32, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a") &&
            decode_hex(peer, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f") &&
            x25519(public_key, scalar, peer) &&
            match_hex(public_key, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
            "RFC 7748 X25519 shared-secret vector");
    for (size_t i = 0; i < sizeof peer; ++i) peer[i] = 0;
    require(!x25519(public_key, scalar, peer), "reject all-zero X25519 secret");
    for (size_t i = 0; i < sizeof scalar; ++i) scalar[i] = 0;
    require(!p384_public(public_key, scalar), "reject a zero P-384 secret scalar");
    scalar[47] = 1;
    require(p384_public(public_key, scalar) &&
            match_hex(public_key, sizeof public_key,
                "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
            "P-384 uncompressed generator");
    report(1, "PASS: freestanding symmetric known answers and lattice key, KEM, and signature checks\n");
    darwin_call(D_EXIT, 0, 0, 0, 0, 0, 0);
    __builtin_trap();
}
