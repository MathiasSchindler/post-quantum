#ifndef PQ_TLS_H
#define PQ_TLS_H

#include "crypto/mldsa87.h"
#include "crypto/mlkem1024.h"
#include "crypto/sha384.h"

enum {
    TLS_CERT_MAX = 16384, TLS_HANDSHAKE_MAX = 32768,
    TLS_FLIGHT_MAX = TLS_CERT_MAX + MLDSA87_SIG_BYTES + MLKEM1024_CT_BYTES + 512
};

enum {
    TLS_OK = 0, TLS_UNEXPECTED_MESSAGE = 10, TLS_BAD_RECORD_MAC = 20,
    TLS_RECORD_OVERFLOW = 22, TLS_HANDSHAKE_FAILURE = 40, TLS_ILLEGAL_PARAMETER = 47,
    TLS_DECODE_ERROR = 50, TLS_DECRYPT_ERROR = 51, TLS_PROTOCOL_VERSION = 70,
    TLS_INTERNAL_ERROR = 80, TLS_USER_CANCELED = 90, TLS_MISSING_EXTENSION = 109,
    TLS_UNSUPPORTED_EXTENSION = 110, TLS_NO_APPLICATION_PROTOCOL = 120
};

typedef enum { TLS_WAIT_HELLO, TLS_WAIT_FINISHED, TLS_ESTABLISHED } TlsPhase;
typedef enum { TLS_PROFILE_STRICT, TLS_PROFILE_BROWSER } TlsProfile;

typedef struct {
    const uint8_t *leaf;          /* One DER leaf, issued directly by the offline lab CA. */
    size_t leaf_len;
    const uint8_t *signing_key;   /* Expanded ML-DSA-87 or a 48-byte big-endian P-384 scalar. */
    CryptoRandom random;
    bool http11_alpn;             /* Select HTTP/1.1 if offered; no ALPN is also allowed. */
    TlsProfile profile;
    const MlDsa87MatrixCache *signing_cache; /* Optional pre-expanded public matrix for ML-DSA. */
} TlsConfig;

typedef union {
    MlKem1024Scratch kem;
    MlDsa87Scratch dsa;
} TlsScratch;

typedef struct {
    Sha384 transcript;
    uint8_t client_handshake[SHA384_BYTES], server_handshake[SHA384_BYTES];
    uint8_t client_application[SHA384_BYTES], server_application[SHA384_BYTES];
    TlsPhase phase;
} TlsHandshake;

typedef struct {
    const char *version, *suite, *group, *signature, *alpn;
} TlsConnectionInfo;

typedef struct {
    uint8_t bytes[TLS_FLIGHT_MAX];
    size_t hello_len, len;
    TlsConnectionInfo info;
} TlsFlight;

typedef struct {
    uint8_t (*receive)(void *context, const uint8_t *bytes, size_t length);
    void *context;
    const uint8_t *send;
    size_t send_len;
} TlsQuic;

/* Structural profile checks and a proof that the loaded key matches the leaf.
 * The peer, not the server, validates the path, identity, and revocation. */
bool tls_check_credentials(const TlsConfig *config, TlsScratch *scratch);
void tls_handshake_init(TlsHandshake *handshake);
void tls_handshake_wipe(TlsHandshake *handshake);
/* Inputs are complete handshake messages including type and uint24 length.
 * The output flight splits into ServerHello and a concatenation of encrypted messages. */
uint8_t tls_client_hello(TlsHandshake *handshake, const TlsConfig *config, TlsScratch *scratch,
                         const uint8_t *message, size_t length, TlsFlight *flight);
uint8_t tls_quic_client_hello(TlsHandshake *handshake, const TlsConfig *config, TlsScratch *scratch,
                              const uint8_t *message, size_t length, TlsFlight *flight, const TlsQuic *quic);
uint8_t tls_client_finished(TlsHandshake *handshake, const uint8_t *message, size_t length);

#endif
