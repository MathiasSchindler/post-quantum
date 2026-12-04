#ifndef PQ_HTTP_RESPONSE_FIXTURE_H
#define PQ_HTTP_RESPONSE_FIXTURE_H

#include <stdbool.h>
#include <stdio.h>

static inline int expected_connection_body(char *out, size_t cap, bool browser, bool quic, bool alpn)
{
    return snprintf(out, cap,
                    "Post-quantum HTTPS\n\nHTTP version: %s\nTransport: %s\n"
                    "TLS version: TLS 1.3\nCipher suite: TLS_AES_256_GCM_SHA384\n"
                    "Key exchange: %s\nServer signature: %s\nALPN: %s\n",
                    quic ? "HTTP/3" : "HTTP/1.1", quic ? "QUIC (UDP)" : "TCP",
                    browser ? "X25519MLKEM768" : "MLKEM1024",
                    browser ? "ecdsa_secp384r1_sha384" : "mldsa87",
                    alpn ? quic ? "h3" : "http/1.1" : "not negotiated");
}

#endif
