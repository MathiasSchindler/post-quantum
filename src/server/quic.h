#ifndef PQ_QUIC_H
#define PQ_QUIC_H

#include "arch/platform.h"
#include "quic_recovery.h"
#include "tls.h"

enum { QUIC_CONNECTIONS = 4, QUIC_UNI = 3, QUIC_UNI_BYTES = 1024, QUIC_REQUEST_BYTES = 8192 };
typedef struct {
    uint8_t bytes[QUIC_UNI_BYTES], present[QUIC_UNI_BYTES/8];
    size_t contiguous, end, final;
    bool fin;
} QuicUni;

typedef struct {
    Endpoint peer;
    QuicId client, server, original;
    QuicRecovery recovery;
    QuicKeys read[3], write[3], previous, next_read;
    TlsHandshake tls;
    TlsConnectionInfo info;
    QuicUni uni[QUIC_UNI];
    size_t crypto_count[2], crypto_end[2], request_count, request_end, request_final;
    uint8_t hello[TLS_HANDSHAKE_MAX], hello_present[TLS_HANDSHAKE_MAX/8];
    uint8_t finished[4 + SHA384_BYTES], finished_present[(4+SHA384_BYTES+7)/8];
    uint8_t request[QUIC_REQUEST_BYTES], request_present[QUIC_REQUEST_BYTES/8];
    uint64_t deadline, pace_until, close_code, phase_start, previous_until, read_packets, write_start;
    uint64_t peer_data, peer_bidi, peer_uni, peer_uni_count;
    unsigned read_phase, write_phase;
    bool active, initial, handshake, established, request_fin, response, closed, application_error;
    bool previous_valid;
} QuicConnection;

typedef struct {
    const TlsConfig *tls;
    TlsScratch *scratch;
    TlsFlight flight;
    uint8_t retry_secret[48], retry[QUIC_MTU];
    size_t retry_len, cursor;
    Endpoint retry_peer;
    QuicConnection slot[QUIC_CONNECTIONS];
    uint16_t port;
} QuicServer;

bool quic_server_init(QuicServer *s, const TlsConfig *tls, TlsScratch *scratch, uint16_t port);
/* Invalid unauthenticated traffic is dropped; false means a local Retry failure. */
bool quic_receive(QuicServer *server, uint8_t *packet, size_t size, Endpoint peer, uint64_t now);
size_t quic_send(QuicServer *server, uint8_t out[QUIC_MTU], Endpoint *peer, uint64_t now);
uint64_t quic_deadline(const QuicServer *server);

#endif
