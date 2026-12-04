#ifndef PQ_TLS_TCP_H
#define PQ_TLS_TCP_H

#include "tls_record.h"

typedef struct {
    TlsHandshake handshake;
    TlsFlight flight;
    TlsRecordKey read_key, write_key;
    const TlsConfig *config;
    size_t flight_at, in_len, out_len, out_at, message_len, app_len;
    uint8_t in[TLS_WIRE_MAX], out[TLS_WIRE_MAX], message[TLS_HANDSHAKE_MAX];
    uint8_t error, peer_error;
    bool encrypted, compatibility_ccs, established, read_closed, write_closed, truncated;
} TlsTcp;

void tls_tcp_init(TlsTcp *tcp, const TlsConfig *config);
void tls_tcp_wipe(TlsTcp *tcp);
/* Feed consumes a prefix. Drain pending output/application data before feeding more. */
size_t tls_tcp_feed(TlsTcp *tcp, TlsScratch *scratch, const uint8_t *in, size_t length);
const uint8_t *tls_tcp_output(const TlsTcp *tcp, size_t *length);
bool tls_tcp_sent(TlsTcp *tcp, size_t length);
const uint8_t *tls_tcp_application(const TlsTcp *tcp, size_t *length);
void tls_tcp_application_consumed(TlsTcp *tcp);
/* A full record must fit. If its key budget is nearly spent, update before sending. */
bool tls_tcp_send(TlsTcp *tcp, const uint8_t *data, size_t length);
bool tls_tcp_update(TlsTcp *tcp, bool request_peer);
bool tls_tcp_close(TlsTcp *tcp);
void tls_tcp_eof(TlsTcp *tcp);

#endif
