#ifndef PQ_H3_H
#define PQ_H3_H

#include "quic_wire.h"
#include "tls.h"

bool h3_request(TlsSpan stream, uint16_t port, bool loopback_aliases);
bool h3_control(TlsSpan stream, bool *settings);
size_t h3_response(uint8_t *out, size_t cap, const TlsConnectionInfo *info);

#endif
