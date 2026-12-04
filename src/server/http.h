#ifndef PQ_HTTP_H
#define PQ_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls.h"

enum { HTTP_HEADER_LIMIT = 8192, HTTP_BODY_MAX = 384, HTTP_RESPONSE_MAX = 512, HTTP_DECIMAL_MAX = 20 };
typedef enum { HTTP_PENDING, HTTP_READY, HTTP_REJECTED } HttpStatus;

typedef struct {
    uint8_t header[HTTP_HEADER_LIMIT];
    size_t used;
    HttpStatus status;
} HttpRequest;

/* A single bodyless GET / for pqc.test, plus explicit hybrid-lab aliases. */
HttpStatus http_request_feed(HttpRequest *request, const uint8_t *input, size_t length,
                             uint16_t port, bool loopback_aliases);
bool http_authority(const uint8_t *value, size_t length, uint16_t port, bool loopback_aliases);
size_t http_decimal(uint8_t out[HTTP_DECIMAL_MAX], size_t number);
size_t http_response_body(uint8_t *out, size_t cap, const TlsConnectionInfo *info, bool quic);
size_t http_response(uint8_t *out, size_t cap, const TlsConnectionInfo *info, uint16_t alt_port);

#endif
