#ifndef PQ_TLS_KEYS_H
#define PQ_TLS_KEYS_H

#include "tls.h"

void tls_expand_label(uint8_t *out, size_t length, const uint8_t secret[SHA384_BYTES],
                      const char *label, size_t label_len, const uint8_t *context, size_t context_len);

#define TLS_EXPAND(out, length, secret, label, context, context_len) \
    tls_expand_label(out, length, secret, label, sizeof(label) - 1, context, context_len)

#endif
