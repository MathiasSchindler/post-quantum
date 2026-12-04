#include "http.h"

#include <stdbool.h>

static bool literal(const uint8_t *in, size_t n, const char *name, size_t length, bool fold)
{
    if (n != length) return false;
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = in[i];
        if (fold && c >= 'A' && c <= 'Z') c = (uint8_t)(c + ('a' - 'A'));
        if (c != (uint8_t)name[i]) return false;
    }
    return true;
}

#define MATCH(p, n, s) literal(p, n, s, sizeof(s) - 1, false)
#define MATCH_FOLD(p, n, s) literal(p, n, s, sizeof(s) - 1, true)

static bool token(uint8_t c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    const char symbols[] = "!#$%&'*+-.^_`|~";
    for (size_t i = 0; i < sizeof symbols - 1; ++i) if (c == (uint8_t)symbols[i]) return true;
    return false;
}

static bool whitespace(uint8_t c) { return c == ' ' || c == '\t'; }

bool http_authority(const uint8_t *value, size_t n, uint16_t port, bool loopback_aliases)
{
    size_t host_len = 0;
    while (host_len < n && value[host_len] != ':') ++host_len;
    if (!MATCH_FOLD(value, host_len, "pqc.test") &&
        !(loopback_aliases && (MATCH_FOLD(value, host_len, "localhost") ||
                               MATCH(value, host_len, "127.0.0.1")))) return false;
    if (n == host_len) return true;
    if (n == host_len + 1 || n > host_len + 6) return false;
    unsigned given = 0;
    for (size_t i = host_len + 1; i < n; ++i) {
        if (value[i] < '0' || value[i] > '9') return false;
        given = 10 * given + (unsigned)(value[i] - '0');
    }
    return given == port;
}

static size_t line_length(const uint8_t *line, size_t available)
{
    size_t n = 0;
    while (n < available && line[n] != '\r' && line[n] != '\n') ++n;
    return available - n >= 2 && line[n] == '\r' && line[n + 1] == '\n' ? n : SIZE_MAX;
}

static bool request_valid(const HttpRequest *request, uint16_t port, bool loopback_aliases)
{
    const uint8_t *line = request->header;
    size_t length = request->used;
    size_t n = line_length(line, length);
    if (!MATCH(line, n, "GET / HTTP/1.1")) return false;
    line += n + 2;
    length -= n + 2;

    bool host = false, content_length = false;
    while (length > 2) {
        n = line_length(line, length);
        if (n == SIZE_MAX || !n) return false;
        size_t colon = 0;
        while (colon < n && token(line[colon])) ++colon;
        if (!colon || colon == n || line[colon] != ':') return false;
        for (size_t i = colon + 1; i < n; ++i)
            if ((line[i] < 32 && line[i] != '\t') || line[i] == 127) return false;
        size_t start = colon + 1, end = n;
        while (start < end && whitespace(line[start])) ++start;
        while (start < end && whitespace(line[end-1])) --end;

        if (MATCH_FOLD(line, colon, "host")) {
            if (host || !http_authority(line + start, end - start, port, loopback_aliases)) return false;
            host = true;
        } else if (MATCH_FOLD(line, colon, "content-length")) {
            if (content_length || start == end) return false;
            for (size_t i = start; i < end; ++i) if (line[i] != '0') return false;
            content_length = true;
        } else if (MATCH_FOLD(line, colon, "transfer-encoding")) {
            return false;
        }
        line += n + 2;
        length -= n + 2;
    }
    return host && length == 2 && line[0] == '\r' && line[1] == '\n';
}

HttpStatus http_request_feed(HttpRequest *request, const uint8_t *input, size_t length,
                             uint16_t port, bool loopback_aliases)
{
    if (request->status != HTTP_PENDING) return request->status;
    for (size_t i = 0; i < length && request->used < sizeof request->header; ++i) {
        uint8_t *header = request->header;
        header[request->used++] = input[i];
        size_t n = request->used;
        if (n >= 4 && header[n-4] == '\r' && header[n-3] == '\n' &&
            header[n-2] == '\r' && header[n-1] == '\n') {
            request->status = request_valid(request, port, loopback_aliases) ? HTTP_READY : HTTP_REJECTED;
            break;
        }
    }
    if (request->status == HTTP_PENDING && request->used == sizeof request->header)
        request->status = HTTP_REJECTED;
    return request->status;
}

size_t http_decimal(uint8_t out[HTTP_DECIMAL_MAX], size_t number)
{
    uint8_t digits[HTTP_DECIMAL_MAX];
    size_t i = sizeof digits;
    do { digits[--i] = (uint8_t)('0' + number % 10); number /= 10; } while (number);
    size_t n = 0;
    for (; i < sizeof digits; ++i) out[n++] = digits[i];
    return n;
}

typedef struct { uint8_t *out; size_t length, cap; } Response;

static bool append(Response *w, const uint8_t *data, size_t n)
{
    if (n > w->cap - w->length) return false;
    for (size_t i = 0; i < n; ++i) w->out[w->length++] = data[i];
    return true;
}

static bool text(Response *w, const char *s)
{
    size_t n = 0;
    while (s[n]) ++n;
    return append(w, (const uint8_t *)s, n);
}

static bool field(Response *w, const char *name, const char *value)
{
    return text(w, name) && text(w, ": ") && text(w, value) && text(w, "\n");
}

size_t http_response_body(uint8_t *out, size_t cap, const TlsConnectionInfo *info, bool quic)
{
    Response w = {out, 0, cap};
    return text(&w, "Post-quantum HTTPS\n\n") &&
           field(&w, "HTTP version", quic ? "HTTP/3" : "HTTP/1.1") &&
           field(&w, "Transport", quic ? "QUIC (UDP)" : "TCP") &&
           field(&w, "TLS version", info->version) && field(&w, "Cipher suite", info->suite) &&
           field(&w, "Key exchange", info->group) && field(&w, "Server signature", info->signature) &&
           field(&w, "ALPN", info->alpn ? info->alpn : "not negotiated") ? w.length : 0;
}

size_t http_response(uint8_t *out, size_t cap, const TlsConnectionInfo *info, uint16_t alt_port)
{
    uint8_t body[HTTP_BODY_MAX], number[HTTP_DECIMAL_MAX];
    size_t n = http_response_body(body, sizeof body, info, false);
    Response w = {out, 0, cap};
    if (!n || !text(&w, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: ") ||
        !append(&w, number, http_decimal(number, n)) || !text(&w, "\r\nConnection: close\r\n"))
        return 0;
    if (alt_port && (!text(&w, "Alt-Svc: h3=\":") || !append(&w, number, http_decimal(number, alt_port)) ||
                     !text(&w, "\"\r\n")))
        return 0;
    return text(&w, "\r\n") && append(&w, body, n) ? w.length : 0;
}
