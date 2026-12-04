#include "h3.h"
#include "http.h"
#include "crypto/internal.h"

enum { H3_METHOD = 1, H3_SCHEME = 2, H3_PATH = 4, H3_AUTHORITY = 8, H3_LENGTH = 16 };

static bool decode_huffman(TlsSpan input, uint8_t *out, size_t cap, TlsSpan *value)
{
    /* Canonical alphabet and code lengths from RFC 7541 Appendix B. */
    static const uint8_t counts[30] = {
        0,0,0,0,10,26,32,6,0,5,3,2,6,2,3,0,0,0,3,8,13,26,29,12,4,15,19,29,0,4
    };
    static const uint16_t symbols[] = {
        48,49,50,97,99,101,105,111,115,116,32,37,45,46,47,51,
        52,53,54,55,56,57,61,65,95,98,100,102,103,104,108,109,
        110,112,114,117,58,66,67,68,69,70,71,72,73,74,75,76,
        77,78,79,80,81,82,83,84,85,86,87,89,106,107,113,118,
        119,120,121,122,38,42,44,59,88,90,33,34,40,41,63,39,
        43,124,35,62,0,36,64,91,93,126,94,125,60,96,123,92,
        195,208,128,130,131,162,184,194,224,226,153,161,167,172,176,177,
        179,209,216,217,227,229,230,129,132,133,134,136,146,154,156,160,
        163,164,169,170,173,178,181,185,186,187,189,190,196,198,228,232,
        233,1,135,137,138,139,140,141,143,147,149,150,151,152,155,157,
        158,165,166,168,174,175,180,182,183,188,191,197,231,239,9,142,
        144,145,148,159,171,206,215,225,236,237,199,207,234,235,192,193,
        200,201,202,205,210,213,218,219,238,240,242,243,255,203,204,211,
        212,214,221,222,223,241,244,245,246,247,248,250,251,252,253,254,
        2,3,4,5,6,7,8,11,12,14,15,16,17,18,19,20,
        21,23,24,25,26,27,28,29,30,31,127,220,249,10,13,22,256
    };
    unsigned code = 0, first = 0, index = 0, width = 0;
    size_t n = 0;
    for (size_t i = 0; i < input.n; ++i) {
        for (unsigned bit = 8; bit-- > 0;) {
            if (width == sizeof counts) return false;
            code = (code << 1) | ((unsigned)input.p[i] >> bit & 1u);
            unsigned count = counts[width++];
            if (code - first < count) {
                uint16_t symbol = symbols[index + code - first];
                if (symbol > 255 || n == cap) return false;
                out[n++] = (uint8_t)symbol;
                code = first = index = width = 0;
            } else {
                index += count;
                first = (first + count) << 1;
            }
        }
    }
    if (width > 7 || code != (1u << width) - 1) return false;
    *value = (TlsSpan){out, n};
    return true;
}

static bool prefixed(TlsSpan *in, unsigned width, uint64_t *value)
{
    if (!in->n) return false;
    unsigned mask = (1u << width) - 1;
    uint64_t n = in->p[0] & mask;
    tls_take(in, 1, NULL);
    if (n == mask) {
        for (unsigned shift = 0;; shift += 7) {
            if (!in->n || shift >= 56) return false;
            uint8_t byte = in->p[0];
            tls_take(in, 1, NULL);
            n += (uint64_t)(byte & 127u) << shift;
            if (!(byte & 128u)) break;
        }
    }
    *value = n;
    return true;
}

static bool equal(TlsSpan value, const char *literal, size_t size)
{
    return value.n == size && crypto_equal_mask(value.p, (const uint8_t *)literal, size) == 255;
}
#define H3_EQUAL(span, s) equal(span, s, sizeof(s) - 1)

static bool names(TlsSpan name, unsigned *field)
{
    if (H3_EQUAL(name, ":method")) *field = H3_METHOD;
    else if (H3_EQUAL(name, ":scheme")) *field = H3_SCHEME;
    else if (H3_EQUAL(name, ":path")) *field = H3_PATH;
    else if (H3_EQUAL(name, ":authority") || H3_EQUAL(name, "host")) *field = H3_AUTHORITY;
    else if (H3_EQUAL(name, "content-length")) *field = H3_LENGTH;
    else if (!name.n || name.p[0] == ':' || H3_EQUAL(name, "connection") ||
             H3_EQUAL(name, "transfer-encoding") || H3_EQUAL(name, "upgrade") ||
             H3_EQUAL(name, "keep-alive") || H3_EQUAL(name, "proxy-connection")) return false;
    bool pseudo = name.p[0] == ':';
    for (size_t i = pseudo ? 1u : 0u; i < name.n; ++i) {
        uint8_t c = name.p[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) continue;
        static const uint8_t punctuation[] = "!#$%&'*+-.^_`|~";
        bool valid = false;
        for (size_t j = 0; j < sizeof punctuation - 1; ++j) if (c == punctuation[j]) valid = true;
        if (!valid) return false;
    }
    return true;
}

static bool qpack(TlsSpan in, uint16_t port, bool loopback_aliases)
{
    uint64_t count, base;
    if (!prefixed(&in, 8, &count) || count || !in.n || in.p[0] != 0 ||
        !prefixed(&in, 7, &base) || base) return false;
    unsigned seen = 0;
    bool regular = false;
    while (in.n) {
        uint8_t bits = in.p[0];
        uint64_t index;
        unsigned field = 0;
        bool pseudo = false;
        TlsSpan value = {0};
        if (bits & 0x80) {
            if (!(bits & 0x40) || !prefixed(&in, 6, &index) || index > 98) return false;
            switch (index) {
            case 1: field = H3_PATH; pseudo = true; break;
            case 17: field = H3_METHOD; pseudo = true; break;
            case 23: field = H3_SCHEME; pseudo = true; break;
            case 4: field = H3_LENGTH; break;
            default:
                if (index == 0 || (index >= 15 && index <= 28) || (index >= 63 && index <= 71))
                    return false;
            }
        } else {
            uint8_t decoded_value[1024];
            if (bits & 0x40) {
                if (!(bits & 0x10) || !prefixed(&in, 4, &index) || index > 98) return false;
                if (index == 0) field = H3_AUTHORITY;
                else if (index == 1) field = H3_PATH;
                else if (index == 4) field = H3_LENGTH;
                else if (index >= 15 && index <= 21) field = H3_METHOD;
                else if (index <= 23 && index >= 22) field = H3_SCHEME;
                else if ((index >= 24 && index <= 28) || (index >= 63 && index <= 71)) return false;
                pseudo = field && field != H3_LENGTH;
            } else if ((bits & 0xe0) == 0x20) {
                TlsSpan name;
                uint8_t decoded_name[128];
                if (!prefixed(&in, 3, &index) || !quic_slice(&in, index, &name) ||
                    ((bits & 8) && !decode_huffman(name, decoded_name, sizeof decoded_name, &name)) ||
                    !names(name, &field)) return false;
                pseudo = name.p[0] == ':';
            } else {
                return false;
            }
            if (!in.n) return false;
            bool huffman = in.p[0] & 128u;
            if (!prefixed(&in, 7, &index) || !quic_slice(&in, index, &value) ||
                (huffman && !decode_huffman(value, decoded_value, sizeof decoded_value, &value)))
                return false;
            for (size_t i = 0; i < value.n; ++i)
                if ((value.p[i] < 32 && value.p[i] != '\t') || value.p[i] == 127) return false;
            if ((field == H3_AUTHORITY && !http_authority(value.p, value.n, port, loopback_aliases)) ||
                (field == H3_PATH && !H3_EQUAL(value, "/")) ||
                (field == H3_METHOD && !H3_EQUAL(value, "GET")) ||
                (field == H3_SCHEME && !H3_EQUAL(value, "https")) ||
                (field == H3_LENGTH && !H3_EQUAL(value, "0"))) return false;
        }
        if (pseudo && regular) return false;
        if (!pseudo) regular = true;
        if (seen & field) return false;
        seen |= field;
    }
    return (seen & 15u) == 15u;
}

bool h3_request(TlsSpan stream, uint16_t port, bool loopback_aliases)
{
    bool headers = false;
    while (stream.n) {
        uint64_t type, length;
        TlsSpan body;
        if (!quic_varint(&stream, &type) || !quic_varint(&stream, &length) ||
            !quic_slice(&stream, length, &body)) return false;
        if (type == 1) {
            if (headers || !qpack(body, port, loopback_aliases)) return false;
            headers = true;
        } else if (type == 0 || type == 4 || type == 3 || type == 5 || type == 7 || type == 13 ||
                   type == 2 || type == 6 || type == 8 || type == 9) {
            return false;
        }
    }
    return headers;
}

bool h3_control(TlsSpan stream, bool *settings)
{
    uint64_t type, length;
    *settings = false;
    if (!quic_varint(&stream, &type)) return true;
    if (type != 4) return false;
    if (!quic_varint(&stream, &length)) return true;
    TlsSpan body;
    if (!quic_slice(&stream, length, &body)) return true;
    uint64_t seen[32];
    size_t used = 0;
    while (body.n) {
        uint64_t id, value;
        if (!quic_varint(&body, &id) || !quic_varint(&body, &value) || used == 32 ||
            (id >= 2 && id <= 5)) return false;
        for (size_t i = 0; i < used; ++i) if (seen[i] == id) return false;
        seen[used++] = id;
    }
    *settings = true;
    while (stream.n) {
        if (!quic_varint(&stream, &type) || !quic_varint(&stream, &length) ||
            !quic_slice(&stream, length, NULL)) return true;
        if (type == 4 || type == 0 || type == 1 || type == 5 || type == 2 ||
            type == 6 || type == 8 || type == 9) return false;
    }
    return true;
}

size_t h3_response(uint8_t *out, size_t cap, const TlsConnectionInfo *info)
{
    static const uint8_t fields[] = {0, 0, 0xd9, 0xf5, 0xe8, 0x54};
    uint8_t body[HTTP_BODY_MAX], digits[HTTP_DECIMAL_MAX];
    size_t n = http_response_body(body, sizeof body, info, true);
    uint8_t digit_count = (uint8_t)http_decimal(digits, n);
    QuicWriter w = {out, 0, cap};
    return n && quic_put(&w, 1) && quic_put(&w, sizeof fields + 1 + digit_count) &&
           quic_bytes(&w, fields, sizeof fields) && quic_bytes(&w, &digit_count, 1) &&
           quic_bytes(&w, digits, digit_count) && quic_put(&w, 0) &&
           quic_put(&w, n) && quic_bytes(&w, body, n) ? w.len : 0;
}
