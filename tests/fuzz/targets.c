#include "fuzz.h"
#include "http.h"
#include "h3.h"
#include "quic.h"
#include "tls_tcp.h"
#include "tls_keys.h"
#include "crypto/browser_ec.h"
#include "crypto/internal.h"
#include "crypto/keccak.h"
#include "crypto/quic_crypto.h"

/* Test-only SplitMix64 streams. Never linked into the server or used for real keys. */
static uint64_t choice_state, server_state;
bool fuzz_parity;

static uint64_t splitmix(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

uint64_t fuzz_next(void) { return splitmix(&choice_state); }
size_t fuzz_choose(size_t limit) { return limit ? (size_t)(fuzz_next() % limit) : 0; }

/* Server randomness restarts from a constant for every execution: the Retry secret,
 * Retry connection ID, and signatures are therefore stable across a whole campaign,
 * so inputs that learned them (for example a raw datagram with a valid token) replay. */
static bool server_fill(void *context, uint8_t *out, size_t n)
{
    (void)context;
    for (size_t i = 0; i < n; ++i) out[i] = (uint8_t)splitmix(&server_state);
    return true;
}

void fuzz_begin(uint64_t input_hash)
{
    choice_state = input_hash;
    server_state = UINT64_C(0x5ec0de5eed);
    fuzz_parity = (input_hash >> 63) != 0;
}

enum { WIRE = TLS_WIRE_MAX + 64, T0 = 1000000000 };
static const uint16_t PORT = 8443;
static Guard out_guard, state_guard, server_guard, scratch_guard, wire_guard;
static TlsScratch *scratch;
static TlsTcp *tcp;
static QuicServer *server;
static TlsConfig config;
static uint8_t certificate[8192], temporary[FUZZ_INPUT_MAX];
static size_t certificate_len;
static uint8_t ek[MLKEM1024_EK_BYTES], dk[MLKEM1024_DK_BYTES];
static uint8_t kem_ct[MLKEM1024_CT_BYTES], kem_secret[32];
static uint8_t pk[MLDSA87_PK_BYTES], sk[MLDSA87_SK_BYTES], signature[MLDSA87_SIG_BYTES];
static MlDsa87MatrixCache signing_cache;
static const uint8_t message[] = "pqc lab fuzz message";
static const Endpoint client_peer = {{127, 0, 0, 1}, 40000};
static const QuicId original_id = {{0x0d, 1, 2, 3, 4, 5, 6, 7}, 8};
static const QuicId client_id = {{0xc1, 1, 2, 3, 4, 5, 6, 7}, 8};
static const TlsConnectionInfo info = {"TLSv1.3", "TLS_AES_256_GCM_SHA384", "MLKEM1024", "mldsa87", "h3"};
static const uint8_t h3_headers[] = {1, 13, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 0x86, 0xaf, 0xb1, 0x17, 0x49, 0x50, 0x9f};

static void equal(const void *a, const void *b, size_t n, const char *why)
{
    require(crypto_equal_mask(a, b, n) == 255, why);
}

static bool same(const void *a, const void *b, size_t n)
{
    return crypto_equal_mask(a, b, n) == 255;
}

typedef struct { uint8_t *p; size_t n, cap; } Out;

static void put(Out *o, const void *data, size_t n)
{
    require(n <= o->cap - o->n, "seed fits");
    crypto_copy(o->p + o->n, data, n);
    o->n += n;
}

static void put8(Out *o, uint8_t v) { put(o, &v, 1); }
static void put16(Out *o, size_t v) { uint8_t b[2]; tls_put16(b, v); put(o, b, 2); }
static void op(Out *o, uint8_t code, const void *data, size_t n) { put8(o, code); put16(o, n); put(o, data, n); }

static size_t der(uint8_t *out, uint8_t tag, const uint8_t *body, size_t n)
{
    size_t h = n < 128 ? 2 : n < 256 ? 3 : 4;
    out[0] = tag;
    if (h == 2) out[1] = (uint8_t)n;
    else if (h == 3) { out[1] = 0x81; out[2] = (uint8_t)n; }
    else { out[1] = 0x82; tls_put16(out + 2, n); }
    crypto_copy(out + h, body, n);
    return h + n;
}

static void build_certificate(void)
{
    static const uint8_t algorithm[] = {0x30,0x0b,0x06,0x09,0x60,0x86,0x48,1,0x65,3,4,3,0x13};
    static const uint8_t prefix[] = {0xa0,3,2,1,2,2,1,1};
    static uint8_t spki[2700], body[8000], tbs[3000];
    spki[0] = 0;
    crypto_copy(spki + 1, pk, sizeof pk);
    size_t n = der(body, 3, spki, sizeof pk + 1);
    crypto_copy(spki, algorithm, sizeof algorithm);
    crypto_copy(spki + sizeof algorithm, body, n);
    size_t spki_len = der(body, 0x30, spki, sizeof algorithm + n);
    crypto_copy(tbs, prefix, sizeof prefix);
    n = sizeof prefix;
    crypto_copy(tbs + n, algorithm, sizeof algorithm); n += sizeof algorithm;
    for (size_t i = 0; i < 3; ++i) { tbs[n++] = 0x30; tbs[n++] = 0; }
    crypto_copy(tbs + n, body, spki_len); n += spki_len;
    n = der(body, 0x30, tbs, n);
    crypto_copy(body + n, algorithm, sizeof algorithm); n += sizeof algorithm;
    crypto_zero(temporary, MLDSA87_SIG_BYTES + 1);
    n += der(body + n, 3, temporary, MLDSA87_SIG_BYTES + 1);
    certificate_len = der(certificate, 0x30, body, n);
}

void fuzz_setup(void)
{
    out_guard = guard_create(WIRE);
    wire_guard = guard_create(WIRE);
    state_guard = guard_create(sizeof(TlsTcp));
    tcp = (TlsTcp *)guard_prepare(&state_guard, sizeof *tcp);
    server_guard = guard_create(sizeof(QuicServer));
    server = (QuicServer *)guard_prepare(&server_guard, sizeof *server);
    scratch_guard = guard_create(sizeof(TlsScratch));
    scratch = (TlsScratch *)guard_prepare(&scratch_guard, sizeof *scratch);
    fuzz_begin(0);
    CryptoRandom rng = {server_fill, NULL};
    require(mlkem1024_keygen(&scratch->kem, ek, dk, rng) &&
            mldsa87_keygen(&scratch->dsa, pk, sk, rng), "generate disposable fuzz keys");
    require(mlkem1024_encaps(&scratch->kem, kem_ct, kem_secret, ek, sizeof ek, rng), "fixture ML-KEM ciphertext");
    require(mldsa87_matrix_cache_init(&signing_cache, sk, sizeof sk), "prepare fuzz signing matrix");
    require(mldsa87_sign_cached(&scratch->dsa, &signing_cache, signature, sk, sizeof sk,
                                message, sizeof message - 1, NULL, 0, rng),
            "fixture ML-DSA signature");
    build_certificate();
    config = (TlsConfig){certificate, certificate_len, sk, rng, true, TLS_PROFILE_STRICT, &signing_cache};
    require(tls_check_credentials(&config, scratch), "synthetic DER fixture matches signing key");
}

/* ---------- ClientHello and Finished helpers ---------- */

static size_t client_hello(uint8_t *out, size_t cap, bool quic)
{
    Out o = {out, 0, cap};
    uint8_t head[4] = {TLS_CLIENT_HELLO};
    put(&o, head, 4);
    put16(&o, 0x0303);
    uint8_t random[32] = {0};
    put(&o, random, 32);
    put8(&o, 0);
    put16(&o, 2); put16(&o, 0x1302);
    put8(&o, 1); put8(&o, 0);
    size_t extensions = o.n;
    put16(&o, 0);
    static const uint8_t fields[] = {0,43,0,3,2,3,4, 0,10,0,4,0,2,2,2, 0,13,0,4,0,2,9,6};
    put(&o, fields, sizeof fields);
    if (quic) {
        static const uint8_t alpn[] = {0,16,0,5,0,3,2,'h','3'};
        put(&o, alpn, sizeof alpn);
        uint8_t params[64];
        Out p = {params, 0, sizeof params};
        static const uint8_t numbers[] = {
            4, 4, 0x80, 0x10, 0, 0,   /* initial_max_data */
            5, 4, 0x80, 0x01, 0, 0,   /* initial_max_stream_data_bidi_local */
            7, 4, 0x80, 0x01, 0, 0,   /* initial_max_stream_data_uni */
            9, 1, 3                    /* initial_max_streams_uni */
        };
        put(&p, numbers, sizeof numbers);
        put8(&p, 15); put8(&p, (uint8_t)client_id.len); put(&p, client_id.bytes, client_id.len);
        put16(&o, 57); put16(&o, p.n); put(&o, params, p.n);
    }
    put16(&o, 51); put16(&o, sizeof ek + 6); put16(&o, sizeof ek + 4);
    put16(&o, 0x0202); put16(&o, sizeof ek); put(&o, ek, sizeof ek);
    tls_put16(out + extensions, o.n - extensions - 2);
    tls_message(out, TLS_CLIENT_HELLO, o.n - 4);
    return o.n;
}

static void finished_message(const TlsHandshake *h, uint8_t out[4 + SHA384_BYTES])
{
    uint8_t key[48], digest[48];
    Sha384 transcript;
    crypto_copy((uint8_t *)&transcript, (const uint8_t *)&h->transcript, sizeof transcript);
    sha384_final(&transcript, digest);
    TLS_EXPAND(key, sizeof key, h->client_handshake, "finished", NULL, 0);
    tls_message(out, TLS_FINISHED, SHA384_BYTES);
    hmac_sha384(key, sizeof key, digest, sizeof digest, out + 4);
}

/* ---------- HTTP/1.1 and HTTP/3 parsers ---------- */

static bool http1_run(const uint8_t *p, size_t n)
{
    static HttpRequest whole, chunks;
    crypto_zero((uint8_t *)&whole, sizeof whole);
    crypto_zero((uint8_t *)&chunks, sizeof chunks);
    bool aliases = fuzz_next() & 1;
    HttpStatus status = http_request_feed(&whole, p, n, PORT, aliases);
    for (size_t at = 0; at < n && chunks.status == HTTP_PENDING;) {
        size_t take = 1 + fuzz_choose(n - at);
        http_request_feed(&chunks, p + at, take, PORT, aliases);
        at += take;
    }
    require(status == chunks.status, "HTTP status independent of input fragmentation");
    require(whole.used <= HTTP_HEADER_LIMIT && chunks.used <= HTTP_HEADER_LIMIT, "HTTP bounds");
    (void)http_authority(p, n, PORT, aliases);
    size_t cap = fuzz_choose(HTTP_RESPONSE_MAX + 1);
    uint8_t *out = guard_prepare(&out_guard, cap);
    require(http_response(out, cap, &info, PORT) <= cap && h3_response(out, cap, &info) <= cap,
            "response writers respect capacity");
    guard_check(&out_guard);
    return status == HTTP_READY;
}

static size_t http1_seed(unsigned i, uint8_t *out, size_t cap)
{
    static const char *seeds[] = {
        "GET / HTTP/1.1\r\nHost: pqc.test:8443\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: localhost:8443\r\nUser-Agent: x\r\nAccept: */*\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nContent-Length: 0\r\n\r\n"
    };
    Out o = {out, 0, cap};
    size_t n = 0;
    while (seeds[i][n]) ++n;
    put(&o, seeds[i], n);
    return o.n;
}

static bool h3_request_run(const uint8_t *p, size_t n)
{
    return h3_request((TlsSpan){p, n}, PORT, (fuzz_next() & 1) != 0);
}

static size_t h3_request_seed(unsigned i, uint8_t *out, size_t cap)
{
    static const uint8_t literal[] = {1, 15, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 8, 'p','q','c','.','t','e','s','t'};
    Out o = {out, 0, cap};
    if (i) put(&o, literal, sizeof literal);
    else put(&o, h3_headers, sizeof h3_headers);
    return o.n;
}

static bool h3_control_run(const uint8_t *p, size_t n)
{
    bool settings = false;
    return h3_control((TlsSpan){p, n}, &settings) && settings;
}

static size_t h3_control_seed(unsigned i, uint8_t *out, size_t cap)
{
    static const uint8_t seeds[][8] = {{4, 0}, {4, 4, 1, 0, 6, 0, 0x21, 0}};
    static const size_t sizes[] = {2, 8};
    Out o = {out, 0, cap};
    put(&o, seeds[i], sizes[i]);
    return o.n;
}

/* ---------- TLS ---------- */

static bool tls_hello_run(const uint8_t *p, size_t n)
{
    static TlsHandshake handshake, bad;
    static TlsFlight flight;
    tls_handshake_init(&handshake);
    uint8_t status = tls_client_hello(&handshake, &config, scratch, p, n, &flight);
    require(flight.len <= sizeof flight.bytes, "TLS flight capacity");
    if (status) {
        require(handshake.phase == TLS_WAIT_HELLO, "rejected ClientHello does not advance");
        return false;
    }
    uint8_t finished[4 + SHA384_BYTES];
    finished_message(&handshake, finished);
    crypto_copy((uint8_t *)&bad, (const uint8_t *)&handshake, sizeof bad);
    finished[4 + fuzz_choose(SHA384_BYTES)] ^= (uint8_t)(1u << fuzz_choose(8));
    require(tls_client_finished(&bad, finished, sizeof finished) == TLS_DECRYPT_ERROR &&
            bad.phase != TLS_ESTABLISHED, "invalid Finished never authenticates");
    finished_message(&handshake, finished);
    require(tls_client_finished(&handshake, finished, sizeof finished) == TLS_OK &&
            handshake.phase == TLS_ESTABLISHED, "valid Finished authenticates");
    tls_handshake_wipe(&handshake);
    return true;
}

static size_t tls_hello_seed(unsigned i, uint8_t *out, size_t cap)
{
    return client_hello(out, cap, i != 0);
}

static bool tls_cert_run(const uint8_t *p, size_t n)
{
    TlsConfig malformed = {p, n, sk, config.random, true, TLS_PROFILE_STRICT, &signing_cache};
    bool strict = tls_check_credentials(&malformed, scratch);
    uint8_t scalar[P384_KEY_BYTES] = {0};
    scalar[P384_KEY_BYTES - 1] = 1;
    malformed.profile = TLS_PROFILE_BROWSER;
    malformed.signing_key = scalar;
    (void)tls_check_credentials(&malformed, scratch);
    return strict;
}

static size_t tls_cert_seed(unsigned i, uint8_t *out, size_t cap)
{
    (void)i;
    Out o = {out, 0, cap};
    put(&o, certificate, certificate_len);
    return o.n;
}

static bool tcp_app;

static void tcp_drain(void)
{
    for (size_t steps = 0;; ++steps) {
        require(steps < 4 * TLS_WIRE_MAX, "TLS output drains");
        size_t pending;
        (void)tls_tcp_output(tcp, &pending);
        if (!pending) return;
        if (!tls_tcp_sent(tcp, 1 + fuzz_choose(pending))) return;
    }
}

static void tcp_feed(const uint8_t *p, size_t n)
{
    for (size_t at = 0, steps = 0; at < n && !tcp->read_closed; ++steps) {
        require(steps < 4 * n + 16, "TLS feed makes bounded progress");
        tcp_drain();
        size_t app;
        (void)tls_tcp_application(tcp, &app);
        if (app) {
            require(tcp->established && app <= TLS_CONTENT_MAX, "application data only after Finished");
            tcp_app = true;
            tls_tcp_application_consumed(tcp);
            continue;
        }
        size_t take = fuzz_next() & 1 ? n - at : 1 + fuzz_choose(n - at);
        size_t used = tls_tcp_feed(tcp, scratch, p + at, take);
        require(used <= take, "TLS feed consumes bounded prefix");
        if (!used) {
            (void)tls_tcp_output(tcp, &app);
            if (!app) break;
        }
        at += used;
    }
    tcp_drain();
    size_t app;
    (void)tls_tcp_application(tcp, &app);
    if (app) { tcp_app = true; tls_tcp_application_consumed(tcp); }
}

static void tcp_record(bool sealed, uint8_t type, const uint8_t *p, size_t n)
{
    if (n > TLS_CONTENT_MAX) n = TLS_CONTENT_MAX;
    size_t size = TLS_HEADER + n + (sealed ? 1 + GCM_TAG_BYTES : 0);
    uint8_t *wire = guard_prepare(&wire_guard, size);
    size_t written;
    if (sealed) {
        TlsRecordKey key;
        crypto_copy((uint8_t *)&key, (const uint8_t *)&tcp->read_key, sizeof key);
        written = tls_record_seal(&key, wire, type, p, n);
        crypto_wipe(&key, sizeof key);
    } else {
        written = tls_record_clear(wire, type, p, n);
    }
    require(written == size, "harness record size");
    tcp_feed(wire, size);
    guard_check(&wire_guard);
}

/* Stateful drivers stop after OPS_MAX operations. Every sealed record or packet goes through
 * the table-free AES (about 0.5 ms per 1200 bytes), so longer scripts would only trip the
 * per-input timeout without exercising new state. */
enum { OPS_MAX = 128 };

/* Ops: [code][len16][payload]. code&7: 0 raw wire, 1 plaintext record, 2 record sealed with
 * the server's current read key, 3 valid Finished, 4 server action, 5 EOF.
 * (code>>3)&3 selects the record type: handshake, alert, change_cipher_spec, application. */
static bool tls_tcp_run(const uint8_t *data, size_t n)
{
    static const uint8_t types[] = {TLS_HANDSHAKE, TLS_ALERT, TLS_CHANGE_CIPHER_SPEC, TLS_APPLICATION};
    tls_tcp_init(tcp, &config);
    tcp_app = false;
    bool after_established = false;
    TlsSpan in = {data, n};
    for (unsigned ops = 0; ops < OPS_MAX && in.n >= 3 && !(tcp->read_closed && tcp->write_closed); ++ops) {
        uint8_t code = in.p[0];
        size_t len = tls_u16(in.p + 1);
        tls_take(&in, 3, NULL);
        if (len > in.n) len = in.n;
        const uint8_t *payload = in.p;
        tls_take(&in, len, NULL);
        uint8_t type = types[(code >> 3) & 3];
        switch (code & 7) {
        case 0: tcp_feed(payload, len); break;
        case 1: tcp_record(false, type, payload, len); break;
        case 2: if (tcp->encrypted) tcp_record(true, type, payload, len); break;
        case 3:
            if (tcp->encrypted && !tcp->established && tcp->handshake.phase == TLS_WAIT_FINISHED) {
                uint8_t finished[4 + SHA384_BYTES];
                finished_message(&tcp->handshake, finished);
                tcp_record(true, TLS_HANDSHAKE, finished, sizeof finished);
            }
            break;
        case 4:
            switch ((code >> 3) & 3) {
            case 0: (void)tls_tcp_update(tcp, false); break;
            case 1: (void)tls_tcp_update(tcp, true); break;
            case 2: (void)tls_tcp_send(tcp, payload, len > TLS_CONTENT_MAX ? TLS_CONTENT_MAX : len); break;
            default: (void)tls_tcp_close(tcp); break;
            }
            tcp_drain();
            break;
        case 5: tls_tcp_eof(tcp); break;
        default: break;
        }
        if (tcp->established) after_established = true;
    }
    tls_tcp_eof(tcp);
    guard_check(&state_guard);
    return after_established && tcp_app;
}

static size_t tls_tcp_seed(unsigned i, uint8_t *out, size_t cap)
{
    static uint8_t hello[4096];
    static const char request[] = "GET / HTTP/1.1\r\nHost: pqc.test:8443\r\n\r\n";
    static const uint8_t update[] = {TLS_KEY_UPDATE, 0, 0, 1, 1}, ccs = 1, close[] = {1, 0};
    size_t h = client_hello(hello, sizeof hello, false);
    Out o = {out, 0, cap};
    op(&o, 1, hello, h);
    if (i == 1) op(&o, 1 | 2 << 3, &ccs, 1);
    op(&o, 3, NULL, 0);
    op(&o, 2 | 3 << 3, request, sizeof request - 1);
    op(&o, 2, update, sizeof update);
    op(&o, 2 | 3 << 3, request, sizeof request - 1);
    op(&o, 4 | 2 << 3, request, sizeof request - 1);
    if (i == 1) op(&o, 2 | 1 << 3, close, sizeof close);
    return o.n;
}

/* ---------- QUIC ---------- */

static uint8_t *quic_out(void) { return guard_prepare(&out_guard, QUIC_MTU); }

static void quic_deliver(const uint8_t *packet, size_t n, uint64_t now)
{
    uint8_t *p = guard_prepare(&wire_guard, n);
    crypto_copy(p, packet, n);
    require(quic_receive(server, p, n, client_peer, now), "QUIC receive has no local failure");
    guard_check(&wire_guard);
}

static size_t quic_drain(uint64_t now, uint8_t *last, size_t keep)
{
    size_t total = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t *out = quic_out();
        Endpoint peer;
        size_t sent = quic_send(server, out, &peer, now);
        guard_check(&out_guard);
        require(sent <= QUIC_MTU, "QUIC output bound");
        if (!sent) break;
        require(same(peer.address, client_peer.address, 4) && peer.port == client_peer.port,
                "QUIC output goes to the client endpoint");
        if (last && sent <= keep) crypto_copy(last, out, sent);
        total = sent;
    }
    (void)quic_deadline(server);
    guard_check(&server_guard);
    return total;
}

/* Builds a padded Initial carrying a Retry token; quic_encrypt never writes tokens. */
static size_t initial_with_token(uint8_t out[QUIC_MTU], const QuicId *dcid, const uint8_t *token,
                                 size_t token_len, uint64_t pn, const uint8_t *frames, size_t length)
{
    QuicKeys read, write;
    quic_initial_keys(&read, &write, dcid);
    QuicWriter h = {out, 0, QUIC_MTU};
    static const uint8_t prefix[] = {0xc3, 0, 0, 0, 1};
    uint8_t d = (uint8_t)dcid->len, s = (uint8_t)client_id.len;
    if (!quic_bytes(&h, prefix, sizeof prefix) || !quic_bytes(&h, &d, 1) ||
        !quic_bytes(&h, dcid->bytes, dcid->len) || !quic_bytes(&h, &s, 1) ||
        !quic_bytes(&h, client_id.bytes, client_id.len) || !quic_put(&h, token_len) ||
        !quic_bytes(&h, token, token_len)) return 0;
    uint8_t field[2];
    tls_put16(field, (QUIC_MTU - h.len - 2) | 0x4000);
    size_t pn_at = h.len + 2;
    uint8_t number[4];
    tls_put16(number, (size_t)(pn >> 16) & 0xffff);
    tls_put16(number + 2, (size_t)pn & 0xffff);
    if (!quic_bytes(&h, field, 2) || !quic_bytes(&h, number, 4) || length > QUIC_MTU - h.len - 16) return 0;
    size_t padded = QUIC_MTU - h.len - 16;
    uint8_t *body = out + h.len, nonce[12], mask[16];
    crypto_copy(body, frames, length);
    crypto_zero(body + length, padded - length);
    crypto_copy(nonce, read.iv, 12);
    for (size_t i = 0; i < 8; ++i) nonce[11 - i] ^= (uint8_t)(pn >> (8 * i));
    if (!quic_initial_seal(body, body + padded, read.key, nonce, out, h.len, body, padded)) return 0;
    quic_header_mask(mask, read.hp, true, out + pn_at + 4);
    out[0] ^= mask[0] & 15u;
    for (size_t i = 0; i < 4; ++i) out[pn_at + i] ^= mask[i + 1];
    return QUIC_MTU;
}

typedef struct {
    QuicId server_id;
    uint8_t token[128];
    size_t token_len;
} Retry;

/* Sends a tokenless Initial and extracts the Retry connection ID and token. */
static bool retry_dance(Retry *r, uint64_t now)
{
    QuicKeys read, write;
    quic_initial_keys(&read, &write, &original_id);
    static const uint8_t ping = 1;
    uint8_t *packet = quic_out();
    size_t n = quic_encrypt(packet, QUIC_INITIAL, &original_id, &client_id, &read, 0, 0, &ping, 1, true);
    require(n == QUIC_MTU, "build tokenless Initial");
    quic_deliver(packet, n, now);
    uint8_t retry[QUIC_MTU];
    n = quic_drain(now, retry, sizeof retry);
    if (n < 7 + 16 || retry[0] != 0xff) return false;
    size_t at = 5 + 1 + retry[5];
    if (at >= n) return false;
    size_t id = retry[at];
    if (id > 20 || at + 1 + id + 16 > n) return false;
    quic_id_copy(&r->server_id, (TlsSpan){retry + at + 1, id});
    at += 1 + id;
    r->token_len = n - 16 - at;
    if (r->token_len > sizeof r->token) return false;
    crypto_copy(r->token, retry + at, r->token_len);
    return true;
}

static QuicConnection *quic_find(const QuicId *id)
{
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) {
        QuicConnection *c = &server->slot[i];
        if (c->active && quic_id_equal(&c->server, (TlsSpan){id->bytes, id->len})) return c;
    }
    return NULL;
}

static void put_varint(QuicWriter *w, uint64_t v) { require(quic_put(w, v), "harness varint"); }

/* Ops: [code][len16][payload]. code&7: 0 raw datagram, 1 Initial frames, 2 Handshake frames,
 * 3 1-RTT frames, 4 1-RTT frames under the next key phase, 5 valid Finished, 6 ACK all
 * server packets, 7 idle. Every op first advances the clock by (code>>3)*4 ms. */
static bool quic_conn_run(const uint8_t *data, size_t n)
{
    require(quic_server_init(server, &config, scratch, PORT), "initialize QUIC fuzz server");
    uint64_t now = T0, pn[3] = {0};
    static Retry r;
    require(retry_dance(&r, now), "QUIC Retry dance");
    TlsSpan in = {data, n};
    for (unsigned ops = 0; ops < OPS_MAX && in.n >= 3; ++ops) {
        uint8_t code = in.p[0];
        size_t len = tls_u16(in.p + 1);
        tls_take(&in, 3, NULL);
        if (len > in.n) len = in.n;
        const uint8_t *payload = in.p;
        tls_take(&in, len, NULL);
        now += (uint64_t)(code >> 3) * 4000000;
        QuicConnection *c = quic_find(&r.server_id);
        uint8_t *packet = quic_out(), frames[QUIC_MTU];
        size_t size = 0;
        if ((code & 7) == 0) {
            if (len) quic_deliver(payload, len > QUIC_RX_MAX ? QUIC_RX_MAX : len, now);
            (void)quic_drain(now, NULL, 0);
            continue;
        }
        if (len > 1100) len = 1100;
        switch (code & 7) {
        case 1:
            if (!c) {
                size = initial_with_token(packet, &r.server_id, r.token, r.token_len, pn[0]++, payload, len);
            } else {
                QuicKeys read, write;
                quic_initial_keys(&read, &write, &r.server_id);
                size = quic_encrypt(packet, QUIC_INITIAL, &r.server_id, &client_id, &read, pn[0]++, 0,
                                    payload, len, true);
            }
            break;
        case 2:
            if (c && c->handshake)
                size = quic_encrypt(packet, QUIC_HANDSHAKE, &r.server_id, &client_id, &c->read[QUIC_HANDSHAKE],
                                    pn[1]++, 0, payload, len, false);
            break;
        case 3:
        case 4:
            if (c && c->established) {
                bool next = (code & 7) == 4;
                size = quic_encrypt(packet, QUIC_APP, &r.server_id, &client_id,
                                    next ? &c->next_read : &c->read[QUIC_APP], pn[2]++,
                                    next ? c->read_phase ^ 1u : c->read_phase, payload, len, false);
            }
            break;
        case 5:
            if (c && c->handshake && !c->established && c->tls.phase == TLS_WAIT_FINISHED) {
                QuicWriter w = {frames, 0, sizeof frames};
                uint8_t finished[4 + SHA384_BYTES];
                finished_message(&c->tls, finished);
                put_varint(&w, 6); put_varint(&w, 0); put_varint(&w, sizeof finished);
                require(quic_bytes(&w, finished, sizeof finished), "Finished frame");
                size = quic_encrypt(packet, QUIC_HANDSHAKE, &r.server_id, &client_id, &c->read[QUIC_HANDSHAKE],
                                    pn[1]++, 0, frames, w.len, false);
            }
            break;
        case 6:
            for (unsigned level = 0; c && level < 3; ++level) {
                uint64_t sent = c->recovery.space[level].tx_next;
                bool keys = level == QUIC_INITIAL ? c->initial : level == QUIC_HANDSHAKE ? c->handshake : c->established;
                if (!sent || !keys) continue;
                QuicWriter w = {frames, 0, sizeof frames};
                put_varint(&w, 2); put_varint(&w, sent - 1); put_varint(&w, 0);
                put_varint(&w, 0); put_varint(&w, sent - 1);
                QuicKeys read, write;
                const QuicKeys *k = &c->read[level];
                if (level == QUIC_INITIAL) { quic_initial_keys(&read, &write, &r.server_id); k = &read; }
                size = quic_encrypt(packet, (QuicLevel)level, &r.server_id, &client_id, k, pn[level]++,
                                    c->read_phase, frames, w.len, level == QUIC_INITIAL);
                if (size) quic_deliver(packet, size, now);
                size = 0;
            }
            break;
        default: break;
        }
        if (size) quic_deliver(packet, size, now);
        (void)quic_drain(now, NULL, 0);
    }
    QuicConnection *c = quic_find(&r.server_id);
    return c && c->response;
}

static size_t quic_conn_seed(unsigned i, uint8_t *out, size_t cap)
{
    static uint8_t hello[4096], frames[1200];
    size_t h = client_hello(hello, sizeof hello, true), half = i ? 600 : 1000;
    Out o = {out, 0, cap};
    for (size_t at = 0; at < h;) {
        size_t take = h - at < half ? h - at : half;
        QuicWriter w = {frames, 0, sizeof frames};
        put_varint(&w, 6); put_varint(&w, at); put_varint(&w, take);
        require(quic_bytes(&w, hello + at, take), "seed CRYPTO frame");
        op(&o, 1, frames, w.len);
        at += take;
    }
    op(&o, 5, NULL, 0);
    QuicWriter w = {frames, 0, sizeof frames};
    static const uint8_t control[] = {0, 4, 0}, encoder = 2, decoder = 3;
    put_varint(&w, 0x0a); put_varint(&w, 2); put_varint(&w, sizeof control);
    quic_bytes(&w, control, sizeof control);
    put_varint(&w, 0x0a); put_varint(&w, 6); put_varint(&w, 1); quic_bytes(&w, &encoder, 1);
    put_varint(&w, 0x0a); put_varint(&w, 10); put_varint(&w, 1); quic_bytes(&w, &decoder, 1);
    put_varint(&w, 0x0b); put_varint(&w, 0); put_varint(&w, sizeof h3_headers);
    quic_bytes(&w, h3_headers, sizeof h3_headers);
    op(&o, i ? 4 : 3, frames, w.len);
    op(&o, 6 | 8, NULL, 0);
    if (i) {
        static const uint8_t ping_close[] = {1, 0x1c, 0, 0, 0};
        op(&o, 3 | 16, ping_close, sizeof ping_close);
    }
    return o.n;
}

static bool quic_packet_run(const uint8_t *p, size_t n)
{
    QuicHeader head;
    if (quic_header(p, n, &head))
        require(head.packet_len && head.packet_len <= n && head.pn_at <= head.packet_len, "QUIC header bounds");
    TlsSpan span = {p, n};
    uint64_t value;
    while (quic_varint(&span, &value)) require(span.n < n, "QUIC varint progress");
    require(quic_server_init(server, &config, scratch, PORT), "initialize QUIC fuzz server");
    quic_deliver(p, n, T0);
    bool retried = server->retry_len != 0;
    (void)quic_drain(T0, NULL, 0);
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) retried |= server->slot[i].active;
    return retried;
}

static size_t quic_packet_seed(unsigned i, uint8_t *out, size_t cap)
{
    require(cap >= QUIC_MTU, "seed fits");
    if (i == 0) {
        QuicKeys read, write;
        static const uint8_t ping = 1;
        quic_initial_keys(&read, &write, &original_id);
        return quic_encrypt(out, QUIC_INITIAL, &original_id, &client_id, &read, 0, 0, &ping, 1, true);
    }
    /* A raw datagram that survives Retry validation because server randomness is fixed. */
    static Retry r;
    require(quic_server_init(server, &config, scratch, PORT) && retry_dance(&r, T0), "seed Retry");
    static uint8_t hello[4096], frames[1200];
    size_t h = client_hello(hello, sizeof hello, true);
    QuicWriter w = {frames, 0, sizeof frames};
    put_varint(&w, 6); put_varint(&w, 0); put_varint(&w, 1000);
    quic_bytes(&w, hello, h < 1000 ? h : 1000);
    return initial_with_token(out, &r.server_id, r.token, r.token_len, 0, frames, w.len);
}

/* A connection injected at one level so authenticated frames are cheap to reach. */
static bool quic_frames_run(const uint8_t *data, size_t n)
{
    if (!n) return false;
    QuicLevel level = (QuicLevel)(data[0] % 3);
    ++data; --n;
    if (n > 1100) n = 1100;
    require(quic_server_init(server, &config, scratch, PORT), "initialize QUIC fuzz server");
    QuicConnection *c = &server->slot[0];
    crypto_wipe(c, sizeof *c);
    c->active = c->initial = c->handshake = true;
    c->established = level == QUIC_APP;
    c->peer = client_peer;
    c->deadline = UINT64_C(10000000000);
    quic_id_copy(&c->server, (TlsSpan){original_id.bytes, original_id.len});
    quic_id_copy(&c->client, (TlsSpan){client_id.bytes, client_id.len});
    quic_recovery_init(&c->recovery);
    tls_handshake_init(&c->tls);
    c->info = info;
    c->peer_data = 1 << 20; c->peer_bidi = c->peer_uni = 65536; c->peer_uni_count = 3;
    uint8_t secret[48];
    for (size_t i = 0; i < sizeof secret; ++i) secret[i] = (uint8_t)(0x40 + i);
    /* Every level marked active needs keys, as in the server: replies may go to any of them. */
    quic_initial_keys(&c->read[QUIC_INITIAL], &c->write[QUIC_INITIAL], &c->server);
    for (unsigned l = QUIC_HANDSHAKE; l <= QUIC_APP; ++l) {
        quic_traffic_keys(&c->read[l], secret);
        quic_traffic_keys(&c->write[l], secret);
    }
    quic_update_key(&c->next_read, &c->read[QUIC_APP]);
    uint8_t *packet = quic_out();
    size_t wire = quic_encrypt(packet, level, &c->server, &c->client, &c->read[level], 0, 0,
                               data, n, level == QUIC_INITIAL);
    if (!wire) return false;
    quic_deliver(packet, wire, T0);
    require(c->recovery.space[level].received != 0, "authenticated frames reached recovery");
    bool clean = !c->close_code && !c->closed;
    for (unsigned i = 0; i < 4; ++i) (void)quic_drain(T0 + (uint64_t)i * 10000000, NULL, 0);
    return clean;
}

static size_t quic_frames_seed(unsigned i, uint8_t *out, size_t cap)
{
    static const uint8_t seeds[][32] = {
        {0, 1},
        {0, 6, 0, 4, 1, 0, 0, 0},
        {2, 0x0f, 0, 0, 4, 1, 0, 0, 0},
        {2, 0x0a, 2, 3, 0, 4, 0, 0x0a, 6, 1, 2, 0x0a, 10, 1, 3},
        {2, 0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x44, 0},
        {1, 2, 0, 0, 0, 0},
        {2, 0x18, 1, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
    };
    static const size_t sizes[] = {2, 8, 9, 15, 13, 6, 29};
    Out o = {out, 0, cap};
    put(&o, seeds[i], sizes[i]);
    return o.n;
}

/* data[0]&1 selects ACK (0x02) or ACK_ECN (0x03); the rest is the frame body. */
static bool quic_ack_run(const uint8_t *p, size_t n)
{
    if (!n) return false;
    bool ecn = p[0] & 1;
    ++p; --n;
    static QuicRecovery recovery;
    quic_recovery_init(&recovery);
    static const uint8_t ping = 1;
    unsigned sent = 1 + (unsigned)fuzz_choose(8);
    for (unsigned i = 0; i < sent; ++i) {
        QuicTx *tx = NULL;
        require(quic_queue(&recovery, QUIC_APP, &ping, 1), "queue ACK fixture");
        for (size_t s = 0; s < QUIC_TX_SLOTS; ++s)
            if (recovery.tx[s].state == Q_PENDING) { tx = &recovery.tx[s]; break; }
        require(tx && quic_note_sent(&recovery, QUIC_APP, i, (uint64_t)T0 + i * 1000000, 1200, tx),
                "seed ACK recovery");
    }
    recovery.space[QUIC_APP].tx_next = sent;
    TlsSpan span = {p, n};
    bool ok = quic_read_ack(&recovery, QUIC_APP, (uint64_t)T0 + 50000000, &span, ecn);
    require(recovery.in_flight <= (size_t)sent * 1200, "in-flight accounting bound");
    quic_recovery_tick(&recovery, quic_recovery_deadline(&recovery));
    return ok;
}

static size_t quic_ack_seed(unsigned i, uint8_t *out, size_t cap)
{
    static const uint8_t seeds[][12] = {{0, 0, 0, 0, 0}, {0, 3, 0, 1, 0, 1, 0}, {1, 7, 0x40, 0x10, 0, 7, 0, 0, 0}};
    static const size_t sizes[] = {5, 7, 9};
    Out o = {out, 0, cap};
    put(&o, seeds[i], sizes[i]);
    return o.n;
}

/* ---------- Primitive crypto properties ---------- */

static bool symmetric_run(const uint8_t *p, size_t n)
{
    size_t split = fuzz_choose(n + 1);
    uint8_t first[256], second[256];
    Sha384 hash;
    sha384(p, n, first);
    sha384_init(&hash);
    sha384_update(&hash, p, split); sha384_update(&hash, p + split, n - split);
    sha384_final(&hash, second);
    equal(first, second, 48, "SHA-384 chunk equivalence");
    sha3_256(p, n, first);
    Keccak sponge;
    keccak_init(&sponge, SHAKE256_RATE);
    keccak_absorb(&sponge, p, split); keccak_absorb(&sponge, p + split, n - split);
    keccak_pad(&sponge, 6); keccak_squeeze(&sponge, second, 32);
    equal(first, second, 32, "SHA3-256 chunk equivalence");
    sha3_512(p, n, first);
    keccak_init(&sponge, 72); keccak_absorb(&sponge, p, n);
    keccak_pad(&sponge, 6); keccak_squeeze(&sponge, second, 64);
    equal(first, second, 64, "SHA3-512 streaming equivalence");
    size_t squeeze = fuzz_choose(sizeof first + 1), rate = fuzz_next() & 1 ? SHAKE128_RATE : SHAKE256_RATE;
    if (rate == SHAKE128_RATE) shake128(p, n, first, squeeze);
    else shake256(p, n, first, squeeze);
    keccak_init(&sponge, rate); keccak_absorb(&sponge, p, split);
    keccak_absorb(&sponge, p + split, n - split); keccak_pad(&sponge, 0x1f);
    size_t part = fuzz_choose(squeeze + 1);
    keccak_squeeze(&sponge, second, part); keccak_squeeze(&sponge, second + part, squeeze - part);
    equal(first, second, squeeze, "SHAKE absorb/squeeze chunk equivalence");
    uint8_t key[48], aad[32], tag[16], prk[48];
    sha384(p, n, key);
    for (size_t i = 0; i < sizeof aad; ++i) aad[i] = (uint8_t)(key[i] ^ 0x5c);
    hkdf_sha384_extract(aad, sizeof aad, p, n, prk);
    hmac_sha384(aad, sizeof aad, p, n, first);
    equal(first, prk, 48, "HKDF extract agrees with HMAC");
    require(hkdf_sha384_expand(first, sizeof first, prk, aad, sizeof aad) &&
            hkdf_sha384_expand(second, squeeze, prk, aad, sizeof aad), "HKDF expand");
    equal(first, second, squeeze, "HKDF output prefix");
    if (n > sizeof temporary) n = sizeof temporary;
    uint8_t *out = guard_prepare(&out_guard, n);
    bool initial = fuzz_next() & 1;
    const uint8_t *iv = key + 32;
    require(initial ? quic_initial_seal(out, tag, key, iv, aad, sizeof aad, p, n)
                    : aes256_gcm_seal(out, tag, key, iv, aad, sizeof aad, p, n), "AES-GCM seal");
    crypto_copy(temporary, out, n);
    uint8_t forged[16];
    crypto_copy(forged, tag, sizeof tag);
    forged[fuzz_choose(sizeof forged)] ^= (uint8_t)(1u << fuzz_choose(8));
    require(!(initial ? quic_initial_open(out, forged, key, iv, aad, sizeof aad, temporary, n)
                      : aes256_gcm_open(out, forged, key, iv, aad, sizeof aad, temporary, n)),
            "AES-GCM rejects forged tag");
    equal(out, temporary, n, "AES-GCM failure leaves output untouched");
    require(initial ? quic_initial_open(out, tag, key, iv, aad, sizeof aad, out, n)
                    : aes256_gcm_open(out, tag, key, iv, aad, sizeof aad, out, n), "AES-GCM in-place round trip");
    equal(out, p, n, "AES-GCM plaintext");
    guard_check(&out_guard);
    return true;
}

static size_t symmetric_seed(unsigned i, uint8_t *out, size_t cap)
{
    Out o = {out, 0, cap};
    put(&o, message, i ? sizeof message - 1 : 0);
    return o.n;
}

/* data[0]&1 selects: 0 = encapsulation key, 1 = ciphertext for the fixture key. */
static bool mlkem_run(const uint8_t *p, size_t n)
{
    if (!n) return false;
    bool decaps = p[0] & 1;
    ++p; --n;
    uint8_t ct[MLKEM1024_CT_BYTES], first[32], second[32];
    if (!decaps) {
        bool valid = mlkem1024_check_ek(p, n);
        require(mlkem1024_encaps(&scratch->kem, ct, first, p, n, config.random) == valid,
                "ML-KEM key validation agrees with encapsulation");
        if (valid && n == sizeof ek && same(p, ek, n)) {
            require(mlkem1024_decaps(&scratch->kem, second, dk, sizeof dk, ct, sizeof ct), "ML-KEM decaps");
            equal(first, second, sizeof first, "ML-KEM agreement");
        }
        (void)mlkem768_check_ek(p, n);
        (void)mlkem768_encaps(&scratch->kem, ct, first, p, n, config.random);
        return valid;
    }
    bool ok = mlkem1024_decaps(&scratch->kem, first, dk, sizeof dk, p, n);
    require(ok == (n == MLKEM1024_CT_BYTES), "ML-KEM decaps accepts exactly sized ciphertexts");
    if (!ok) return false;
    require(mlkem1024_decaps(&scratch->kem, second, dk, sizeof dk, p, n), "ML-KEM decaps repeat");
    equal(first, second, sizeof first, "ML-KEM decapsulation is deterministic");
    bool fixture = same(p, kem_ct, n);
    require(fixture == same(first, kem_secret, sizeof first), "ML-KEM implicit rejection changes the secret");
    return fixture;
}

static size_t mlkem_seed(unsigned i, uint8_t *out, size_t cap)
{
    Out o = {out, 0, cap};
    put8(&o, (uint8_t)i);
    if (i) put(&o, kem_ct, sizeof kem_ct);
    else put(&o, ek, sizeof ek);
    return o.n;
}

/* data[0]&1 selects: 0 = signature over the fixture message, 1 = public key for the fixture signature. */
static bool mldsa_run(const uint8_t *p, size_t n)
{
    if (!n) return false;
    bool key = p[0] & 1;
    ++p; --n;
    bool ok = key ? mldsa87_verify(&scratch->dsa, p, n, message, sizeof message - 1, NULL, 0, signature, sizeof signature)
                  : mldsa87_verify(&scratch->dsa, pk, sizeof pk, message, sizeof message - 1, NULL, 0, p, n);
    const uint8_t *fixture = key ? pk : signature;
    size_t size = key ? sizeof pk : sizeof signature;
    require(ok == (n == size && same(p, fixture, n)), "ML-DSA accepts only the fixture encoding");
    return ok;
}

static size_t mldsa_seed(unsigned i, uint8_t *out, size_t cap)
{
    Out o = {out, 0, cap};
    put8(&o, (uint8_t)i);
    if (i) put(&o, pk, sizeof pk);
    else put(&o, signature, sizeof signature);
    return o.n;
}

static bool curves_run(const uint8_t *p, size_t n)
{
    uint8_t input[128] = {0}, a[32], b[32], ap[32], bp[32], first[32], second[32], base[32] = {9};
    crypto_copy(input, p, n < sizeof input ? n : sizeof input);
    crypto_copy(a, input, 32);
    crypto_copy(b, input + 32, 32);
    require(x25519(ap, a, base) && x25519(bp, b, base) && x25519(first, a, bp) && x25519(second, b, ap),
            "X25519 agreement");
    equal(first, second, sizeof first, "X25519 commutativity");
    (void)x25519(first, a, input + 64);
    uint8_t point[P384_POINT_BYTES], again[P384_POINT_BYTES], sig[P384_SIG_MAX];
    bool valid = p384_public(point, input + 64);
    if (valid) {
        require(p384_public(again, input + 64), "P-384 public is deterministic");
        equal(point, again, sizeof point, "P-384 public repeat");
        size_t s = p384_sign(sig, input + 64, input, 64, config.random);
        require(s && s <= sizeof sig && sig[0] == 0x30, "P-384 signs with a valid scalar");
    }
    return true;
}

static size_t curves_seed(unsigned i, uint8_t *out, size_t cap)
{
    Out o = {out, 0, cap};
    uint8_t bytes[112];
    for (size_t k = 0; k < sizeof bytes; ++k) bytes[k] = (uint8_t)(k * 37 + i);
    bytes[64] = 0x7f;
    put(&o, bytes, sizeof bytes);
    return o.n;
}

const FuzzTarget fuzz_targets[] = {
    {"http1", HTTP_HEADER_LIMIT + 512, http1_run, http1_seed, 3},
    {"h3-request", 4096, h3_request_run, h3_request_seed, 2},
    {"h3-control", 1024, h3_control_run, h3_control_seed, 2},
    {"tls-hello", TLS_HANDSHAKE_MAX + 64, tls_hello_run, tls_hello_seed, 2},
    {"tls-cert", TLS_CERT_MAX + 64, tls_cert_run, tls_cert_seed, 1},
    {"tls-tcp", FUZZ_INPUT_MAX, tls_tcp_run, tls_tcp_seed, 2},
    {"quic-packet", QUIC_RX_MAX, quic_packet_run, quic_packet_seed, 2},
    {"quic-conn", 16384, quic_conn_run, quic_conn_seed, 2},
    {"quic-frames", 1101, quic_frames_run, quic_frames_seed, 7},
    {"quic-ack", 513, quic_ack_run, quic_ack_seed, 3},
    {"symmetric", 4096, symmetric_run, symmetric_seed, 2},
    {"mlkem", MLKEM1024_EK_BYTES + 2, mlkem_run, mlkem_seed, 2},
    {"mldsa", MLDSA87_SIG_BYTES + 2, mldsa_run, mldsa_seed, 2},
    {"curves", 128, curves_run, curves_seed, 2},
};
const size_t fuzz_target_count = sizeof fuzz_targets / sizeof fuzz_targets[0];
