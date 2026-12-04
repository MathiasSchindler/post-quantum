#include "quic.h"
#include "h3.h"
#include "http.h"
#include "crypto/internal.h"

enum {
    TOKEN_BODY = 37, TOKEN_SIZE = TOKEN_BODY + 32, CRYPTO_CHUNK = 960,
    IDLE_MS = 10000, HANDSHAKE_MS = 5000, DRAIN_MS = 1000, PACKET_LIMIT = 1u << 22
};

static uint64_t after(uint64_t now, unsigned ms) { return now + (uint64_t)ms * 1000000; }

bool quic_server_init(QuicServer *s, const TlsConfig *tls, TlsScratch *scratch, uint16_t port)
{
    s->tls = tls;
    s->scratch = scratch;
    s->port = port;
    s->retry_len = s->cursor = 0;
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) s->slot[i].active = false;
    return tls->random.fill && tls->random.fill(tls->random.context, s->retry_secret, sizeof s->retry_secret);
}

static bool same_endpoint(Endpoint a, Endpoint b)
{
    return a.port == b.port && crypto_equal_mask(a.address, b.address, 4) == 255;
}

static void token_mac(const QuicServer *s, const Endpoint *peer, const uint8_t *body, uint8_t tag[48])
{
    uint8_t input[TOKEN_BODY + 6];
    crypto_copy(input, body, TOKEN_BODY);
    crypto_copy(input + TOKEN_BODY, peer->address, 4);
    tls_put16(input + TOKEN_BODY + 4, peer->port);
    hmac_sha384(s->retry_secret, sizeof s->retry_secret, input, sizeof input, tag);
}

static bool retry(QuicServer *s, const QuicHeader *header, Endpoint peer, uint64_t now)
{
    if (s->retry_len || header->dcid.n < 8) return true;
    uint8_t token[TOKEN_SIZE], tag[48];
    QuicId id, client, original;
    id.len = QUIC_CID;
    if (!s->tls->random.fill(s->tls->random.context, id.bytes, id.len)) return false;
    quic_id_copy(&original, header->dcid);
    quic_id_copy(&client, header->scid);
    crypto_zero(token, TOKEN_BODY);
    token[0] = (uint8_t)original.len;
    crypto_copy(token + 1, original.bytes, original.len);
    crypto_copy(token + 21, id.bytes, QUIC_CID);
    store_be64(token + 29, now);
    token_mac(s, &peer, token, tag);
    crypto_copy(token + TOKEN_BODY, tag, TOKEN_SIZE - TOKEN_BODY);
    crypto_wipe(tag, sizeof tag);
    s->retry_len = quic_retry_packet(s->retry, &original, &client, &id, token, sizeof token);
    s->retry_peer = peer;
    return s->retry_len != 0;
}

static bool valid_token(const QuicServer *s, const QuicHeader *head, Endpoint peer,
                        uint64_t now, QuicId *original)
{
    const uint8_t *token = head->token.p;
    if (head->token.n != TOKEN_SIZE || head->dcid.n != QUIC_CID ||
        token[0] < 8 || token[0] > 20 || crypto_equal_mask(token + 21, head->dcid.p, QUIC_CID) != 255)
        return false;
    uint64_t issued = load_be64(token + 29);
    if (issued > now || now > after(issued, HANDSHAKE_MS)) return false;
    uint8_t tag[48];
    token_mac(s, &peer, token, tag);
    bool valid = crypto_equal_mask(tag, token + TOKEN_BODY, TOKEN_SIZE - TOKEN_BODY) == 255;
    crypto_wipe(tag, sizeof tag);
    if (valid) quic_id_copy(original, (TlsSpan){token + 1, token[0]});
    return valid;
}

static bool parameter(QuicWriter *out, uint64_t id, const void *value, size_t size)
{
    return quic_put(out, id) && quic_put(out, size) && quic_bytes(out, value, size);
}

static bool param_number(QuicWriter *out, uint64_t id, uint64_t value)
{
    uint8_t bytes[8];
    QuicWriter tmp = {bytes, 0, sizeof bytes};
    return quic_put(&tmp, value) && parameter(out, id, bytes, tmp.len);
}

static uint8_t peer_params(void *context, const uint8_t *bytes, size_t length)
{
    QuicConnection *c = context;
    TlsSpan input = {bytes, length};
    uint64_t seen[64];
    size_t n = 0;
    bool have_cid = false;
    while (input.n) {
        uint64_t id, len, v;
        TlsSpan value;
        if (!quic_varint(&input, &id) || !quic_varint(&input, &len) ||
            !quic_slice(&input, len, &value) || n == sizeof seen / sizeof seen[0]) return TLS_ILLEGAL_PARAMETER;
        for (size_t i = 0; i < n; ++i) if (seen[i] == id) return TLS_ILLEGAL_PARAMETER;
        seen[n++] = id;
        if (id == 15) {
            if (!quic_id_equal(&c->client, value)) return TLS_ILLEGAL_PARAMETER;
            have_cid = true;
        } else if (id == 0 || id == 2 || id == 13 || id == 16) {
            return TLS_ILLEGAL_PARAMETER;
        } else if (id == 12) {
            if (value.n) return TLS_ILLEGAL_PARAMETER;
        } else if ((id >= 1 && id <= 11) || id == 14) {
            if (!quic_varint(&value, &v) || value.n) return TLS_ILLEGAL_PARAMETER;
            if ((id == 3 && (v < 1200 || v > 65527)) || (id == 10 && v > 20) ||
                (id == 11 && v >= 16384) || (id == 14 && v < 2) ||
                ((id == 8 || id == 9) && v > (UINT64_C(1) << 60))) return TLS_ILLEGAL_PARAMETER;
            if (id == 4) c->peer_data = v;
            if (id == 5) c->peer_bidi = v;
            if (id == 7) c->peer_uni = v;
            if (id == 9) c->peer_uni_count = v;
            if (id == 10) c->recovery.ack_delay_exponent = (unsigned)v;
            if (id == 11) c->recovery.max_ack_delay = v * 1000000;
        }
    }
    return have_cid ? TLS_OK : TLS_MISSING_EXTENSION;
}

static bool append(uint8_t *out, uint8_t *present, size_t cap, size_t *count, uint64_t offset, TlsSpan data)
{
    if (offset > cap || data.n > cap - (size_t)offset) return false;
    for (size_t i = 0; i < data.n; ++i) {
        size_t at = (size_t)offset + i;
        uint8_t bit = (uint8_t)(1u << (at % 8));
        if (present[at/8] & bit) {
            if (out[at] != data.p[i]) return false;
        } else {
            out[at] = data.p[i];
            present[at/8] |= bit;
        }
    }
    while (*count < cap && (present[*count/8] & (1u << (*count%8)))) ++*count;
    return true;
}

static bool queue_crypto(QuicConnection *c, QuicLevel level, const uint8_t *bytes, size_t size)
{
    for (size_t off = 0; off < size;) {
        size_t n = size - off;
        if (n > CRYPTO_CHUNK) n = CRYPTO_CHUNK;
        uint8_t frame[QUIC_FRAMES];
        QuicWriter w = {frame, 0, sizeof frame};
        if (!quic_put(&w, 6) || !quic_put(&w, off) || !quic_put(&w, n) ||
            !quic_bytes(&w, bytes + off, n) || !quic_queue(&c->recovery, level, frame, w.len)) return false;
        off += n;
    }
    return true;
}

static bool queue_stream(QuicConnection *c, uint64_t id, bool fin, const uint8_t *bytes, size_t size)
{
    uint8_t frame[QUIC_FRAMES];
    QuicWriter w = {frame, 0, sizeof frame};
    return quic_put(&w, fin ? 11 : 10) && quic_put(&w, id) && quic_put(&w, size) &&
           quic_bytes(&w, bytes, size) && quic_queue(&c->recovery, QUIC_APP, frame, w.len);
}

static void discard(QuicConnection *c, QuicLevel level)
{
    quic_discard(&c->recovery, level);
    crypto_wipe(&c->read[level], sizeof c->read[level]);
    crypto_wipe(&c->write[level], sizeof c->write[level]);
    if (level == QUIC_INITIAL) c->initial = false;
    if (level == QUIC_HANDSHAKE) c->handshake = false;
}

static void advance_write_keys(QuicConnection *c)
{
    QuicKeys next;
    quic_update_key(&next, &c->write[QUIC_APP]);
    crypto_copy((uint8_t *)&c->write[QUIC_APP], (const uint8_t *)&next, sizeof next);
    crypto_wipe(&next, sizeof next);
    c->write_phase ^= 1;
    c->write_start = c->recovery.space[QUIC_APP].tx_next;
}

static uint64_t crypto_frames(QuicServer *s, QuicConnection *c, QuicLevel level, uint64_t off, TlsSpan data)
{
    if (level == QUIC_APP) return 0x0a;
    uint8_t *buffer = level == QUIC_INITIAL ? c->hello : c->finished;
    uint8_t *present = level == QUIC_INITIAL ? c->hello_present : c->finished_present;
    size_t cap = level == QUIC_INITIAL ? sizeof c->hello : sizeof c->finished;
    size_t *count = &c->crypto_count[level];
    if (!append(buffer, present, cap, count, off, data)) return 0x0d;
    size_t end = (size_t)off + data.n;
    if (end > c->crypto_end[level]) c->crypto_end[level] = end;
    if (*count < 4) return 0;
    size_t message = 4 + tls_u24(buffer + 1);
    if (message > cap || c->crypto_end[level] > message) return 0x100 + TLS_DECODE_ERROR;
    if (*count != message) return 0;
    if (level == QUIC_INITIAL) {
        if (c->handshake) return 0;
        uint8_t bytes[128];
        QuicWriter w = {bytes, 0, sizeof bytes};
        if (!parameter(&w, 0, c->original.bytes, c->original.len) ||
            !param_number(&w, 1, IDLE_MS) || !param_number(&w, 3, QUIC_MTU) ||
            !param_number(&w, 4, QUIC_REQUEST_BYTES + QUIC_UNI * QUIC_UNI_BYTES) ||
            !param_number(&w, 6, QUIC_REQUEST_BYTES) || !param_number(&w, 7, QUIC_UNI_BYTES) ||
            !param_number(&w, 8, 1) || !param_number(&w, 9, QUIC_UNI) ||
            !parameter(&w, 12, NULL, 0) || !param_number(&w, 14, 2) ||
            !parameter(&w, 15, c->server.bytes, c->server.len) ||
            !parameter(&w, 16, c->server.bytes, c->server.len)) return 1;
        TlsQuic q = {peer_params, c, bytes, w.len};
        uint8_t status = tls_quic_client_hello(&c->tls, s->tls, s->scratch, buffer, message, &s->flight, &q);
        if (status) return 0x100u + status;
        c->info = s->flight.info;
        quic_traffic_keys(&c->read[QUIC_HANDSHAKE], c->tls.client_handshake);
        quic_traffic_keys(&c->write[QUIC_HANDSHAKE], c->tls.server_handshake);
        c->handshake = true;
        if (!queue_crypto(c, QUIC_INITIAL, s->flight.bytes, s->flight.hello_len) ||
            !queue_crypto(c, QUIC_HANDSHAKE, s->flight.bytes + s->flight.hello_len,
                          s->flight.len - s->flight.hello_len)) return 1;
    } else {
        uint8_t status = tls_client_finished(&c->tls, buffer, message);
        if (status) return 0x100u + status;
        quic_traffic_keys(&c->read[QUIC_APP], c->tls.client_application);
        quic_update_key(&c->next_read, &c->read[QUIC_APP]);
        quic_traffic_keys(&c->write[QUIC_APP], c->tls.server_application);
        tls_handshake_wipe(&c->tls);
        c->established = true;
        static const uint8_t done = 0x1e, control[] = {0, 4, 0}, encoder = 2, decoder = 3;
        if (!quic_queue(&c->recovery, QUIC_APP, &done, 1)) return 1;
        if (c->peer_uni_count < 3 || c->peer_uni < 3 || c->peer_data < 5) return 0x0a;
        if (!queue_stream(c, 3, false, control, sizeof control) ||
            !queue_stream(c, 7, false, &encoder, 1) || !queue_stream(c, 11, false, &decoder, 1)) return 1;
    }
    return 0;
}

static uint64_t stream_data(QuicConnection *c, uint64_t id, uint64_t off, TlsSpan span, bool fin)
{
    if (id == 0) {
        if (off > QUIC_REQUEST_BYTES || span.n > QUIC_REQUEST_BYTES - (size_t)off) return 3;
        size_t end = (size_t)off + span.n;
        if ((c->request_fin && (end > c->request_final || (fin && end != c->request_final))) ||
            (fin && end < c->request_end)) return 6;
        if (fin) { c->request_final = end; c->request_fin = true; }
        if (end > c->request_end) c->request_end = end;
        if (!append(c->request, c->request_present, sizeof c->request, &c->request_count, off, span)) return 0x0a;
        return 0;
    }
    if (id % 4 != 2 || id / 4 >= QUIC_UNI) return 4;
    QuicUni *u = &c->uni[id/4];
    if (off > QUIC_UNI_BYTES || span.n > QUIC_UNI_BYTES - (size_t)off) return 3;
    size_t end = (size_t)off + span.n;
    if ((u->fin && (end > u->final || (fin && end != u->final))) || (fin && end < u->end)) return 6;
    if (fin) { u->final = end; u->fin = true; }
    if (end > u->end) u->end = end;
    return append(u->bytes, u->present, sizeof u->bytes, &u->contiguous, off, span) ? 0 : 0x0a;
}

static uint64_t http3(QuicServer *s, QuicConnection *c)
{
    bool settings = false;
    unsigned critical = 0;
    for (size_t i = 0; i < QUIC_UNI; ++i) {
        QuicUni *u = &c->uni[i];
        TlsSpan data = {u->bytes, u->contiguous};
        uint64_t type;
        if (!quic_varint(&data, &type) || type > 3) continue;
        if (type == 1) return 0x103;
        unsigned bit = 1u << (unsigned)type;
        if (critical & bit) return 0x103;
        critical |= bit;
        if (u->fin) return 0x104;
        if (type == 0 && !h3_control(data, &settings)) return 0x109;
        if (type == 2) {
            for (size_t n = 0; n < data.n; ++n) if (data.p[n] != 0x20) return 0x201;
        }
        if (type == 3 && data.n) return 0x202;
    }
    if (settings && c->request_fin && c->request_count == c->request_final && !c->response) {
        uint8_t bytes[HTTP_RESPONSE_MAX];
        if (!h3_request((TlsSpan){c->request, c->request_count}, s->port,
                        s->tls->profile == TLS_PROFILE_BROWSER)) return 0x10e;
        size_t n = h3_response(bytes, sizeof bytes, &c->info);
        if (!n || n > c->peer_bidi || n + 5 > c->peer_data) return 0x107;
        if (!queue_stream(c, 0, true, bytes, n)) return 0x102;
        c->response = true;
    }
    return 0;
}

static uint64_t frames(QuicServer *s, QuicConnection *c, QuicLevel level, uint64_t now,
                       TlsSpan input, bool *elicits)
{
    while (input.n) {
        uint64_t type, a, b, n, error;
        TlsSpan body;
        if (!quic_varint(&input, &type)) return 7;
        if (type == 0) continue;
        if (type == 2 || type == 3) {
            if (!quic_read_ack(&c->recovery, level, now, &input, type == 3)) return 7;
            continue;
        }
        if (type == 0x1c || (type == 0x1d && level == QUIC_APP)) {
            if (!quic_varint(&input, &a) || (type == 0x1c && !quic_varint(&input, &b)) ||
                !quic_varint(&input, &n) || !quic_slice(&input, n, NULL)) return 7;
            c->closed = true;
            c->deadline = after(now, DRAIN_MS);
            return 0;
        }
        *elicits = true;
        if (type == 1) continue;
        if (type == 6) {
            if (!quic_varint(&input, &a) || !quic_varint(&input, &n) || !quic_slice(&input, n, &body)) return 7;
            error = crypto_frames(s, c, level, a, body);
            if (error) return error;
            continue;
        }
        if (level != QUIC_APP) return 0x0a;
        if (type >= 8 && type <= 15) {
            a = b = 0; n = 0;
            if (!quic_varint(&input, &a) || ((type & 4) && !quic_varint(&input, &b))) return 7;
            if (type & 2) { if (!quic_varint(&input, &n)) return 7; }
            else n = input.n;
            if (!quic_slice(&input, n, &body)) return 7;
            error = stream_data(c, a, b, body, (type & 1) != 0);
            if (error) return error;
        } else if (type >= 0x10 && type <= 0x17) {
            if (!quic_varint(&input, &a) ||
                ((type == 0x11 || type == 0x15) && !quic_varint(&input, &b))) return 7;
            if (type == 0x10 && a > c->peer_data) c->peer_data = a;
            if (type == 0x11 && a == 0 && b > c->peer_bidi) c->peer_bidi = b;
            if (type == 0x13 && a > c->peer_uni_count) c->peer_uni_count = a;
        } else if (type == 0x18) {
            if (!quic_varint(&input, &a) || !quic_varint(&input, &b) || b > a || !input.n ||
                !input.p[0] || input.p[0] > 20 || !tls_take(&input, (size_t)input.p[0] + 17, NULL)) return 7;
        } else if (type == 0x1a || type == 0x1b) {
            if (!tls_take(&input, 8, &body)) return 7;
            if (type == 0x1a) {
                uint8_t packet[9] = {0x1b};
                crypto_copy(packet + 1, body.p, body.n);
                if (!quic_queue(&c->recovery, QUIC_APP, packet, sizeof packet)) return 1;
            }
        } else if (type == 4 || type == 5) {
            if (!quic_varint(&input, &a) || !quic_varint(&input, &b) ||
                (type == 4 && !quic_varint(&input, &n))) return 7;
            c->application_error = true;
            return 0x10c;   /* This lab endpoint supports one request; cancel ends the connection. */
        } else {
            return (type == 0x19 || type == 0x1e || type == 7) ? 0x0a : 7;
        }
    }
    return 0;
}

static QuicConnection *lookup(QuicServer *s, const QuicHeader *head, Endpoint peer)
{
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) {
        QuicConnection *c = &s->slot[i];
        if (c->active && same_endpoint(c->peer, peer) && quic_id_equal(&c->server, head->dcid)) return c;
    }
    return NULL;
}

static QuicConnection *create(QuicServer *s, const QuicHeader *head, Endpoint peer,
                              const QuicId *original, uint64_t now)
{
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) {
        QuicConnection *c = &s->slot[i];
        if (c->active) continue;
        crypto_wipe(c, sizeof *c);
        c->active = c->initial = true;
        c->peer = peer;
        c->deadline = after(now, HANDSHAKE_MS);
        quic_id_copy(&c->original, (TlsSpan){original->bytes, original->len});
        quic_id_copy(&c->server, head->dcid);
        quic_id_copy(&c->client, head->scid);
        quic_initial_keys(&c->read[QUIC_INITIAL], &c->write[QUIC_INITIAL], &c->server);
        tls_handshake_init(&c->tls);
        quic_recovery_init(&c->recovery);
        return c;
    }
    return NULL;
}

static bool decrypt(QuicConnection *c, uint8_t *packet, const QuicHeader *h, uint64_t *pn, TlsSpan *data, uint64_t now)
{
    QuicKeys *key = &c->read[h->level];
    QuicSpace *space = &c->recovery.space[h->level];
    size_t aad;
    uint64_t expected = space->received ? space->largest + 1 : 0;
    if (!quic_unprotect(packet, h, key, expected, pn, &aad)) return false;
    unsigned phase = (packet[0] >> 2) & 1;
    if (h->level != QUIC_APP || phase == c->read_phase) {
        if (h->level == QUIC_APP && c->read_packets >= PACKET_LIMIT) return false;
        if (!quic_decrypt(packet, h, key, *pn, aad, data)) return false;
        if (h->level == QUIC_APP) ++c->read_packets;
        return true;
    }
    if (*pn < c->phase_start)
        return c->previous_valid && now < c->previous_until &&
               quic_decrypt(packet, h, &c->previous, *pn, aad, data);
    if (space->received && *pn <= space->largest) return false;
    bool okay = quic_decrypt(packet, h, &c->next_read, *pn, aad, data);
    if (okay) {
        crypto_copy((uint8_t *)&c->previous, (const uint8_t *)key, sizeof *key);
        crypto_copy((uint8_t *)key, (const uint8_t *)&c->next_read, sizeof c->next_read);
        quic_update_key(&c->next_read, key);
        c->previous_valid = true;
        c->previous_until = now + 3 * quic_recovery_pto(&c->recovery, QUIC_APP);
        c->read_phase = phase;
        c->phase_start = *pn;
        c->read_packets = 1;
        if (c->write_phase != phase) advance_write_keys(c);
    }
    return okay;
}

bool quic_receive(QuicServer *s, uint8_t *packet, size_t size, Endpoint peer, uint64_t now)
{
    for (size_t at = 0; at < size;) {
        uint8_t *p = packet + at;
        QuicHeader h;
        if (!quic_header(p, size - at, &h)) return true;
        at += h.packet_len;
        if (h.level == QUIC_INITIAL && size < QUIC_MTU) return true;
        QuicConnection *c = lookup(s, &h, peer);
        if (!c && h.level == QUIC_INITIAL) {
            if (!h.token.n) return retry(s, &h, peer, now);
            QuicId original;
            if (!valid_token(s, &h, peer, now, &original)) return true;
            c = create(s, &h, peer, &original, now);
        }
        if (!c || c->closed || now >= c->deadline ||
            (h.level == QUIC_INITIAL && !c->initial) ||
            (h.level == QUIC_HANDSHAKE && !c->handshake) ||
            (h.level == QUIC_APP && !c->established) ||
            (h.level != QUIC_APP && !quic_id_equal(&c->client, h.scid))) continue;
        uint64_t pn;
        TlsSpan input;
        if (!decrypt(c, p, &h, &pn, &input, now)) continue;
        bool duplicate = quic_seen(&c->recovery, h.level, pn);
        if (duplicate) continue;
        if (h.level == QUIC_HANDSHAKE && c->initial) discard(c, QUIC_INITIAL);
        bool elicits = false;
        uint64_t error = p[0] & (h.level == QUIC_APP ? 0x18 : 0x0c) ? 0x0a :
                         frames(s, c, h.level, now, input, &elicits);
        if (!error && c->established && !c->closed) {
            error = http3(s, c);
            if (error) c->application_error = true;
        }
        if (elicits) c->recovery.space[h.level].ack_pending = true;
        if (error) c->close_code = error;
        if (c->closed) c->close_code = 0;
        else if (c->established) {
            c->deadline = after(now, IDLE_MS);
            if (c->handshake) discard(c, QUIC_HANDSHAKE);
        }
    }
    return true;
}

static size_t emit(QuicConnection *c, uint8_t out[QUIC_MTU], uint64_t now)
{
    if (c->close_code) {
        QuicLevel level = c->established ? QUIC_APP : c->handshake ? QUIC_HANDSHAKE : QUIC_INITIAL;
        uint8_t bytes[32];
        QuicWriter w = {bytes, 0, sizeof bytes};
        bool app = c->established && c->application_error;
        if (!quic_put(&w, app ? 0x1d : 0x1c) || !quic_put(&w, c->close_code) ||
            (!app && !quic_put(&w, 0)) || !quic_put(&w, 0)) return 0;
        c->closed = true;
        c->deadline = after(now, DRAIN_MS);
        return quic_encrypt(out, level, &c->client, &c->server, &c->write[level],
                            c->recovery.space[level].tx_next++, c->write_phase, bytes, w.len, false);
    }
    QuicRecovery *r = &c->recovery;
    quic_recovery_tick(r, now);
    for (size_t level = 0; level <= QUIC_APP; ++level) {
        QuicSpace *space = &r->space[level];
        QuicTx *tx = NULL;
        bool probe = r->probe && r->probe_level == level;
        if ((now >= c->pace_until && r->in_flight + QUIC_MTU <= r->cwnd) || probe)
            for (size_t i = 0; i < QUIC_TX_SLOTS; ++i)
                if (r->tx[i].state == Q_PENDING && r->tx[i].level == level) { tx = &r->tx[i]; break; }
        if (!tx && !space->ack_pending && !probe) continue;
        uint8_t bytes[QUIC_FRAMES + 96];
        QuicWriter w = {bytes, 0, sizeof bytes};
        bool ack = space->ack_pending && quic_emit_ack(&w, space);
        if (tx && !quic_bytes(&w, tx->frames, tx->len)) tx = NULL;
        if (probe && !tx && !quic_put(&w, 1)) return 0;
        if (!w.len) continue;
        if (level != QUIC_APP && space->tx_next >= PACKET_LIMIT) {
            c->closed = true;
            c->deadline = after(now, DRAIN_MS);
            return 0;
        }
        if (level == QUIC_APP && space->tx_next - c->write_start >= PACKET_LIMIT - 1) {
            if (!space->has_ack || space->largest_acked < c->write_start) {
                c->closed = true;
                c->deadline = after(now, DRAIN_MS);
                return 0;
            }
            advance_write_keys(c);
        }
        uint64_t pn = space->tx_next;
        bool pad = (level == QUIC_INITIAL && (tx || probe)) ||
                   (level == QUIC_APP && tx && tx->len && tx->frames[0] == 0x1b);
        size_t n = quic_encrypt(out, (QuicLevel)level, &c->client, &c->server, &c->write[level],
                                pn, c->write_phase, bytes, w.len, pad);
        if (!n) { c->close_code = 1; return 0; }
        ++space->tx_next;
        if ((tx || probe) && !quic_note_sent(r, (QuicLevel)level, pn, now, n, tx)) {
            c->close_code = 1;
            return 0;
        }
        if (tx || probe) {
            uint64_t rtt = r->smoothed_rtt ? r->smoothed_rtt : UINT64_C(333000000);
            c->pace_until = now + rtt * n / r->cwnd;
        }
        if (ack) space->ack_pending = false;
        return n;
    }
    return 0;
}

size_t quic_send(QuicServer *s, uint8_t out[QUIC_MTU], Endpoint *peer, uint64_t now)
{
    if (s->retry_len) {
        size_t n = s->retry_len;
        s->retry_len = 0;
        crypto_copy(out, s->retry, n);
        *peer = s->retry_peer;
        return n;
    }
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) {
        size_t slot = (s->cursor + i) % QUIC_CONNECTIONS;
        QuicConnection *c = &s->slot[slot];
        if (!c->active) continue;
        if (now >= c->deadline) { crypto_wipe(c, sizeof *c); continue; }
        if (now >= c->pace_until) c->pace_until = 0;
        if (c->previous_valid && now >= c->previous_until) {
            crypto_wipe(&c->previous, sizeof c->previous);
            c->previous_valid = false;
        }
        if (c->closed) continue;
        size_t n = emit(c, out, now);
        if (!n && c->close_code && !c->closed) n = emit(c, out, now);
        if (n) {
            *peer = c->peer;
            s->cursor = (slot + 1) % QUIC_CONNECTIONS;
            return n;
        }
    }
    return 0;
}

uint64_t quic_deadline(const QuicServer *s)
{
    uint64_t earliest = 0;
    for (size_t i = 0; i < QUIC_CONNECTIONS; ++i) {
        const QuicConnection *c = &s->slot[i];
        if (!c->active) continue;
        uint64_t next = c->deadline;
        if (!c->closed && c->pace_until && c->pace_until < next) next = c->pace_until;
        if (c->previous_valid && c->previous_until < next) next = c->previous_until;
        uint64_t flight = c->closed ? 0 : quic_recovery_deadline(&c->recovery);
        if (flight && flight < next) next = flight;
        if (!earliest || next < earliest) earliest = next;
    }
    return earliest;
}
