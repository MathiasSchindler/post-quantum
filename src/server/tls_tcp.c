#include "tls_tcp.h"
#include "tls_wire.h"
#include "crypto/internal.h"

enum { FLIGHT_FRAGMENT = 1024 };

void tls_tcp_init(TlsTcp *tcp, const TlsConfig *config)
{
    crypto_wipe(tcp, sizeof *tcp);
    tls_handshake_init(&tcp->handshake);
    tcp->config = config;
}

void tls_tcp_wipe(TlsTcp *tcp)
{
    crypto_wipe(tcp, sizeof *tcp);
}

static bool queue(TlsTcp *tcp, bool encrypted, uint8_t type, const uint8_t *data, size_t length)
{
    if (tcp->out_len || tcp->write_closed) return false;
    tcp->out_len = encrypted ? tls_record_seal(&tcp->write_key, tcp->out, type, data, length)
                             : tls_record_clear(tcp->out, type, data, length);
    return tcp->out_len != 0;
}

static void fail(TlsTcp *tcp, uint8_t error)
{
    tcp->error = error;
    tcp->read_closed = true;
    tcp->flight.len = 0;
    uint8_t alert[2] = {2, error};
    (void)queue(tcp, tcp->encrypted, TLS_ALERT, alert, sizeof alert);
    tcp->write_closed = true;
    tls_handshake_wipe(&tcp->handshake);
    crypto_wipe(&tcp->read_key, sizeof tcp->read_key);
    crypto_wipe(&tcp->write_key, sizeof tcp->write_key);
    crypto_wipe(tcp->message, tcp->message_len);
    tcp->message_len = 0;
}

static bool pump_flight(TlsTcp *tcp)
{
    if (tcp->flight_at == tcp->flight.len) return true;
    if (!tcp->flight_at) {
        tcp->flight_at = tcp->flight.hello_len;
        return queue(tcp, false, TLS_HANDSHAKE, tcp->flight.bytes, tcp->flight.hello_len);
    }
    if (tcp->compatibility_ccs) {
        const uint8_t ccs = 1;
        tcp->compatibility_ccs = false;
        return queue(tcp, false, TLS_CHANGE_CIPHER_SPEC, &ccs, 1);
    }
    size_t length = tcp->flight.len - tcp->flight_at;
    if (length > FLIGHT_FRAGMENT) length = FLIGHT_FRAGMENT;
    if (!queue(tcp, true, TLS_HANDSHAKE, tcp->flight.bytes + tcp->flight_at, length)) return false;
    tcp->flight_at += length;
    return true;
}

const uint8_t *tls_tcp_output(const TlsTcp *tcp, size_t *length)
{
    *length = tcp->out_len - tcp->out_at;
    return tcp->out + tcp->out_at;
}

bool tls_tcp_sent(TlsTcp *tcp, size_t length)
{
    if (!length || length > tcp->out_len - tcp->out_at) return false;
    tcp->out_at += length;
    if (tcp->out_at != tcp->out_len) return true;
    tcp->out_len = tcp->out_at = 0;
    if (tcp->error || pump_flight(tcp)) return true;
    fail(tcp, TLS_INTERNAL_ERROR);
    return false;
}

const uint8_t *tls_tcp_application(const TlsTcp *tcp, size_t *length)
{
    *length = tcp->app_len;
    return tcp->in + TLS_HEADER;
}

void tls_tcp_application_consumed(TlsTcp *tcp)
{
    crypto_wipe(tcp->in + TLS_HEADER, tcp->app_len);
    tcp->app_len = 0;
}

bool tls_tcp_send(TlsTcp *tcp, const uint8_t *data, size_t length)
{
    if (!tcp->established || (!data && length) || tcp->write_key.sequence >= TLS_RECORD_LIMIT - 1)
        return false;
    return queue(tcp, true, TLS_APPLICATION, data, length);
}

bool tls_tcp_update(TlsTcp *tcp, bool request_peer)
{
    if (!tcp->established) return false;
    uint8_t update[5];
    tls_message(update, TLS_KEY_UPDATE, 1);
    update[4] = request_peer ? 1 : 0;
    if (!queue(tcp, true, TLS_HANDSHAKE, update, sizeof update)) return false;
    tls_record_rekey(&tcp->write_key);
    return true;
}

bool tls_tcp_close(TlsTcp *tcp)
{
    const uint8_t alert[2] = {1, 0};  /* close_notify */
    if (!tcp->established || !queue(tcp, true, TLS_ALERT, alert, sizeof alert)) return false;
    tcp->write_closed = true;
    crypto_wipe(&tcp->write_key, sizeof tcp->write_key);
    return true;
}

static uint8_t complete_message(TlsTcp *tcp, TlsScratch *scratch, size_t size)
{
    uint8_t status;
    if (!tcp->encrypted) {
        status = tls_client_hello(&tcp->handshake, tcp->config, scratch, tcp->message, size, &tcp->flight);
        if (status) return status;
        tls_record_key(&tcp->read_key, tcp->handshake.client_handshake);
        tls_record_key(&tcp->write_key, tcp->handshake.server_handshake);
        tcp->encrypted = true;
        tcp->compatibility_ccs = tcp->flight.bytes[38] != 0;  /* legacy_session_id_echo length */
        return pump_flight(tcp) ? TLS_OK : TLS_INTERNAL_ERROR;
    }
    if (!tcp->established) {
        status = tls_client_finished(&tcp->handshake, tcp->message, size);
        if (status) return status;
        tls_record_key(&tcp->read_key, tcp->handshake.client_application);
        tls_record_key(&tcp->write_key, tcp->handshake.server_application);
        tls_handshake_wipe(&tcp->handshake);
        tcp->established = true;
        return TLS_OK;
    }
    if (tcp->message[0] != TLS_KEY_UPDATE) return TLS_UNEXPECTED_MESSAGE;
    if (size != 5) return TLS_DECODE_ERROR;
    if (tcp->message[4] > 1) return TLS_ILLEGAL_PARAMETER;
    tls_record_rekey(&tcp->read_key);
    if (tcp->message[4] && !tcp->write_closed && !tls_tcp_update(tcp, false)) return TLS_INTERNAL_ERROR;
    return TLS_OK;
}

static uint8_t reassemble(TlsTcp *tcp, TlsScratch *scratch, const uint8_t *data, size_t length)
{
    if (!length) return TLS_UNEXPECTED_MESSAGE;
    size_t have = tcp->message_len;
    if (length > sizeof tcp->message - have) return TLS_DECODE_ERROR;
    crypto_copy(tcp->message + have, data, length);
    have += length;
    tcp->message_len = have;
    uint8_t expected = tcp->established ? TLS_KEY_UPDATE :
                       tcp->encrypted ? TLS_FINISHED : TLS_CLIENT_HELLO;
    if (tcp->message[0] != expected) return TLS_UNEXPECTED_MESSAGE;
    if (have < 4) return TLS_OK;
    size_t need = 4 + tls_u24(tcp->message + 1);
    if (need > sizeof tcp->message || (expected == TLS_FINISHED && need != 4 + SHA384_BYTES) ||
        (expected == TLS_KEY_UPDATE && need != 5)) return TLS_DECODE_ERROR;
    if (have < need) return TLS_OK;
    if (have != need) return TLS_UNEXPECTED_MESSAGE;
    uint8_t status = complete_message(tcp, scratch, have);
    crypto_wipe(tcp->message, have);
    tcp->message_len = 0;
    return status;
}

static uint8_t receive_alert(TlsTcp *tcp, const uint8_t *message, size_t length)
{
    if (length != 2) return TLS_DECODE_ERROR;
    if (message[1] == TLS_USER_CANCELED) return TLS_OK;
    tcp->read_closed = true;
    if (message[1] == 0) {
        if (!tcp->established) return TLS_UNEXPECTED_MESSAGE;
        if (!tcp->write_closed && !tls_tcp_close(tcp)) return TLS_INTERNAL_ERROR;
    } else {
        tcp->peer_error = message[1];
        tcp->write_closed = true;
        tls_handshake_wipe(&tcp->handshake);
        crypto_wipe(&tcp->write_key, sizeof tcp->write_key);
    }
    crypto_wipe(&tcp->read_key, sizeof tcp->read_key);
    return TLS_OK;
}

static uint8_t receive_record(TlsTcp *tcp, TlsScratch *scratch)
{
    uint8_t type = tcp->in[0];
    size_t length = tcp->in_len - TLS_HEADER;
    const uint8_t *content = tcp->in + TLS_HEADER;
    if (type == TLS_CHANGE_CIPHER_SPEC) {
        return tcp->encrypted && !tcp->established && !tcp->message_len && length == 1 && content[0] == 1
            ? TLS_OK : TLS_UNEXPECTED_MESSAGE;
    }
    if (tcp->encrypted) {
        uint8_t status = tls_record_open(&tcp->read_key, tcp->in, tcp->in_len, &type, &length);
        if (status) return status;
    }
    if (type == TLS_HANDSHAKE) return reassemble(tcp, scratch, content, length);
    if (tcp->message_len) return TLS_UNEXPECTED_MESSAGE;
    if (type == TLS_ALERT) return receive_alert(tcp, content, length);
    if (type != TLS_APPLICATION || !tcp->established) return TLS_UNEXPECTED_MESSAGE;
    tcp->app_len = length;
    return TLS_OK;
}

size_t tls_tcp_feed(TlsTcp *tcp, TlsScratch *scratch, const uint8_t *in, size_t length)
{
    size_t used = 0;
    while (used < length && !tcp->out_len && !tcp->app_len && !tcp->read_closed) {
        size_t need = TLS_HEADER;
        if (tcp->in_len >= TLS_HEADER) need += tls_u16(tcp->in + 3);
        size_t n = need - tcp->in_len;
        if (n > length - used) n = length - used;
        crypto_copy(tcp->in + tcp->in_len, in + used, n);
        tcp->in_len += n;
        used += n;
        if (tcp->in_len < TLS_HEADER) continue;
        size_t fragment = tls_u16(tcp->in + 3);
        size_t limit = tcp->encrypted && tcp->in[0] == TLS_APPLICATION ? TLS_CIPHERTEXT_MAX : TLS_CONTENT_MAX;
        if (fragment > limit) {
            fail(tcp, TLS_RECORD_OVERFLOW);
            break;
        }
        if (tcp->in_len != TLS_HEADER + fragment) continue;
        uint8_t status = receive_record(tcp, scratch);
        if (!tcp->app_len) crypto_wipe(tcp->in + TLS_HEADER, fragment);
        tcp->in_len = 0;
        if (status) fail(tcp, status);
    }
    return used;
}

void tls_tcp_eof(TlsTcp *tcp)
{
    if (!tcp->read_closed) tcp->truncated = true;
    tcp->read_closed = tcp->write_closed = true;
    tls_handshake_wipe(&tcp->handshake);
    crypto_wipe(&tcp->read_key, sizeof tcp->read_key);
    crypto_wipe(&tcp->write_key, sizeof tcp->write_key);
}
