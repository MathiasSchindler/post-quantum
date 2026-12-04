#include "http.h"
#include "runtime.h"
#include "tls_tcp.h"
#include "tls_wire.h"
#include "crypto/internal.h"
#include "crypto/browser_ec.h"
#include "quic.h"

enum {
    HTTPS_PORT = 8443, HTTPS_CONNECTION_LIMIT = 8, HTTPS_INPUT = 1024,
    HTTPS_HANDSHAKE_MS = 3000, HTTPS_REQUEST_MS = 2000, HTTPS_CLOSE_MS = 1000,
    HTTPS_ARENA = 128 * 1024, HTTPS_SCRATCH = 56 * 1024, HTTPS_RETRY_MS = 100
};

typedef enum { HANDSHAKE, REQUEST, REPLY, CLOSING } Stage;
typedef struct {
    IoOp op;
    Connection *connection;
    uint64_t accepted, deadline;
    Stage stage;
    size_t input_at, input_len;
    TlsTcp tcp;
    HttpRequest http;
    uint8_t input[HTTPS_INPUT];
} Client;

typedef struct {
    Runtime runtime;
    TlsScratch *scratch;
    TlsConfig tls;
    uint16_t port;
    size_t peak;
    bool measured;
} Server;

static uint8_t leaf[TLS_CERT_MAX], signing_key[MLDSA87_SK_BYTES];
static MlDsa87MatrixCache signing_cache;
static QuicServer quic;
static uint8_t udp_in[QUIC_RX_MAX], udp_out[QUIC_MTU];

_Static_assert(sizeof(Client) + _Alignof(Client) <= HTTPS_ARENA, "connection exceeds its arena");

static size_t text_length(const char *text)
{
    size_t n = 0;
    while (text[n]) ++n;
    return n;
}

static _Noreturn void fatal(const char *message)
{
    crypto_wipe(signing_key, sizeof signing_key);
    (void)platform_write_output(true, message, text_length(message));
    platform_exit(1);
}

static void report_error(const char *message)
{
    if (!platform_write_output(true, message, text_length(message)))
        fatal("https: could not write diagnostics\n");
}

static void report_number(const char *label, uint64_t value)
{
    char line[64];
    size_t n = text_length(label), i = sizeof line;
    line[--i] = '\n';
    do { line[--i] = (char)('0' + value % 10); value /= 10; } while (value);
    for (size_t j = 0; j < n; ++j) line[i - n + j] = label[j];
    if (!platform_write_output(false, line + i - n, sizeof line - i + n))
        fatal("https: could not write diagnostics\n");
}

static bool read_exact(uint8_t *out, size_t size)
{
    while (size) {
        PlatformResult read = platform_read_input(out, size);
        if (read.value <= 0) return false;
        size_t n = (size_t)read.value;
        out += n;
        size -= n;
    }
    return true;
}

static bool same_text(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static uint16_t port_arg(int argc, char **argv, bool *udp, TlsProfile *profile)
{
    int index = 1;
    *profile = argc > index && same_text(argv[index], "--browser-hybrid") ? TLS_PROFILE_BROWSER : TLS_PROFILE_STRICT;
    if (*profile == TLS_PROFILE_BROWSER) ++index;
    *udp = !(argc > index && same_text(argv[index], "--tcp-only"));
    if (!*udp) ++index;
    if (argc == index) return *profile == TLS_PROFILE_BROWSER ? 8444 : HTTPS_PORT;
    if (argc != index + 1 || !argv[index][0])
        fatal("usage: https [--browser-hybrid] [--tcp-only] [port] < credentials.bin\n");
    unsigned port = 0;
    for (const char *p = argv[index]; *p; ++p) {
        if (*p < '0' || *p > '9') fatal("https: port must be a number in 0..65535\n");
        port = 10 * port + (unsigned)(*p - '0');
        if (port > UINT16_MAX) fatal("https: port must be a number in 0..65535\n");
    }
    return (uint16_t)port;
}

static uint64_t deadline(uint64_t now, unsigned milliseconds)
{
    return now + (uint64_t)milliseconds * 1000000;
}

static bool submit(Server *server, Client *client, NetOperation kind, void *buffer, size_t length)
{
    client->op.kind = kind;
    client->op.handle = client->connection->handle;
    client->op.buffer = buffer;
    client->op.size = length;
    client->op.deadline = client->deadline;
    IoStatus status = io_submit(&server->runtime.io, &client->op);
    if (status == IO_FULL) {
        report_error("https: socket I/O capacity exhausted; closing connection\n");
        return false;
    }
    if (status != IO_OK) fatal("https: could not submit socket I/O\n");
    return true;
}

static void release_connection(Server *server, Connection *connection)
{
    IoStatus status = runtime_release(&server->runtime, connection);
    if (status == IO_BACKEND_ERROR)
        report_error("https: connection released with a socket close error\n");
    else if (status != IO_OK) fatal("https: could not release a connection\n");
}

static void release(Server *server, Client *client)
{
    release_connection(server, client->connection);
}

static bool begin_close(Client *client)
{
    if (!tls_tcp_close(&client->tcp)) return false;
    client->stage = CLOSING;
    client->deadline = deadline(platform_now(), HTTPS_CLOSE_MS);
    return true;
}

static bool drive(Server *server, Client *client)
{
    TlsTcp *tcp = &client->tcp;
    for (;;) {
        size_t size;
        const uint8_t *out = tls_tcp_output(tcp, &size);
        if (size) {
            if (size > HTTPS_INPUT) size = HTTPS_INPUT;
            return submit(server, client, NET_SEND, (void *)out, size);
        }
        if (tcp->read_closed) return false;
        if (client->stage == HANDSHAKE && tcp->established) {
            uint64_t now = platform_now();
            if (now >= client->deadline) return false;
            client->stage = REQUEST;
            client->deadline = deadline(now, HTTPS_REQUEST_MS);
            if (!server->measured) {
                report_number("FIRST_HANDSHAKE_US ", (now - client->accepted) / 1000);
                server->measured = true;
            }
        }
        if (client->stage == REPLY) {
            if (!begin_close(client)) return false;
            continue;
        }
        const uint8_t *application = tls_tcp_application(tcp, &size);
        if (size) {
            if (client->stage != REQUEST) return false;
            HttpStatus status = http_request_feed(&client->http, application, size, server->port,
                                                  server->tls.profile == TLS_PROFILE_BROWSER);
            tls_tcp_application_consumed(tcp);
            if (status == HTTP_READY) {
                uint8_t buffer[HTTP_RESPONSE_MAX];
                size = http_response(buffer, sizeof buffer, &tcp->flight.info, quic.port);
                if (!size || !tls_tcp_send(tcp, buffer, size)) return false;
                client->stage = REPLY;
            } else if (status == HTTP_REJECTED && !begin_close(client)) {
                return false;
            }
            continue;
        }
        if (client->input_at != client->input_len) {
            size_t consumed = tls_tcp_feed(tcp, server->scratch, client->input + client->input_at,
                                           client->input_len - client->input_at);
            if (!consumed) return false;
            client->input_at += consumed;
            continue;
        }
        return submit(server, client, NET_RECV, client->input, sizeof client->input);
    }
}

static void complete_client(Server *server, IoOp *op)
{
    Client *client = (void *)op;  /* IoOp is the first member and owns this completion. */
    if (op->status != IO_OK || !op->value) {
        if (op->status == IO_TIMEOUT && client->stage == REQUEST &&
            begin_close(client) && drive(server, client)) return;
        if (op->status == IO_FAILED)
            report_error("https: socket I/O failed; closing connection\n");
        release(server, client);
        return;
    }
    if (op->kind == NET_SEND) {
        if (!tls_tcp_sent(&client->tcp, (size_t)op->value) && !client->tcp.error)
            fatal("https: inconsistent TLS write completion\n");
    } else {
        client->input_at = 0;
        client->input_len = (size_t)op->value;
    }
    if (!drive(server, client)) release(server, client);
}

static void accept_client(Server *server, PlatformHandle handle)
{
    Connection *connection;
    IoStatus status = runtime_admit(&server->runtime, handle, &connection);
    if (status == IO_FULL) {
        if (platform_close(handle))
            report_error("https: could not close excess connection\n");
        return;
    }
    if (status != IO_OK) fatal("https: could not admit a connection\n");
    Client *client = arena_alloc(&connection->arena, sizeof *client, _Alignof(Client));
    if (!client) {
        report_error("https: connection arena exhausted; refusing connection\n");
        release_connection(server, connection);
        return;
    }
    client->connection = connection;
    client->op.state = IO_OP_IDLE;
    client->stage = HANDSHAKE;
    client->input_at = client->input_len = 0;
    client->http.used = 0;
    client->http.status = HTTP_PENDING;
    client->accepted = platform_now();
    client->deadline = deadline(client->accepted, HTTPS_HANDSHAKE_MS);
    tls_tcp_init(&client->tcp, &server->tls);
    if (server->peak < server->runtime.active) {
        server->peak = server->runtime.active;
        report_number("PEAK_ACTIVE ", server->peak);
    }
    if (!drive(server, client)) release(server, client);
}

static void listener_failed(IoOp *op, uint64_t *retry_at)
{
    if (op->status != IO_FAILED || !platform_network_retryable(op->error))
        fatal("https: unrecoverable listener I/O failure\n");
    report_error(op->kind == NET_ACCEPT ? "https: accept failed; retrying after backoff\n" :
                                          "https: UDP receive failed; retrying after backoff\n");
    *retry_at = deadline(platform_now(), HTTPS_RETRY_MS);
}

static void resume_listener(Server *server, IoOp *op, uint64_t *retry_at, uint64_t now)
{
    if (!*retry_at || now < *retry_at) return;
    if (io_submit(&server->runtime.io, op) != IO_OK)
        fatal("https: could not resubmit listener I/O\n");
    *retry_at = 0;
}

static void complete_datagram_send(const IoOp *op)
{
    if (op->status == IO_OK) {
        if (op->size != op->value) fatal("https: short UDP send\n");
    } else if (op->status == IO_TIMEOUT ||
               (op->status == IO_FAILED && platform_network_retryable(op->error))) {
        report_error("https: UDP send failed; dropping datagram\n");
    } else {
        fatal("https: unrecoverable UDP send failure\n");
    }
}

_Noreturn void runtime_entry(int argc, char **argv)
{
    Server server;
    bool udp;
    TlsProfile profile;
    server.port = port_arg(argc, argv, &udp, &profile);
    server.peak = 0;
    server.measured = false;
    uint8_t header[2], extra;
    size_t leaf_len;
    if (!read_exact(header, sizeof header) || !(leaf_len = tls_u16(header)) ||
        leaf_len > sizeof leaf || !read_exact(leaf, leaf_len) ||
        !read_exact(signing_key, profile == TLS_PROFILE_BROWSER ? P384_KEY_BYTES : sizeof signing_key) ||
        platform_read_input(&extra, 1).value != 0)
        fatal("https: invalid credential bundle on stdin\n");
    server.tls = (TlsConfig){leaf, leaf_len, signing_key, {platform_random, NULL}, true, profile, NULL};
    if (profile == TLS_PROFILE_STRICT) {
        if (!mldsa87_matrix_cache_init(&signing_cache, signing_key, sizeof signing_key))
            fatal("https: could not prepare ML-DSA signing matrix\n");
        server.tls.signing_cache = &signing_cache;
    }
    RuntimeConfig config = {
        HTTPS_CONNECTION_LIMIT, HTTPS_ARENA, HTTPS_SCRATCH, HTTPS_CONNECTION_LIMIT + 3,
        HTTPS_CONNECTION_LIMIT * HTTPS_ARENA + 64 * 1024
    };
    if (runtime_init(&server.runtime, config) != IO_OK) fatal("https: could not initialize runtime\n");
    server.scratch = arena_alloc(&server.runtime.scratch, sizeof(TlsScratch), _Alignof(TlsScratch));
    if (!server.scratch || !tls_check_credentials(&server.tls, server.scratch))
        fatal("https: invalid leaf or signing key, or entropy unavailable\n");
    PlatformResult listener = platform_bind_loopback(false, &server.port);
    if (listener.value < 0) fatal("https: could not bind TCP loopback listener\n");
    IoOp receive = {.kind = NET_RECV_DATAGRAM, .buffer = udp_in, .size = sizeof udp_in};
    IoOp send = {.kind = NET_SEND_DATAGRAM, .buffer = udp_out};
    if (udp) {
        uint16_t udp_port = server.port;
        PlatformResult listener_udp = platform_bind_loopback(true, &udp_port);
        if (listener_udp.value < 0 || udp_port != server.port)
            fatal("https: could not bind UDP loopback listener\n");
        if (!quic_server_init(&quic, &server.tls, server.scratch, udp_port))
            fatal("https: could not initialize QUIC entropy\n");
        receive.handle = send.handle = (PlatformHandle)listener_udp.value;
        if (io_submit(&server.runtime.io, &receive) != IO_OK) fatal("https: could not submit UDP receive\n");
    }
    report_number("RUNTIME_BYTES ", server.runtime.mapped_bytes);
    report_number("PORT ", server.port);
    IoOp accept = {.kind = NET_ACCEPT, .handle = (PlatformHandle)listener.value};
    if (io_submit(&server.runtime.io, &accept) != IO_OK) fatal("https: could not submit accept\n");
    uint64_t accept_retry = 0, receive_retry = 0;
    for (;;) {
        uint64_t now = platform_now();
        resume_listener(&server, &accept, &accept_retry, now);
        if (udp) resume_listener(&server, &receive, &receive_retry, now);
        bool sending = send.state == IO_OP_WAITING || send.state == IO_OP_READY;
        if (udp && !sending) {
            send.size = quic_send(&quic, udp_out, &send.peer, now);
            if (send.size) {
                send.deadline = deadline(now, 500);
                if (io_submit(&server.runtime.io, &send) != IO_OK) fatal("https: could not submit UDP send\n");
                sending = true;
            }
        }
        uint64_t wake = udp && !sending ? quic_deadline(&quic) : 0;
        if (accept_retry && (!wake || accept_retry < wake)) wake = accept_retry;
        if (receive_retry && (!wake || receive_retry < wake)) wake = receive_retry;
        IoOp *done;
        IoStatus status = io_next(&server.runtime.io, wake, &done);
        if (status == IO_TIMEOUT) continue;
        if (status == IO_IDLE && wake) {
            PlatformEvent event;
            if (platform_wait(server.runtime.io.queue, wake, &event).value == 0) continue;
            fatal("https: listener backoff wait failed\n");
        }
        if (status != IO_OK) fatal("https: I/O queue failed\n");
        if (done == &receive) {
            if (done->status == IO_OK) {
                if (!quic_receive(&quic, udp_in, (size_t)done->value, done->peer, platform_now()))
                    fatal("https: could not construct QUIC Retry\n");
            } else if (done->status != IO_TRUNCATED) {
                listener_failed(done, &receive_retry);
                continue;
            }
            if (io_submit(&server.runtime.io, &receive) != IO_OK)
                fatal("https: could not resubmit UDP receive\n");
        } else if (done == &send) {
            /* A dropped datagram is recovered by the QUIC loss timer. */
            complete_datagram_send(done);
        } else if (done == &accept) {
            if (done->status != IO_OK) {
                listener_failed(done, &accept_retry);
                continue;
            }
            accept_client(&server, done->value);
            if (io_submit(&server.runtime.io, &accept) != IO_OK) fatal("https: could not resubmit accept\n");
        } else {
            complete_client(&server, done);
        }
    }
}
