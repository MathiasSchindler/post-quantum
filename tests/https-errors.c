#include "macos-check.h"
#include "runtime.h"

static bool full_io, fail_close;
static unsigned close_calls;
static IoStatus test_submit(Io *io, IoOp *op);
static int test_close(PlatformHandle handle);
static IoStatus test_release(Runtime *runtime, Connection *connection);

#define runtime_entry https_entry
#define io_submit test_submit
#define platform_close test_close
#define runtime_release test_release
#include "../src/server/https.c"
#undef runtime_entry
#undef io_submit
#undef platform_close
#undef runtime_release

static IoStatus test_submit(Io *io, IoOp *op)
{
    return full_io ? IO_FULL : io_submit(io, op);
}

static int test_close(PlatformHandle handle)
{
    ++close_calls;
    int error = platform_close(handle);
    return fail_close ? D_EINTR : error;
}

static IoStatus test_release(Runtime *runtime, Connection *connection)
{
    IoStatus status = runtime_release(runtime, connection);
    if (status == IO_OK && fail_close) {
        runtime->error = D_EINTR;
        return IO_BACKEND_ERROR;
    }
    return status;
}

static PlatformHandle datagram_socket(void)
{
    uint16_t port = 0;
    PlatformResult result = platform_bind_loopback(true, &port);
    require(result.value >= 0, "create independent loopback test socket");
    return (PlatformHandle)result.value;
}

static PlatformHandle tcp_pair(Server *server, PlatformHandle *peer)
{
    uint16_t port = 0;
    PlatformResult listener = platform_bind_loopback(false, &port);
    require(listener.value >= 0, "bind independent TCP listener");
    IoOp accept = {.kind = NET_ACCEPT, .handle = (PlatformHandle)listener.value,
                   .deadline = deadline(platform_now(), 1000)};
    require(io_submit(&server->runtime.io, &accept) == IO_OK, "submit independent TCP accept");
    int64_t fd = darwin_call(D_SOCKET, D_AF_INET, D_SOCK_STREAM, 0, 0, 0, 0);
    require(fd >= 0, "open independent TCP peer");
    *peer = (PlatformHandle)fd;
    const struct DarwinSockaddrIn address = {
        .length = sizeof address, .family = D_AF_INET, .port = {(uint8_t)(port >> 8), (uint8_t)port},
        .address = {127, 0, 0, 1}
    };
    require(darwin_call(D_CONNECT, *peer, (uintptr_t)&address, sizeof address, 0, 0, 0) == 0,
            "connect independent TCP peer");
    IoOp *done;
    require(io_next(&server->runtime.io, accept.deadline, &done) == IO_OK && done == &accept &&
            accept.status == IO_OK && platform_close((PlatformHandle)listener.value) == 0,
            "accept independent TCP connection");
    require(darwin_call(D_FCNTL, *peer, D_F_SETFL, D_O_NONBLOCK, 0, 0, 0) == 0,
            "make independent peer nonblocking");
    return accept.value;
}

static void drain_cancel(Server *server, IoOp *op)
{
    require(io_cancel(&server->runtime.io, op) == IO_OK, "cancel live test operation");
    IoOp *done;
    require(io_next(&server->runtime.io, 0, &done) == IO_OK && done == op,
            "drain cancelled test operation before releasing its buffers");
}

static void read_peer(Io *io, PlatformHandle peer, uint8_t *out, size_t size)
{
    while (size) {
        IoOp read = {.kind = NET_RECV, .handle = peer, .buffer = out, .size = size,
                     .deadline = deadline(platform_now(), 1000)};
        IoOp *done;
        require(io_submit(io, &read) == IO_OK && io_next(io, 0, &done) == IO_OK &&
                done == &read && read.status == IO_OK && read.value && read.value <= size,
                "read complete TLS response from independent peer");
        out += (size_t)read.value;
        size -= (size_t)read.value;
    }
}

static void retry_listener(Server *server, IoOp *op, int error)
{
    uint64_t retry_at = 0;
    op->state = IO_OP_DONE;
    op->status = IO_FAILED;
    op->error = error;
    listener_failed(op, &retry_at);
    uint64_t saved = retry_at;
    require(saved > platform_now(), "listener failure schedules a future retry");
    resume_listener(server, op, &retry_at, saved - 1);
    require(retry_at == saved && op->state == IO_OP_DONE, "no busy retry before backoff expires");
    resume_listener(server, op, &retry_at, saved);
    require(retry_at == 0 && op->state == IO_OP_WAITING,
            "listener is rearmed after a recoverable failure");
    drain_cancel(server, op);
}

static void test_listener_errors(Server *server)
{
    require(!platform_network_retryable(D_EINVAL) && !platform_network_retryable(9),
            "invalid arguments and descriptors are not treated as transient");
    PlatformHandle udp = datagram_socket();
    uint16_t port = 0;
    PlatformResult tcp = platform_bind_loopback(false, &port);
    require(tcp.value >= 0, "bind test TCP listener");
    uint8_t byte;
    IoOp receive = {.kind = NET_RECV_DATAGRAM, .handle = udp, .buffer = &byte, .size = 1};
    IoOp accept = {.kind = NET_ACCEPT, .handle = (PlatformHandle)tcp.value};
    retry_listener(server, &receive, D_ECONNREFUSED);
    retry_listener(server, &receive, D_ENOBUFS);
    retry_listener(server, &accept, D_ECONNABORTED);
    retry_listener(server, &accept, D_EMFILE);
    require(platform_close(udp) == 0 && platform_close((PlatformHandle)tcp.value) == 0,
            "close listener test sockets");
    IoOp send = {.kind = NET_SEND_DATAGRAM, .status = IO_FAILED, .error = D_EHOSTUNREACH};
    complete_datagram_send(&send);
    send.status = IO_TIMEOUT;
    complete_datagram_send(&send);
}

static void test_client_errors(Server *server)
{
    PlatformHandle peer;
    PlatformHandle active = tcp_pair(server, &peer);
    accept_client(server, active);
    require(server->runtime.active == 1, "independent client remains admitted");
    Client *client = (void *)server->runtime.connections[0].arena.base;
    require(client->op.state == IO_OP_WAITING, "independent client has outstanding I/O");

    full_io = true;
    accept_client(server, datagram_socket());
    full_io = false;
    require(server->runtime.active == 1 && client->op.state == IO_OP_WAITING,
            "I/O capacity failure closes only the new client");

    size_t capacity = server->runtime.connections[1].arena.capacity;
    server->runtime.connections[1].arena.capacity = 1;
    accept_client(server, datagram_socket());
    server->runtime.connections[1].arena.capacity = capacity;
    require(server->runtime.active == 1, "arena exhaustion refuses only the new client");

    size_t limit = server->runtime.max_connections;
    server->runtime.max_connections = 1;
    fail_close = true;
    accept_client(server, datagram_socket());
    fail_close = false;
    server->runtime.max_connections = limit;
    require(close_calls == 1 && server->runtime.active == 1,
            "close error on excess client does not terminate the server");

    drain_cancel(server, &client->op);
    /* Install matching test traffic keys to exercise HTTP without a test PKI. */
    const uint8_t secret[SHA384_BYTES] = {0};
    TlsRecordKey peer_write, peer_read;
    tls_record_key(&peer_write, secret);
    tls_record_key(&peer_read, secret);
    tls_record_key(&client->tcp.read_key, secret);
    tls_record_key(&client->tcp.write_key, secret);
    client->tcp.encrypted = client->tcp.established = true;
    client->tcp.flight.info = (TlsConnectionInfo){
        "TLSv1.3", "TLS_AES_256_GCM_SHA384", "MLKEM1024", "mldsa87", "http/1.1"
    };
    client->stage = REQUEST;
    static const uint8_t request[] = "GET / HTTP/1.1\r\nHost: pqc.test\r\n\r\n";
    client->op.kind = NET_RECV;
    client->op.status = IO_OK;
    client->op.value = tls_record_seal(&peer_write, client->input, 23, request, sizeof request - 1);
    require(client->op.value != 0, "seal independent client's HTTP request");
    complete_client(server, &client->op);
    require(server->runtime.active == 1 && client->stage == REPLY && !client->tcp.error,
            "independent request reaches the HTTP response");
    uint8_t response[TLS_WIRE_MAX], type;
    size_t content_len;
    Io peer_io;
    IoOp *peer_slots[1];
    require(io_init(&peer_io, peer_slots, 1) == IO_OK, "initialize independent peer I/O");
    read_peer(&peer_io, peer, response, TLS_HEADER);
    size_t fragment = tls_u16(response + 3);
    require(fragment <= sizeof response - TLS_HEADER, "bounded response record");
    read_peer(&peer_io, peer, response + TLS_HEADER, fragment);
    require(io_destroy(&peer_io) == IO_OK, "release independent peer I/O");
    require(tls_record_open(&peer_read, response, TLS_HEADER + fragment, &type, &content_len) == TLS_OK &&
            type == 23 && content_len >= 17 &&
            crypto_equal_mask(response + TLS_HEADER, (const uint8_t *)"HTTP/1.1 200 OK\r\n", 17) == 255,
            "independent client receives authenticated HTTP 200 after injected failures");
    while (client->op.state == IO_OP_READY) {
        IoOp *done;
        require(io_next(&server->runtime.io, 0, &done) == IO_OK && done == &client->op,
                "deliver independent client's response completion");
        complete_client(server, done);
    }
    drain_cancel(server, &client->op);
    fail_close = true;
    release(server, client);
    fail_close = false;
    require(platform_close(peer) == 0, "close independent TCP peer");
    require(server->runtime.active == 0, "close failure still releases and wipes the client slot");
    accept_client(server, datagram_socket());
    require(server->runtime.active == 1, "a released slot can admit a subsequent client");
    client = (void *)server->runtime.connections[0].arena.base;
    drain_cancel(server, &client->op);
    release(server, client);
}

_Noreturn void runtime_entry(void)
{
    Server server = {0};
    RuntimeConfig config = {HTTPS_CONNECTION_LIMIT, HTTPS_ARENA, HTTPS_SCRATCH,
        HTTPS_CONNECTION_LIMIT + 3, HTTPS_CONNECTION_LIMIT * HTTPS_ARENA + 64 * 1024};
    require(runtime_init(&server.runtime, config) == IO_OK, "initialize failure-isolation test runtime");
    test_listener_errors(&server);
    test_client_errors(&server);
    require(runtime_destroy(&server.runtime) == IO_OK, "failure-isolation tests leave no owned I/O or slots");
    report(1, "PASS: listener retry backoff, datagram drops, and connection-local resource failures\n");
    platform_exit(0);
}
