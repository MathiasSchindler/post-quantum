#include "macos-check.h"
#include "runtime.h"
#include "tls_tcp.h"
#include "tls_wire.h"
#include "crypto/internal.h"

static uint8_t leaf[TLS_CERT_MAX], signing_key[MLDSA87_SK_BYTES];

static void read_fixture(uint8_t *out, size_t size)
{
    while (size) {
        int64_t n = darwin_call(D_READ, 0, (uintptr_t)out, size, 0, 0, 0);
        if (n == -D_EINTR) continue;
        require(n > 0, "missing or incomplete TLS fixture");
        out += (size_t)n;
        size -= (size_t)n;
    }
}

static void report_number(const char *label, unsigned n)
{
    char digits[12];
    size_t i = sizeof digits - 1;
    digits[i] = '\0';
    do { digits[--i] = (char)('0' + n % 10); n /= 10; } while (n);
    report(1, label);
    report(1, digits + i);
    report(1, "\n");
}

static IoStatus operation(Io *io, IoOp *op, uint64_t deadline)
{
    op->deadline = deadline;
    require(io_submit(io, op) == IO_OK, "submit TLS fixture I/O");
    IoOp *completed;
    require(io_next(io, 0, &completed) == IO_OK && completed == op, "deliver TLS fixture I/O");
    return op->status;
}

static void connect_loop(Runtime *runtime, Connection *connection, const TlsConfig *config,
                         TlsScratch *scratch, uint64_t deadline)
{
    TlsTcp *tcp = arena_alloc(&connection->arena, sizeof *tcp, _Alignof(TlsTcp));
    require(tcp != NULL, "allocate bounded TLS connection");
    tls_tcp_init(tcp, config);
    uint8_t input[211];
    size_t at = 0, end = 0;
    bool opened = false;
    for (;;) {
        size_t size;
        const uint8_t *out = tls_tcp_output(tcp, &size);
        if (size) {
            if (size > 257) size = 257;
            IoOp send = {.kind = NET_SEND, .handle = connection->handle,
                         .buffer = (void *)out, .size = size};
            if (operation(&runtime->io, &send, deadline) != IO_OK) {
                report(1, "TRANSPORT write failed\n");
                break;
            }
            if (!tls_tcp_sent(tcp, (size_t)send.value) && !tcp->error)
                require(false, "advance TLS fixture output");
            continue;
        }
        if (tcp->established && !opened) {
            report(1, "ESTABLISHED\n");
            opened = true;
        }
        const uint8_t *application = tls_tcp_application(tcp, &size);
        if (size) {
            report(1, "APPLICATION\n");
            require(tls_tcp_send(tcp, application, size), "queue authenticated test echo");
            tls_tcp_application_consumed(tcp);
            continue;
        }
        if (tcp->read_closed) {
            if (!tcp->error && !tcp->peer_error) report(1, "CLOSED\n");
            break;
        }
        if (at != end) {
            size_t used = tls_tcp_feed(tcp, scratch, input + at, end - at);
            require(used > 0, "consume TLS input with no pending events");
            at += used;
            continue;
        }
        IoOp recv = {.kind = NET_RECV, .handle = connection->handle, .buffer = input, .size = sizeof input};
        IoStatus result = operation(&runtime->io, &recv, deadline);
        if (result != IO_OK) {
            tls_tcp_eof(tcp);
            if (tcp->truncated) report(1, "TRANSPORT closed without close_notify\n");
            break;
        }
        at = 0;
        end = (size_t)recv.value;
    }
    if (tcp->error) report_number("ALERT ", tcp->error);
    if (tcp->peer_error) report_number("PEER_ALERT ", tcp->peer_error);
    crypto_wipe(input, sizeof input);
    tls_tcp_wipe(tcp);
}

_Noreturn void runtime_entry(void)
{
    uint8_t length[2];
    read_fixture(length, sizeof length);
    size_t leaf_len = tls_u16(length);
    require(leaf_len && leaf_len <= sizeof leaf, "TLS fixture certificate length");
    read_fixture(leaf, leaf_len);
    read_fixture(signing_key, sizeof signing_key);
    TlsConfig config = {leaf, leaf_len, signing_key, {platform_random, NULL}, false, TLS_PROFILE_STRICT, NULL};
    Runtime runtime;
    RuntimeConfig limits = {1, 128*1024, 56*1024, 2, 208*1024};
    require(runtime_init(&runtime, limits) == IO_OK, "initialize TLS fixture runtime");
    TlsScratch *scratch = arena_alloc(&runtime.scratch, sizeof *scratch, _Alignof(TlsScratch));
    require(scratch && tls_check_credentials(&config, scratch), "validate the fixture leaf and signing key");

    uint16_t port = 0;
    PlatformResult listener = platform_bind_loopback(false, &port);
    require(listener.value >= 0, "bind the TLS fixture to loopback");
    PlatformHandle handle = (PlatformHandle)listener.value;
    report_number("PORT ", port);
    uint64_t deadline = platform_now() + UINT64_C(9000000000);
    IoOp accept = {.kind = NET_ACCEPT, .handle = handle};
    require(operation(&runtime.io, &accept, deadline) == IO_OK, "accept the TLS test peer");
    require(platform_close(handle) == 0, "close the fixture listener");
    Connection *connection;
    require(runtime_admit(&runtime, accept.value, &connection) == IO_OK, "admit the TLS test peer");
    connect_loop(&runtime, connection, &config, scratch, deadline);
    require(runtime_release(&runtime, connection) == IO_OK && runtime_destroy(&runtime) == IO_OK,
            "release TLS state after I/O completion");
    crypto_wipe(signing_key, sizeof signing_key);
    darwin_call(D_EXIT, 0, 0, 0, 0, 0, 0);
    __builtin_trap();
}
