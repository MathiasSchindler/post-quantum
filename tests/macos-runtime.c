#include "macos-check.h"
#include "runtime.h"

enum { BUFFER_BYTES = 65536, BUFFER_SOCKET = 4096 };

typedef struct { PlatformHandle client, server; } Pair;

static uint64_t after_ms(uint64_t milliseconds)
{
    uint64_t now = platform_now();
    require(now != 0, "monotonic clock available");
    return now + milliseconds * 1000000u;
}

static IoOp *next(Io *io)
{
    IoOp *op;
    require(io_next(io, after_ms(1000), &op) == IO_OK && op->state == IO_OP_DONE,
            "expected one delivered completion");
    return op;
}

static PlatformHandle opened(PlatformResult result, const char *message)
{
    require(result.value >= 0, message);
    return (PlatformHandle)result.value;
}

static void socket_buffer(PlatformHandle handle, uint64_t option)
{
    const int32_t size = BUFFER_SOCKET;
    require(darwin_call(D_SETSOCKOPT, handle, D_SOL_SOCKET, option, (uintptr_t)&size,
                        sizeof size, 0) == 0, "limit TCP socket buffer for repeatable backpressure");
}

static Pair connect_tcp(Io *io, PlatformHandle listener, uint16_t port)
{
    IoOp accept = {.kind = NET_ACCEPT, .handle = listener, .deadline = after_ms(1000)};
    require(io_submit(io, &accept) == IO_OK && accept.state == IO_OP_WAITING,
            "accept waits for listener readiness");
    PlatformHandle client = opened((PlatformResult){
        darwin_call(D_SOCKET, D_AF_INET, D_SOCK_STREAM, 0, 0, 0, 0), 0
    }, "create TCP test peer");
    socket_buffer(client, D_SO_RCVBUF);
    const struct DarwinSockaddrIn address = {
        .length = sizeof address, .family = D_AF_INET, .port = {(uint8_t)(port >> 8), (uint8_t)port},
        .address = {127, 0, 0, 1}
    };
    require(darwin_call(D_CONNECT, client, (uintptr_t)&address, sizeof address, 0, 0, 0) == 0,
            "connect test peer on loopback");
    require(darwin_call(D_FCNTL, client, D_F_SETFL, D_O_NONBLOCK, 0, 0, 0) == 0 &&
            darwin_call(D_FCNTL, client, D_F_SETNOSIGPIPE, 1, 0, 0, 0) == 0,
            "configure nonblocking TCP test peer");
    require(next(io) == &accept && accept.status == IO_OK, "deliver accepted TCP handle");
    return (Pair){client, accept.value};
}

static void transfer(Io *io, IoOp *op, uint64_t size)
{
    require(io_submit(io, op) == IO_OK && next(io) == op && op->status == IO_OK && op->value == size,
            "transfer exact byte count");
}

static void test_backpressure(Io *io, Pair a, Pair b, uint8_t *payload)
{
    uint8_t received[4096], marker[] = {7, 8, 9};
    socket_buffer(a.server, D_SO_SNDBUF);
    for (size_t i = 0; i < BUFFER_BYTES; ++i) payload[i] = 0x5a;

    IoOp writer = {.kind = NET_SEND, .handle = a.server, .buffer = payload, .size = BUFFER_BYTES};
    require(io_submit(io, &writer) == IO_OK && next(io) == &writer &&
            writer.status == IO_OK && writer.value > 0 && writer.value < writer.size,
            "TCP send reports a short write");
    size_t offset = (size_t)writer.value;
    writer.buffer = payload + offset;
    writer.size = BUFFER_BYTES - offset;
    require(io_submit(io, &writer) == IO_OK, "resubmit the unsent suffix");
    for (size_t i = 0; writer.state == IO_OP_READY && i < 32; ++i) {
        require(next(io) == &writer && writer.status == IO_OK && writer.value > 0,
                "send progressed before the socket filled");
        offset += (size_t)writer.value;
        if (offset == BUFFER_BYTES) offset = 0;
        writer.buffer = payload + offset;
        writer.size = BUFFER_BYTES - offset;
        require(io_submit(io, &writer) == IO_OK, "continue sending until the socket fills");
    }
    require(writer.state == IO_OP_WAITING, "full TCP socket parks writer rather than spinning");

    IoOp reader = {.kind = NET_RECV, .handle = b.server, .buffer = received, .size = sizeof received};
    IoOp send = {.kind = NET_SEND, .handle = b.client, .buffer = marker, .size = sizeof marker};
    require(io_submit(io, &reader) == IO_OK && reader.state == IO_OP_WAITING,
            "second connection can post a read while first is blocked");
    transfer(io, &send, sizeof marker);
    for (size_t read = 0; read < sizeof marker;) {
        IoOp *done = next(io);
        if (done == &writer) {
            require(writer.status == IO_OK && writer.value > 0, "parked writer resumes when ready");
            continue;
        }
        require(done == &reader && reader.status == IO_OK &&
                reader.value > 0 && reader.value <= sizeof marker - read,
                "independent connection makes progress and reports a short read");
        for (size_t i = 0; i < reader.value; ++i)
            require(received[i] == marker[read + i], "independent stream payload matches");
        read += (size_t)reader.value;
        if (read < sizeof marker) require(io_submit(io, &reader) == IO_OK, "read the remaining marker");
    }

    reader.handle = a.client;
    require(io_submit(io, &reader) == IO_OK, "start draining the blocked connection");
    for (size_t i = 0; writer.state != IO_OP_DONE || reader.state != IO_OP_DONE; ++i) {
        require(i < 64, "writer becomes ready after the peer drains data");
        IoOp *done = next(io);
        require(done->status == IO_OK && done->value > 0, "blocked connection resumes transfer");
        if (done == &reader) {
            for (size_t j = 0; j < reader.value; ++j)
                require(received[j] == 0x5a, "resumed stream payload matches");
            if (writer.state != IO_OP_DONE)
                require(io_submit(io, &reader) == IO_OK, "continue draining");
        } else {
            require(done == &writer, "only the expected writer and reader can complete");
        }
    }
    report(1, "PASS: short TCP reads and writes, backpressure, independent progress, and recovery\n");
}

static void test_datagram(Io *io, PlatformHandle receiver, PlatformHandle sender,
                          uint16_t to, uint16_t from)
{
    uint8_t incoming[3], payload[] = {1, 2, 3, 4};
    IoOp read = {.kind = NET_RECV_DATAGRAM, .handle = receiver, .buffer = incoming, .size = sizeof incoming};
    IoOp send = {.kind = NET_SEND_DATAGRAM, .handle = sender, .buffer = payload, .size = sizeof payload,
                 .peer = {{127, 0, 0, 1}, to}};
    require(io_submit(io, &read) == IO_OK && read.state == IO_OP_WAITING, "wait for UDP datagram");
    transfer(io, &send, sizeof payload);
    require(next(io) == &read && read.status == IO_TRUNCATED, "report and discard oversized datagram");
    send.size = 2;
    require(io_submit(io, &read) == IO_OK, "reuse UDP operation after truncation");
    transfer(io, &send, 2);
    require(next(io) == &read && read.status == IO_OK && read.value == 2 &&
            incoming[0] == 1 && incoming[1] == 2 && read.peer.port == from &&
            read.peer.address[0] == 127 && read.peer.address[1] == 0 &&
            read.peer.address[2] == 0 && read.peer.address[3] == 1,
            "receive next datagram intact with its source endpoint");
}

static void test_lifetime(Runtime *runtime, Connection *a, Connection *b,
                          Pair b_pair, PlatformHandle udp, uint8_t *secret)
{
    Io *io = &runtime->io;
    uint8_t byte, datagram_byte, spare_byte = 0;
    secret[0] = 0xa5;
    IoOp cancel = {.kind = NET_RECV, .handle = b->handle, .buffer = secret, .size = 1};
    IoOp expires = {.kind = NET_RECV, .handle = a->handle, .buffer = &byte, .size = 1};
    IoOp datagram = {.kind = NET_RECV_DATAGRAM, .handle = udp, .buffer = &datagram_byte, .size = 1};
    IoOp spare = {.kind = NET_SEND, .handle = b->handle, .buffer = &spare_byte, .size = 1};
    require(io_submit(io, &cancel) == IO_OK && cancel.state == IO_OP_WAITING, "arm cancel target");
    IoOp *done = NULL;
    require(io_next(io, after_ms(2), &done) == IO_TIMEOUT && done == NULL &&
            cancel.state == IO_OP_WAITING, "wait deadline does not cancel the operation");
    expires.deadline = after_ms(50);
    require(io_submit(io, &expires) == IO_OK && expires.state == IO_OP_WAITING &&
            io_submit(io, &datagram) == IO_OK && datagram.state == IO_OP_WAITING,
            "arm deadline and datagram operations");
    require(io_submit(io, &spare) == IO_FULL && spare.state == IO_OP_IDLE,
            "full completion queue leaves rejected operation untouched");
    require(next(io) == &expires && expires.status == IO_TIMEOUT &&
            platform_now() >= expires.deadline, "operation deadline delivers its own timeout");
    require(runtime_release(runtime, b) == IO_BUSY && runtime_destroy(runtime) == IO_BUSY,
            "pending operation and active connections prevent teardown");
    require(io_cancel(io, &cancel) == IO_OK && io_cancel(io, &cancel) == IO_BUSY &&
            runtime_release(runtime, b) == IO_BUSY && secret[0] == 0xa5,
            "cancellation does not free buffers before delivery");
    require(next(io) == &cancel && cancel.status == IO_CANCELLED && cancel.value == 0,
            "deliver cancellation once");
    require(io_cancel(io, &datagram) == IO_OK && next(io) == &datagram &&
            datagram.status == IO_CANCELLED && io_next(io, 0, &done) == IO_IDLE,
            "drain remaining work without stale completions");
    require(platform_close(b_pair.client) == 0, "close the test peer");
    require(io_submit(io, &cancel) == IO_OK && next(io) == &cancel &&
            cancel.status == IO_EOF, "peer close becomes a connection-local EOF");
    require(runtime_release(runtime, b) == IO_OK, "release after last completion");
    report(1, "PASS: queue bound, operation and wait deadlines, cancellation, and EOF isolation\n");
}

#ifdef PQ_ASAN
__attribute__((noinline, optnone))
static void probe_read(const uint8_t *bytes, size_t index)
{
    volatile uint8_t observed = bytes[index];
    (void)observed;
}

static void probe_scratch(Arena *arena, char mode)
{
    uint8_t *first = arena_alloc(arena, 13, 1);
    size_t mark = arena->used;
    uint8_t *second = arena_alloc(arena, 21, 16);
    require(first && second && (uintptr_t)second % 16 == 0, "aligned adjacent live allocations");
    first[12] = 1;
    second[20] = 2;
    if (mode == 'a') probe_read(first, 13);
    require(arena_rewind(arena, mark) && first[12] == 1, "rewind preserves the earlier partial granule");
    if (mode == 'w') probe_read(second, 20);
    require(arena_alloc(arena, 21, 16) == second && second[20] == 0, "reused allocation unpoisoned and wiped");
    require(arena_rewind(arena, 0), "reset scratch probe");
}

static void probe_mapping(char mode)
{
    const size_t size = 13;
    PlatformResult mapping = platform_map(size);
    require(mapping.value > 0, "map a partial page");
    uint8_t *bytes = (uint8_t *)(uintptr_t)mapping.value;
    bytes[size - 1] = 1;
    probe_read(bytes, size - 1);
    if (mode == 'm') probe_read(bytes, size);
    require(platform_unmap(bytes, size) == 0, "unmap a partial page");
    if (mode == 'u') probe_read(bytes, size - 1);
}
#endif

_Noreturn void runtime_entry(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    Runtime runtime;
    size_t limit = 9 * platform_page_size();
    RuntimeConfig config = {2, BUFFER_BYTES, 1024, 3, limit - 1};
    require(runtime_init(&runtime, config) == IO_FULL, "reject a cap below the page-rounded footprint");
    config.memory_limit = limit;
    require(runtime_init(&runtime, config) == IO_OK && runtime.mapped_bytes == limit,
            "initialize a runtime within the aggregate mapping cap");
#ifdef PQ_ASAN
    char mode = argc > 1 ? argv[1][0] : 0;
    probe_mapping(mode);
    probe_scratch(&runtime.scratch, mode);
#endif
    uint8_t *scratch = arena_alloc(&runtime.scratch, 32, 16);
    require(scratch != NULL && !arena_alloc(&runtime.scratch, 1024, 16), "scratch capacity enforced");
    scratch[31] = 0xf0;
    require(arena_rewind(&runtime.scratch, 0) && arena_alloc(&runtime.scratch, 32, 16) == scratch &&
            scratch[31] == 0, "scratch is wiped and can be reused");

    uint16_t port = 0, to = 0, from = 0;
    PlatformHandle listener = opened(platform_bind_loopback(false, &port), "open loopback TCP listener");
    PlatformHandle udp = opened(platform_bind_loopback(true, &to), "open UDP receiver");
    PlatformHandle udp_peer = opened(platform_bind_loopback(true, &from), "open UDP sender");
    require(platform_bind_loopback(false, &port).value < 0, "duplicate listener bind reports failure");
    Pair a = connect_tcp(&runtime.io, listener, port), b = connect_tcp(&runtime.io, listener, port);
    Connection *first, *second;
    require(runtime_admit(&runtime, a.server, &first) == IO_OK, "admit first TCP connection");
    require(runtime_admit(&runtime, b.server, &second) == IO_OK, "admit second TCP connection");
    Pair extra = connect_tcp(&runtime.io, listener, port);
    Connection *reused;
    require(runtime_admit(&runtime, extra.server, &reused) == IO_FULL && reused == NULL,
            "reject a third active connection without taking its handle");
    uint8_t *bytes = arena_alloc(&first->arena, BUFFER_BYTES, 16);
    uint8_t *secret = arena_alloc(&second->arena, 1, 1);
    require(bytes && secret && !arena_alloc(&first->arena, 1, 1), "per-connection arena capacity");
#ifdef PQ_ASAN
    if (mode == 't') probe_read(bytes, BUFFER_BYTES);
#endif

    test_backpressure(&runtime.io, a, b, bytes);
    test_datagram(&runtime.io, udp, udp_peer, to, from);
    test_lifetime(&runtime, first, second, b, udp, secret);
#ifdef PQ_ASAN
    if (mode == 'f') probe_read(secret, 0);
    require(mode == 0, "expected the sanitizer to terminate this arena probe");
#endif
    require(runtime_admit(&runtime, extra.server, &reused) == IO_OK, "reuse released connection slot");
    uint8_t *fresh = arena_alloc(&reused->arena, 1, 1);
    require(fresh == secret && fresh[0] == 0, "reused connection storage has no stale secret");
    require(runtime_release(&runtime, reused) == IO_OK && runtime_release(&runtime, first) == IO_OK,
            "release remaining connections");
    require(platform_close(extra.client) == 0 && platform_close(a.client) == 0 &&
            platform_close(udp) == 0 && platform_close(udp_peer) == 0 && platform_close(listener) == 0,
            "close external handles");
    require(runtime_destroy(&runtime) == IO_OK, "close queue and unmap runtime storage");
    report(1, "PASS: UDP boundaries, aggregate and per-connection caps, and wiped arena reuse\n");
    darwin_call(D_EXIT, 0, 0, 0, 0, 0, 0);
    __builtin_trap();
}
