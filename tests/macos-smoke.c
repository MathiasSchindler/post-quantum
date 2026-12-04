#include "macos-check.h"

static void close_fd(uint64_t fd)
{
    require(darwin_call(D_CLOSE, fd, 0, 0, 0, 0, 0) == 0, "close descriptor");
}

static void probe_vm(void)
{
    const size_t page = 16384;
    int64_t result = darwin_call(D_MMAP, 0, page, 0, D_MAP_PRIVATE_ANON, UINT64_MAX, 0);
    require(result > 0 && (uint64_t)result % page == 0, "mmap reserve");
    uint64_t address = (uint64_t)result;
    require(darwin_call(D_MPROTECT, address, page, D_PROT_READ | D_PROT_WRITE, 0, 0, 0) == 0,
            "mprotect read/write");
    volatile uint8_t *bytes = (volatile uint8_t *)(uintptr_t)address;
    bytes[0] = 0x5a;
    bytes[page - 1] = 0xa5;
    require(darwin_call(D_MPROTECT, address, page, D_PROT_READ, 0, 0, 0) == 0,
            "mprotect read-only");
    require(bytes[0] == 0x5a && bytes[page - 1] == 0xa5, "mapped page contents");
    require(darwin_call(D_MUNMAP, address, page, 0, 0, 0, 0) == 0, "munmap");
}

static void probe_clock(uint64_t queue)
{
    struct DarwinKevent event;
    const struct DarwinTimespec timeout = {0, 10000000};
    uint64_t before = darwin_monotonic_ns();
    require(before != 0, "monotonic clock available");
    require(darwin_call(D_KEVENT, queue, 0, 0, (uintptr_t)&event, 1,
                        (uintptr_t)&timeout) == 0, "kevent timed wait");
    uint64_t after = darwin_monotonic_ns();
    require(after >= before && after - before >= (uint64_t)timeout.nsec,
            "monotonic clock advanced across timed wait");
}

static void probe_entropy(void)
{
    uint8_t first[257], second[256];
    require(darwin_call(D_GETENTROPY, (uintptr_t)first, sizeof first, 0, 0, 0, 0)
            == -D_EINVAL, "getentropy rejects more than 256 bytes");
    require(darwin_call(D_GETENTROPY, (uintptr_t)first, sizeof second, 0, 0, 0, 0) == 0,
            "getentropy first read");
    require(darwin_call(D_GETENTROPY, (uintptr_t)second, sizeof second, 0, 0, 0, 0) == 0,
            "getentropy second read");
    unsigned difference = 0;
    for (size_t i = 0; i < sizeof second; ++i) difference |= first[i] ^ second[i];
    require(difference != 0, "entropy reads returned identical bytes");
}

static void set_nonblocking(uint64_t fd)
{
    int64_t flags = darwin_call(D_FCNTL, fd, D_F_GETFL, 0, 0, 0, 0);
    require(flags >= 0, "fcntl get flags");
    require(darwin_call(D_FCNTL, fd, D_F_SETFL, (uint64_t)flags | D_O_NONBLOCK, 0, 0, 0) == 0,
            "fcntl set nonblocking");
}

static uint64_t open_socket(uint64_t type)
{
    int64_t fd = darwin_call(D_SOCKET, D_AF_INET, type, 0, 0, 0, 0);
    require(fd >= 0, "socket");
    set_nonblocking((uint64_t)fd);
    return (uint64_t)fd;
}

static void bind_loopback(uint64_t fd, struct DarwinSockaddrIn *address)
{
    uint32_t length = sizeof *address;
    require(darwin_call(D_BIND, fd, (uintptr_t)address, length, 0, 0, 0) == 0,
            "bind 127.0.0.1");
    require(darwin_call(D_GETSOCKNAME, fd, (uintptr_t)address, (uintptr_t)&length, 0, 0, 0) == 0
            && length == sizeof *address && (address->port[0] || address->port[1]),
            "getsockname assigned an ephemeral port");
}

static void wait_ready(uint64_t queue, uint64_t fd, int16_t filter)
{
    struct DarwinKevent change = {.ident = fd, .filter = filter, .flags = D_EV_ADD | D_EV_ONESHOT};
    struct DarwinKevent event;
    const struct DarwinTimespec timeout = {1, 0};
    require(darwin_call(D_KEVENT, queue, (uintptr_t)&change, 1,
                        (uintptr_t)&event, 1, (uintptr_t)&timeout) == 1
            && event.ident == fd && event.filter == filter && !(event.flags & D_EV_ERROR),
            filter == D_EVFILT_READ ? "kevent readable socket" : "kevent writable socket");
}

static void send_and_receive(uint64_t queue, uint64_t sender, uint64_t receiver)
{
    const uint8_t sent = 0x5a;
    uint8_t received;
    wait_ready(queue, sender, D_EVFILT_WRITE);
    require(darwin_call(D_WRITE, sender, (uintptr_t)&sent, 1, 0, 0, 0) == 1, "socket write");
    wait_ready(queue, receiver, D_EVFILT_READ);
    require(darwin_call(D_READ, receiver, (uintptr_t)&received, 1, 0, 0, 0) == 1
            && received == sent, "socket read and byte comparison");
}

static void probe_socket(uint64_t queue, uint64_t type)
{
    struct DarwinSockaddrIn address = {
        .length = sizeof address, .family = D_AF_INET, .address = {127, 0, 0, 1}
    };
    uint64_t receiver = open_socket(type);
    uint64_t sender = open_socket(type);
    bind_loopback(receiver, &address);
    uint64_t peer = receiver;
    if (type == D_SOCK_STREAM) {
        require(darwin_call(D_LISTEN, receiver, 1, 0, 0, 0, 0) == 0, "TCP listen");
    }
    int64_t connected = darwin_call(D_CONNECT, sender, (uintptr_t)&address, sizeof address, 0, 0, 0);
    if (type == D_SOCK_STREAM) {
        require(connected == 0 || connected == -D_EINPROGRESS, "nonblocking TCP connect");
        wait_ready(queue, sender, D_EVFILT_WRITE);
        int32_t error = -1;
        uint32_t length = sizeof error;
        require(darwin_call(D_GETSOCKOPT, sender, D_SOL_SOCKET, D_SO_ERROR,
                            (uintptr_t)&error, (uintptr_t)&length, 0) == 0
                && length == sizeof error && error == 0, "TCP connect completion");
        wait_ready(queue, receiver, D_EVFILT_READ);
        int64_t fd = darwin_call(D_ACCEPT, receiver, 0, 0, 0, 0, 0);
        require(fd >= 0, "TCP accept");
        peer = (uint64_t)fd;
        set_nonblocking(peer);
    } else {
        require(connected == 0, "UDP connect");
    }
    send_and_receive(queue, sender, peer);
    if (peer != receiver) close_fd(peer);
    close_fd(sender);
    close_fd(receiver);
}

_Noreturn void runtime_entry(void)
{
    probe_vm();
    int64_t queue = darwin_call(D_KQUEUE, 0, 0, 0, 0, 0, 0);
    require(queue >= 0, "kqueue");
    probe_clock((uint64_t)queue);
    probe_entropy();
    probe_socket((uint64_t)queue, D_SOCK_STREAM);
    probe_socket((uint64_t)queue, D_SOCK_DGRAM);
    close_fd((uint64_t)queue);
    report(1, "PASS: virtual memory, monotonic clock, getentropy, kqueue TCP and UDP\n");
    darwin_call(D_EXIT, 0, 0, 0, 0, 0, 0);
    __builtin_trap();
}
