#include "../platform.h"
#include "darwin.h"
#ifdef PQ_ASAN
#include "../../../sanitizer/asan.h"
#endif

static PlatformResult status(int64_t raw)
{
    if (raw >= 0) return (PlatformResult){raw, 0};
    return (PlatformResult){raw == -D_EAGAIN ? PLATFORM_BLOCKED : PLATFORM_FAILED, (int)-raw};
}

size_t platform_page_size(void) { return 16384; }
uint64_t platform_now(void) { return darwin_monotonic_ns(); }

PlatformResult platform_read_input(void *out, size_t size)
{
    int64_t result;
    do result = darwin_call(D_READ, 0, (uintptr_t)out, size, 0, 0, 0);
    while (result == -D_EINTR);
    return status(result);
}

bool platform_write_output(bool error, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    while (size) {
        int64_t n = darwin_call(D_WRITE, error ? 2 : 1, (uintptr_t)bytes, size, 0, 0, 0);
        if (n == -D_EINTR) continue;
        if (n <= 0) return false;
        bytes += (size_t)n;
        size -= (size_t)n;
    }
    return true;
}

_Noreturn void platform_exit(int code)
{
    darwin_call(D_EXIT, (uint32_t)code, 0, 0, 0, 0, 0);
    __builtin_trap();
}

bool platform_random(void *context, uint8_t *out, size_t size)
{
    (void)context;
    while (size) {
        size_t chunk = size > 256 ? 256 : size;
        int64_t result;
        do result = darwin_call(D_GETENTROPY, (uintptr_t)out, chunk, 0, 0, 0, 0);
        while (result == -D_EINTR);
        if (result != 0) return false;
        out += chunk;
        size -= chunk;
    }
    return true;
}

PlatformResult platform_map(size_t size)
{
#ifdef PQ_ASAN
    size_t mask = platform_page_size() - 1;
    if (size > SIZE_MAX - mask) return status(-D_EINVAL);
#endif
    PlatformResult result = status(darwin_call(D_MMAP, 0, size, D_PROT_READ | D_PROT_WRITE,
                                             D_MAP_PRIVATE_ANON, UINT64_MAX, 0));
#ifdef PQ_ASAN
    if (result.value >= 0)
        asan_buffer((void *)(uintptr_t)result.value, (size + mask) & ~mask, 0, size);
#endif
    return result;
}

int platform_unmap(void *address, size_t size)
{
#ifdef PQ_ASAN
    size_t mask = platform_page_size() - 1;
    if (size > SIZE_MAX - mask) return D_EINVAL;
#endif
    int error = status(darwin_call(D_MUNMAP, (uintptr_t)address, size, 0, 0, 0, 0)).error;
#ifdef PQ_ASAN
    if (!error) asan_buffer(address, (size + mask) & ~mask, 0, 0);
#endif
    return error;
}

int platform_close(PlatformHandle handle)
{
    return status(darwin_call(D_CLOSE, handle, 0, 0, 0, 0, 0)).error;
}

bool platform_network_retryable(int error)
{
    switch (error) {
    case D_EINTR: case D_EAGAIN: case D_ENOMEM: case D_ENFILE: case D_EMFILE:
    case D_EPIPE: case D_EMSGSIZE: case D_ENETDOWN: case D_ENETUNREACH: case D_ENETRESET:
    case D_ECONNABORTED: case D_ECONNRESET: case D_ENOBUFS: case D_ETIMEDOUT:
    case D_ECONNREFUSED: case D_EHOSTDOWN: case D_EHOSTUNREACH:
        return true;
    default:
        return false;
    }
}

static int64_t socket_option(PlatformHandle handle, uint64_t command, uint64_t argument)
{
    int64_t result;
    do result = darwin_call(D_FCNTL, handle, command, argument, 0, 0, 0);
    while (result == -D_EINTR);
    return result;
}

static int64_t configure_socket(PlatformHandle handle)
{
    int64_t result = socket_option(handle, D_F_GETFL, 0);
    if (result >= 0) result = socket_option(handle, D_F_SETFL, (uint64_t)result | D_O_NONBLOCK);
    if (result >= 0) result = socket_option(handle, D_F_SETNOSIGPIPE, 1);
    return result;
}

static struct DarwinSockaddrIn pack_endpoint(const Endpoint *peer)
{
    return (struct DarwinSockaddrIn){
        .length = sizeof(struct DarwinSockaddrIn), .family = D_AF_INET,
        .port = {(uint8_t)(peer->port >> 8), (uint8_t)peer->port},
        .address = {peer->address[0], peer->address[1], peer->address[2], peer->address[3]}
    };
}

static void unpack_endpoint(Endpoint *peer, const struct DarwinSockaddrIn *address)
{
    peer->port = (uint16_t)((uint16_t)address->port[0] << 8 | address->port[1]);
    for (size_t i = 0; i < sizeof peer->address; ++i) peer->address[i] = address->address[i];
}

PlatformResult platform_bind_loopback(bool datagram, uint16_t *port)
{
    Endpoint peer = {{127, 0, 0, 1}, *port};
    struct DarwinSockaddrIn address = pack_endpoint(&peer);
    uint32_t length = sizeof address;
    int64_t fd = darwin_call(D_SOCKET, D_AF_INET, datagram ? D_SOCK_DGRAM : D_SOCK_STREAM,
                             0, 0, 0, 0);
    if (fd < 0) return status(fd);
    PlatformHandle handle = (PlatformHandle)fd;
    int64_t result = configure_socket(handle);
    if (result == 0)
        result = darwin_call(D_BIND, handle, (uintptr_t)&address, length, 0, 0, 0);
    if (result == 0 && !datagram)
        result = darwin_call(D_LISTEN, handle, 16, 0, 0, 0, 0);
    if (result == 0)
        result = darwin_call(D_GETSOCKNAME, handle, (uintptr_t)&address, (uintptr_t)&length, 0, 0, 0);
    if (result == 0 && (length != sizeof address || address.family != D_AF_INET))
        result = -D_EINVAL;
    if (result < 0) {
        int close_error = platform_close(handle);
        return status(close_error ? -close_error : result);
    }
    unpack_endpoint(&peer, &address);
    *port = peer.port;
    return status(fd);
}

PlatformResult platform_transfer(PlatformHandle handle, NetOperation kind, void *buffer,
                                 size_t size, Endpoint *peer)
{
    int64_t result;
    do {
        switch (kind) {
        case NET_ACCEPT:
            result = darwin_call(D_ACCEPT, handle, 0, 0, 0, 0, 0);
            if (result >= 0) {
                PlatformHandle accepted = (PlatformHandle)result;
                int64_t setup = configure_socket(accepted);
                if (setup < 0) {
                    int close_error = platform_close(accepted);
                    return status(close_error ? -close_error : setup);
                }
            }
            break;
        case NET_RECV: case NET_SEND:
            result = darwin_call(kind == NET_RECV ? D_READ : D_WRITE, handle,
                                 (uintptr_t)buffer, size, 0, 0, 0);
            break;
        case NET_RECV_DATAGRAM: {
            struct DarwinSockaddrIn address;
            struct DarwinIovec iov = {buffer, size};
            struct DarwinMessage message = {&address, sizeof address, &iov, 1, NULL, 0, 0};
            result = darwin_call(D_RECVMSG, handle, (uintptr_t)&message, 0, 0, 0, 0);
            if (result >= 0) {
                if (message.flags & D_MSG_TRUNC) return (PlatformResult){PLATFORM_TRUNCATED, 0};
                if (message.name_len != sizeof address || address.family != D_AF_INET)
                    return status(-D_EINVAL);
                unpack_endpoint(peer, &address);
            }
            break;
        }
        case NET_SEND_DATAGRAM: {
            struct DarwinSockaddrIn address = pack_endpoint(peer);
            result = darwin_call(D_SENDTO, handle, (uintptr_t)buffer, size, 0,
                                 (uintptr_t)&address, sizeof address);
            break;
        }
        default:
            return status(-D_EINVAL);
        }
    } while (result == -D_EINTR);
    return status(result);
}

PlatformResult platform_queue(void)
{
    return status(darwin_call(D_KQUEUE, 0, 0, 0, 0, 0, 0));
}

int platform_watch(PlatformHandle queue, PlatformHandle handle, bool write, size_t key, bool add)
{
    struct DarwinKevent event = {
        .ident = handle, .filter = write ? D_EVFILT_WRITE : D_EVFILT_READ,
        .flags = add ? D_EV_ADD | D_EV_ONESHOT : D_EV_DELETE, .udata = (void *)(uintptr_t)key
    };
    int64_t result;
    do result = darwin_call(D_KEVENT, queue, (uintptr_t)&event, 1, 0, 0, 0);
    while (result == -D_EINTR);
    return status(result).error;
}

PlatformResult platform_wait(PlatformHandle queue, uint64_t deadline, PlatformEvent *event)
{
    struct DarwinKevent ready;
    int64_t result;
    do {
        struct DarwinTimespec timeout;
        if (deadline) {
            uint64_t now = platform_now();
            if (now == 0) return status(-D_EINVAL);
            if (now >= deadline) return status(0);
            uint64_t left = deadline - now;
            timeout.sec = (int64_t)(left / 1000000000u);
            timeout.nsec = (int64_t)(left % 1000000000u);
        }
        result = darwin_call(D_KEVENT, queue, 0, 0, (uintptr_t)&ready, 1,
                             deadline ? (uintptr_t)&timeout : 0);
    } while (result == -D_EINTR);
    if (result > 0) {
        event->key = (size_t)(uintptr_t)ready.udata;
        event->handle = ready.ident;
        event->write = ready.filter == D_EVFILT_WRITE;
        event->error = ready.flags & D_EV_ERROR ? (int)ready.data : 0;
    }
    return status(result);
}
