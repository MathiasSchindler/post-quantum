#ifndef PQ_DARWIN_H
#define PQ_DARWIN_H

#include <stddef.h>
#include <stdint.h>

enum {
    D_EXIT = 1, D_READ = 3, D_WRITE = 4, D_CLOSE = 6,
    D_RECVMSG = 27, D_ACCEPT = 30, D_GETSOCKNAME = 32, D_MUNMAP = 73, D_MPROTECT = 74,
    D_FCNTL = 92, D_SOCKET = 97, D_CONNECT = 98, D_BIND = 104, D_LISTEN = 106,
    D_SETSOCKOPT = 105, D_GETSOCKOPT = 118, D_SENDTO = 133, D_MMAP = 197,
    D_KQUEUE = 362, D_KEVENT = 363,
    D_GETENTROPY = 500,
    D_EINTR = 4, D_EINVAL = 22, D_EAGAIN = 35, D_EINPROGRESS = 36,
    D_ENOMEM = 12, D_ENFILE = 23, D_EMFILE = 24, D_EPIPE = 32, D_EMSGSIZE = 40,
    D_ENETDOWN = 50, D_ENETUNREACH = 51, D_ENETRESET = 52, D_ECONNABORTED = 53,
    D_ECONNRESET = 54, D_ENOBUFS = 55, D_ETIMEDOUT = 60, D_ECONNREFUSED = 61,
    D_EHOSTDOWN = 64, D_EHOSTUNREACH = 65,
    D_AF_INET = 2, D_SOCK_STREAM = 1, D_SOCK_DGRAM = 2,
    D_SOL_SOCKET = 0xffff, D_SO_SNDBUF = 0x1001, D_SO_RCVBUF = 0x1002, D_SO_ERROR = 0x1007,
    D_F_GETFL = 3, D_F_SETFL = 4, D_O_NONBLOCK = 4, D_F_SETNOSIGPIPE = 73,
    D_MSG_TRUNC = 0x10,
    D_PROT_READ = 1, D_PROT_WRITE = 2, D_MAP_PRIVATE_ANON = 0x1002,
    D_EVFILT_READ = -1, D_EVFILT_WRITE = -2, D_EV_ADD = 1, D_EV_DELETE = 2,
    D_EV_ONESHOT = 0x10, D_EV_ERROR = 0x4000
};

struct DarwinSockaddrIn {
    uint8_t length, family;
    uint8_t port[2], address[4], padding[8];
};

struct DarwinKevent {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    void *udata;
};

struct DarwinTimespec { int64_t sec, nsec; };
struct DarwinIovec { void *base; size_t len; };
struct DarwinMessage {
    struct DarwinSockaddrIn *name;
    uint32_t name_len;
    struct DarwinIovec *iov;
    int32_t iov_len;
    void *control;
    uint32_t control_len;
    int32_t flags;
};

_Static_assert(sizeof(struct DarwinSockaddrIn) == 16 &&
               offsetof(struct DarwinSockaddrIn, address) == 4, "Darwin sockaddr_in ABI");
_Static_assert(sizeof(struct DarwinKevent) == 32 &&
               offsetof(struct DarwinKevent, data) == 16, "Darwin kevent ABI");
_Static_assert(sizeof(struct DarwinTimespec) == 16, "Darwin timespec ABI");
_Static_assert(sizeof(struct DarwinMessage) == 48 &&
               offsetof(struct DarwinMessage, flags) == 44, "Darwin msghdr ABI");

int64_t darwin_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c,
                    uint64_t d, uint64_t e, uint64_t f);
uint64_t darwin_monotonic_ns(void);

#endif
