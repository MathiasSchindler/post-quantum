#ifndef PQ_PLATFORM_H
#define PQ_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t PlatformHandle;
#define PLATFORM_INVALID UINT64_MAX

enum { PLATFORM_FAILED = -1, PLATFORM_BLOCKED = -2, PLATFORM_TRUNCATED = -3 };

typedef struct {
    int64_t value;
    int error;
} PlatformResult;

typedef struct {
    uint8_t address[4];
    uint16_t port;
} Endpoint;

typedef enum {
    NET_ACCEPT, NET_RECV, NET_SEND, NET_RECV_DATAGRAM, NET_SEND_DATAGRAM
} NetOperation;

typedef struct {
    size_t key;
    PlatformHandle handle;
    bool write;
    int error;
} PlatformEvent;

size_t platform_page_size(void);
PlatformResult platform_map(size_t size);
int platform_unmap(void *address, size_t size);
uint64_t platform_now(void);
PlatformResult platform_read_input(void *out, size_t size);
bool platform_write_output(bool error, const void *data, size_t size);
_Noreturn void platform_exit(int status);
/* Compatible with CryptoRandom.fill; does not use context or a fallback. */
bool platform_random(void *context, uint8_t *out, size_t size);
int platform_close(PlatformHandle handle);
/* Transient peer/network failures or temporary kernel resource exhaustion. */
bool platform_network_retryable(int error);
PlatformResult platform_bind_loopback(bool datagram, uint16_t *port);
PlatformResult platform_transfer(PlatformHandle handle, NetOperation kind, void *buffer,
                                 size_t size, Endpoint *peer);

PlatformResult platform_queue(void);
int platform_watch(PlatformHandle queue, PlatformHandle handle, bool write, size_t key, bool add);
/* One event or zero at the absolute deadline; zero as a deadline means no timeout. */
PlatformResult platform_wait(PlatformHandle queue, uint64_t deadline, PlatformEvent *event);

#endif
