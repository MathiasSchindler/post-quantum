#ifndef PQ_RUNTIME_H
#define PQ_RUNTIME_H

#include "arena.h"
#include "io.h"

typedef struct {
    size_t max_connections, connection_bytes, scratch_bytes, io_depth, memory_limit;
} RuntimeConfig;

typedef struct {
    PlatformHandle handle;
    Arena arena;
    bool active;
} Connection;

typedef struct {
    Io io;
    Arena scratch;
    Connection *connections;
    size_t max_connections, active;
    void *mapping;
    size_t mapped_bytes;
    int error;
} Runtime;

/* Use one owning event-loop thread; destroy only after a successful init.
 * The memory limit covers the page-rounded mapping (arenas, slots, and
 * connection state). Arena spans are aligned to at least 16 bytes. */
IoStatus runtime_init(Runtime *runtime, RuntimeConfig config);
IoStatus runtime_destroy(Runtime *runtime);
/* Transfers handle ownership only on success. */
IoStatus runtime_admit(Runtime *runtime, PlatformHandle handle, Connection **connection);
/* Use connection arena buffers only for that connection's ops. Do not rewind
 * storage referenced by outstanding ops, or use scratch for those ops.
 * Drain completions before release; the connection pointer then expires. */
IoStatus runtime_release(Runtime *runtime, Connection *connection);

#endif
