#ifndef PQ_IO_H
#define PQ_IO_H

#include "arch/platform.h"

typedef enum {
    IO_OK, IO_IDLE, IO_FULL, IO_BUSY, IO_INVALID, IO_CANCELLED, IO_TIMEOUT, IO_EOF,
    IO_TRUNCATED, IO_FAILED, IO_BACKEND_ERROR
} IoStatus;

typedef enum { IO_OP_IDLE, IO_OP_WAITING, IO_OP_READY, IO_OP_DONE } IoState;

typedef struct IoOp IoOp;
struct IoOp {
    NetOperation kind;
    PlatformHandle handle;
    void *buffer;
    size_t size;
    Endpoint peer;
    uint64_t deadline;  /* Absolute monotonic nanoseconds, or zero. */

    IoState state;
    IoStatus status;
    uint64_t value;     /* Accepted handle or transferred byte count. */
    int error;

    size_t slot;
    bool watched;
    IoOp *next;
};

typedef struct {
    PlatformHandle queue;
    IoOp **slots;
    size_t depth, used;
    IoOp *head, *tail;
    int error;
} Io;

IoStatus io_init(Io *io, IoOp **slots, size_t depth);
IoStatus io_destroy(Io *io);
/* On IO_OK, the op and its buffer stay owned by Io until io_next delivers it.
 * A stream completion reports one transfer, which can be short. */
IoStatus io_submit(Io *io, IoOp *op);
/* Cancels only a waiting operation; an already queued result is not replaced. */
IoStatus io_cancel(Io *io, IoOp *op);
/* IO_OK delivers one op with its own status. IO_TIMEOUT here delivers no op. */
IoStatus io_next(Io *io, uint64_t deadline, IoOp **done);
bool io_has_handle(const Io *io, PlatformHandle handle);

#endif
