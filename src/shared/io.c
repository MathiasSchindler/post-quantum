#include "io.h"

static bool writes(NetOperation kind)
{
    return kind == NET_SEND || kind == NET_SEND_DATAGRAM;
}

IoStatus io_init(Io *io, IoOp **slots, size_t depth)
{
    if (!slots || !depth) return IO_INVALID;
    PlatformResult queue = platform_queue();
    io->error = queue.error;
    if (queue.value < 0) return IO_BACKEND_ERROR;
    io->queue = (PlatformHandle)queue.value;
    io->slots = slots;
    io->depth = depth;
    io->used = 0;
    io->head = io->tail = NULL;
    for (size_t i = 0; i < depth; ++i) slots[i] = NULL;
    return IO_OK;
}

IoStatus io_destroy(Io *io)
{
    if (io->used) return IO_BUSY;
    if (io->queue == PLATFORM_INVALID) return IO_INVALID;
    io->error = platform_close(io->queue);
    io->queue = PLATFORM_INVALID;
    io->slots = NULL;
    io->depth = 0;
    return io->error ? IO_BACKEND_ERROR : IO_OK;
}

bool io_has_handle(const Io *io, PlatformHandle handle)
{
    for (size_t i = 0; i < io->depth; ++i)
        if (io->slots[i] && io->slots[i]->handle == handle) return true;
    return false;
}

static void complete(Io *io, IoOp *op, IoStatus status, uint64_t value, int error)
{
    op->state = IO_OP_READY;
    op->status = status;
    op->value = value;
    op->error = error;
    op->next = NULL;
    if (io->tail) io->tail->next = op;
    else io->head = op;
    io->tail = op;
}

static void attempt(Io *io, IoOp *op)
{
    if (op->deadline && platform_now() >= op->deadline) {
        complete(io, op, IO_TIMEOUT, 0, 0);
        return;
    }
    PlatformResult result = platform_transfer(op->handle, op->kind, op->buffer, op->size, &op->peer);
    if (result.value == PLATFORM_BLOCKED) {
        int error = platform_watch(io->queue, op->handle, writes(op->kind), op->slot + 1, true);
        if (error == 0) op->watched = true;
        else complete(io, op, IO_FAILED, 0, error);
    } else if (result.value == PLATFORM_TRUNCATED) {
        complete(io, op, IO_TRUNCATED, 0, 0);
    } else if (result.value < 0) {
        complete(io, op, IO_FAILED, 0, result.error);
    } else {
        IoStatus status = result.value == 0 && op->kind == NET_RECV ? IO_EOF : IO_OK;
        complete(io, op, status, (uint64_t)result.value, 0);
    }
}

IoStatus io_submit(Io *io, IoOp *op)
{
    if (io->queue == PLATFORM_INVALID || !op || op->handle == PLATFORM_INVALID ||
        (unsigned)op->kind > NET_SEND_DATAGRAM ||
        (op->kind != NET_ACCEPT && (!op->buffer || !op->size))) return IO_INVALID;
    if (op->state != IO_OP_IDLE && op->state != IO_OP_DONE) return IO_BUSY;
    if (io->used == io->depth) return IO_FULL;
    size_t slot = io->depth;
    for (size_t i = 0; i < io->depth; ++i) {
        IoOp *other = io->slots[i];
        if (!other) slot = i;
        else if (other->handle == op->handle && writes(other->kind) == writes(op->kind))
            return IO_BUSY;
    }
    op->slot = slot;
    op->state = IO_OP_WAITING;
    op->watched = false;
    io->slots[slot] = op;
    ++io->used;
    attempt(io, op);
    return IO_OK;
}

static IoStatus stop_waiting(Io *io, IoOp *op, IoStatus status)
{
    io->error = platform_watch(io->queue, op->handle, writes(op->kind), op->slot + 1, false);
    if (io->error) return IO_BACKEND_ERROR;
    op->watched = false;
    complete(io, op, status, 0, 0);
    return IO_OK;
}

IoStatus io_cancel(Io *io, IoOp *op)
{
    if (io->queue == PLATFORM_INVALID || !op || op->slot >= io->depth ||
        io->slots[op->slot] != op) return IO_INVALID;
    if (!op->watched) return IO_BUSY;
    return stop_waiting(io, op, IO_CANCELLED);
}

static IoStatus deliver(Io *io, IoOp **done)
{
    IoOp *op = io->head;
    io->head = op->next;
    if (!io->head) io->tail = NULL;
    io->slots[op->slot] = NULL;
    --io->used;
    op->next = NULL;
    op->state = IO_OP_DONE;
    *done = op;
    return IO_OK;
}

IoStatus io_next(Io *io, uint64_t deadline, IoOp **done)
{
    if (!done || io->queue == PLATFORM_INVALID) return IO_INVALID;
    *done = NULL;
    for (;;) {
        if (io->head) return deliver(io, done);
        if (!io->used) return IO_IDLE;
        uint64_t now = platform_now(), wake = deadline;
        for (size_t i = 0; i < io->depth; ++i) {
            IoOp *op = io->slots[i];
            if (!op || !op->deadline) continue;
            if (op->deadline <= now) {
                IoStatus status = stop_waiting(io, op, IO_TIMEOUT);
                if (status != IO_OK) return status;
                return deliver(io, done);
            }
            if (!wake || op->deadline < wake) wake = op->deadline;
        }
        if (deadline && now >= deadline) return IO_TIMEOUT;
        PlatformEvent event;
        PlatformResult result = platform_wait(io->queue, wake, &event);
        if (result.value < 0) {
            io->error = result.error;
            return IO_BACKEND_ERROR;
        }
        if (result.value == 0) continue;
        IoOp *op = event.key && event.key <= io->depth ? io->slots[event.key - 1] : NULL;
        if (!op || !op->watched || event.handle != op->handle || event.write != writes(op->kind)) {
            io->error = 0;
            return IO_BACKEND_ERROR;
        }
        op->watched = false;
        if (event.error) complete(io, op, IO_FAILED, 0, event.error);
        else attempt(io, op);
    }
}
