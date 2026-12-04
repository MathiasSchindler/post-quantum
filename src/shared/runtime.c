#include "runtime.h"
#ifdef PQ_ASAN
#include "../sanitizer/asan.h"
#endif

static bool aligned_size(size_t size, size_t alignment, size_t *rounded)
{
    size_t mask = alignment - 1;
    if (__builtin_add_overflow(size, mask, rounded)) return false;
    *rounded &= ~mask;
    return true;
}

IoStatus runtime_init(Runtime *runtime, RuntimeConfig config)
{
    if (!config.max_connections || !config.connection_bytes || !config.scratch_bytes ||
        !config.io_depth || !config.memory_limit) return IO_INVALID;
    const size_t alignment = _Alignof(max_align_t) > 16 ? _Alignof(max_align_t) : 16;
    size_t scratch_bytes = config.scratch_bytes, connection_bytes = config.connection_bytes;
#ifdef PQ_ASAN
    if (__builtin_add_overflow(scratch_bytes, ASAN_GRANULE, &scratch_bytes) ||
        __builtin_add_overflow(connection_bytes, ASAN_GRANULE, &connection_bytes)) return IO_FULL;
#endif
    size_t slots, connections, scratch, stride, pool, total;
    if (__builtin_mul_overflow(config.io_depth, sizeof(IoOp *), &slots) ||
        !aligned_size(slots, alignment, &slots) ||
        __builtin_mul_overflow(config.max_connections, sizeof(Connection), &connections) ||
        !aligned_size(connections, alignment, &connections) ||
        !aligned_size(scratch_bytes, alignment, &scratch) ||
        !aligned_size(connection_bytes, alignment, &stride) ||
        __builtin_mul_overflow(config.max_connections, stride, &pool) ||
        __builtin_add_overflow(slots, connections, &total) ||
        __builtin_add_overflow(total, scratch, &total) ||
        __builtin_add_overflow(total, pool, &total) ||
        !aligned_size(total, platform_page_size(), &total) ||
        total > config.memory_limit) return IO_FULL;

    PlatformResult mapping = platform_map(total);
    runtime->error = mapping.error;
    if (mapping.value < 0) return IO_BACKEND_ERROR;
    uint8_t *base = (void *)(uintptr_t)mapping.value;
    IoStatus result = io_init(&runtime->io, (IoOp **)(void *)base, config.io_depth);
    if (result != IO_OK) {
        int unmap_error = platform_unmap(base, total);
        runtime->error = unmap_error ? unmap_error : runtime->io.error;
        return result;
    }

    runtime->mapping = base;
    runtime->mapped_bytes = total;
    runtime->max_connections = config.max_connections;
    runtime->active = 0;
    runtime->connections = (Connection *)(void *)(base + slots);
    runtime->scratch = (Arena){base + slots + connections, config.scratch_bytes, 0};
#ifdef PQ_ASAN
    asan_buffer(runtime->scratch.base, scratch, 0, 0);
#endif
    uint8_t *data = base + slots + connections + scratch;
    for (size_t i = 0; i < runtime->max_connections; ++i) {
        Connection *connection = &runtime->connections[i];
        connection->handle = PLATFORM_INVALID;
        connection->arena = (Arena){data + i * stride, config.connection_bytes, 0};
#ifdef PQ_ASAN
        asan_buffer(connection->arena.base, stride, 0, 0);
#endif
        connection->active = false;
    }
    return IO_OK;
}

IoStatus runtime_admit(Runtime *runtime, PlatformHandle handle, Connection **connection)
{
    if (!connection) return IO_INVALID;
    *connection = NULL;
    if (!runtime->mapping || handle == PLATFORM_INVALID || handle == runtime->io.queue) return IO_INVALID;
    Connection *empty = NULL;
    for (size_t i = 0; i < runtime->max_connections; ++i) {
        Connection *slot = &runtime->connections[i];
        if (!slot->active) {
            if (!empty) empty = slot;
        } else if (slot->handle == handle) {
            return IO_BUSY;
        }
    }
    if (!empty) return IO_FULL;
    empty->handle = handle;
    empty->active = true;
    ++runtime->active;
    *connection = empty;
    return IO_OK;
}

IoStatus runtime_release(Runtime *runtime, Connection *connection)
{
    if (!runtime->mapping || !connection) return IO_INVALID;
    size_t i = 0;
    while (i < runtime->max_connections && &runtime->connections[i] != connection) ++i;
    if (i == runtime->max_connections || !connection->active) return IO_INVALID;
    if (io_has_handle(&runtime->io, connection->handle)) return IO_BUSY;

    if (!arena_rewind(&connection->arena, 0)) return IO_INVALID;
    runtime->error = platform_close(connection->handle);
    connection->handle = PLATFORM_INVALID;
    connection->active = false;
    --runtime->active;
    return runtime->error ? IO_BACKEND_ERROR : IO_OK;
}

IoStatus runtime_destroy(Runtime *runtime)
{
    if (!runtime->mapping) return IO_INVALID;
    if (runtime->active || runtime->io.used) return IO_BUSY;
    if (!arena_rewind(&runtime->scratch, 0)) return IO_INVALID;
    IoStatus result = io_destroy(&runtime->io);
    runtime->error = runtime->io.error;
    int unmap_error = platform_unmap(runtime->mapping, runtime->mapped_bytes);
    runtime->mapping = NULL;
    runtime->mapped_bytes = 0;
    runtime->connections = NULL;
    runtime->scratch = (Arena){0};
    if (unmap_error) {
        runtime->error = unmap_error;
        return IO_BACKEND_ERROR;
    }
    return result;
}
