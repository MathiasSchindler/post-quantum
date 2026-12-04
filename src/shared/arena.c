#include "arena.h"
#ifdef PQ_ASAN
#include "../sanitizer/asan.h"
#endif

void *arena_alloc(Arena *arena, size_t size, size_t alignment)
{
    if (!size || !alignment || (alignment & (alignment - 1)) || arena->used > arena->capacity)
        return NULL;
    size_t start = arena->used;
#ifdef PQ_ASAN
    if (alignment < ASAN_GRANULE) alignment = ASAN_GRANULE;
    if (start) {
        if (arena->capacity - start < ASAN_GRANULE) return NULL;
        start += ASAN_GRANULE;
    }
#endif
    uintptr_t address = (uintptr_t)(arena->base + start);
    size_t padding = (size_t)((0 - address) & (alignment - 1));
    size_t remaining = arena->capacity - start;
    if (padding > remaining || size > remaining - padding) return NULL;
    void *result = arena->base + start + padding;
#ifdef PQ_ASAN
    size_t rounded = (size + ASAN_GRANULE - 1) & ~(size_t)(ASAN_GRANULE - 1);
    asan_buffer(result, rounded, 0, size);
#endif
    arena->used = start + padding + size;
    return result;
}

#ifdef PQ_ASAN
__attribute__((no_sanitize("address")))
static void wipe_poisoned(volatile uint8_t *bytes, size_t end, size_t mark)
{
    while (end > mark) bytes[--end] = 0;
}
#endif

bool arena_rewind(Arena *arena, size_t mark)
{
    if (mark > arena->used || arena->used > arena->capacity) return false;
#ifdef PQ_ASAN
    if (mark != arena->used) {
        size_t end = (arena->used + ASAN_GRANULE - 1) & ~(size_t)(ASAN_GRANULE - 1);
        wipe_poisoned(arena->base, arena->used, mark);
        asan_poison_tail(arena->base, end, mark);
        arena->used = mark;
    }
#else
    volatile uint8_t *bytes = arena->base;
    while (arena->used > mark) bytes[--arena->used] = 0;
#endif
    return true;
}
