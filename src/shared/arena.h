#ifndef PQ_ARENA_H
#define PQ_ARENA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *base;
    size_t capacity;
    size_t used;
} Arena;

/* Single-owner, fixed span. NULL means invalid alignment or exhausted capacity.
 * Instrumented arenas require aligned, initially poisoned backing with a trailing
 * redzone. Redzones between allocations count against capacity. */
void *arena_alloc(Arena *arena, size_t size, size_t alignment);
/* A mark is arena->used. Rewind wipes all reclaimed bytes, including padding. */
bool arena_rewind(Arena *arena, size_t mark);

#endif
