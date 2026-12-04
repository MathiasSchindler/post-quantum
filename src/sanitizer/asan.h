#ifndef PQ_ASAN_H
#define PQ_ASAN_H

#include <stddef.h>

enum { ASAN_GRANULE = 8 };

/* Restrict a shadow-granule-aligned buffer to [offset, offset + live).
 * Passing offset=0 and live=capacity makes the whole buffer accessible. */
void asan_buffer(const void *base, size_t capacity, size_t offset, size_t live);
/* Poison [offset, capacity), without changing poison below offset. */
void asan_poison_tail(const void *base, size_t capacity, size_t offset);

#endif
