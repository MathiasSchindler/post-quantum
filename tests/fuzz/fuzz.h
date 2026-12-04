#ifndef PQ_FUZZ_H
#define PQ_FUZZ_H

#include "../macos-check.h"
#include "arch/platform.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { FUZZ_INPUT_MAX = 65536 };

/* A target consumes one input and reports whether it reached its "accepted" state.
 * Built-in seed 0 of every target must be accepted; the engine checks this at startup
 * so a broken fixture cannot silently turn a target into a shallow parser test. */
typedef struct {
    const char *name;
    size_t max;
    bool (*run)(const uint8_t *data, size_t size);
    size_t (*seed)(unsigned index, uint8_t *out, size_t cap);
    unsigned seeds;
} FuzzTarget;

typedef struct {
    uint8_t *map, *base, *data;
    size_t mapped, capacity, size;
} Guard;

extern const FuzzTarget fuzz_targets[];
extern const size_t fuzz_target_count;
extern bool fuzz_parity;

void fuzz_setup(void);
/* Resets all randomness for one execution so a saved input replays exactly. */
void fuzz_begin(uint64_t input_hash);
/* Harness choices such as fragmentation; derived from the input hash. */
uint64_t fuzz_next(void);
size_t fuzz_choose(size_t limit);

Guard guard_create(size_t size);
uint8_t *guard_prepare(Guard *g, size_t size);
void guard_check(const Guard *g);

#endif
