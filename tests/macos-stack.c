#include "macos-check.h"
#include <stdbool.h>

extern uintptr_t __stack_chk_guard;

/* Keep a real stack object even when the complete test is optimized with LTO. */
__attribute__((noinline, optnone))
static void protected_probe(bool corrupt)
{
    volatile uint8_t bytes[32];
    bytes[0] = 0x5a;
    if (corrupt) __stack_chk_guard ^= 1;
    bytes[31] = bytes[0];
}

_Noreturn void runtime_entry(int argc, char **argv)
{
    (void)argv;
    require(__stack_chk_guard != 0, "stack guard seeded before C entry");
    protected_probe(argc > 1);
    require(argc == 1, "compiler must detect the corrupted stack canary");
    report(1, "PASS: seeded stack guard and protected function return\n");
    darwin_call(D_EXIT, 0, 0, 0, 0, 0, 0);
    __builtin_trap();
}
