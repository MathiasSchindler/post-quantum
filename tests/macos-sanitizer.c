#include "macos-check.h"
#include "../src/sanitizer/asan.h"

static volatile uint8_t global[10];

__attribute__((noinline, optnone))
static void global_probe(size_t index)
{
    global[9] = 9;
    require(global[index] == 9, "live global byte");
}

__attribute__((noinline, optnone))
static void literal_probe(size_t index)
{
    const volatile char *text = "fixture";
    require(text[index] == '\0', "live string terminator");
}

__attribute__((noinline, optnone))
static void stack_probe(size_t index)
{
    volatile uint8_t bytes[10];
    bytes[0] = 9;
    bytes[9] = bytes[0];
    require(bytes[index] == 9, "live stack byte");
}

__attribute__((noinline))
static void scope_probe(void)
{
    uint8_t *escaped;
    {
        uint8_t scoped[24];
        scoped[0] = 9;
        escaped = scoped;
        __asm__ volatile("" : "+r"(escaped) : : "memory");
    }
    require(*(volatile uint8_t *)escaped == 9, "read after stack lifetime");
}

__attribute__((noinline, optnone))
static void dynamic_probe(size_t size, size_t index)
{
    volatile uint8_t *bytes = __builtin_alloca(size);
    bytes[size - 1] = 9;
    require(bytes[index] == 9, "live dynamic stack byte");
}

__attribute__((noinline, optnone))
static void mapped_probe(uint8_t *bytes, char mode)
{
    asan_buffer(bytes, 32, 8, 13);
    volatile uint8_t *live = bytes + 8;
    live[0] = 7;
    live[12] = live[0];
    if (mode == 'l') require(bytes[7] == 0, "read before live span");
    if (mode == 'r') live[13] = 7;
    if (mode == 'm') __builtin_memset(bytes + 8, 7, 14);
    require(live[12] == 7, "last live byte in a partial granule");
    asan_buffer(bytes, 32, 0, 0);
    if (mode == 'p') live[0] = 7;
    asan_buffer(bytes, 32, 0, 32);
    __builtin_memset(bytes, 0, 32);
    require(live[0] == 0, "unpoisoned storage is reusable");
}

_Noreturn void runtime_entry(int argc, char **argv)
{
    char mode = argc > 1 ? argv[1][0] : 0;
    global_probe(mode == 'g' ? 10 : 9);
    literal_probe(mode == 'c' ? 8 : 7);
    if (mode == 'u') scope_probe();
    stack_probe(mode == 's' ? 10 : 9);
    dynamic_probe(19, mode == 'd' ? 19 : 18);
    dynamic_probe(32, 31);
    const size_t page = 16384;
    int64_t mapping = darwin_call(D_MMAP, 0, page, D_PROT_READ | D_PROT_WRITE,
                                  D_MAP_PRIVATE_ANON, UINT64_MAX, 0);
    require(mapping > 0, "map test buffer");
    mapped_probe((uint8_t *)(uintptr_t)mapping, mode);
    require(mode == 0, "expected the sanitizer to terminate this test");
    require(darwin_call(D_MUNMAP, (uint64_t)mapping, page, 0, 0, 0, 0) == 0, "unmap test buffer");
    report(1, "PASS: live stack, global and mapped buffer accesses\n");
    darwin_call(D_EXIT, 0, 0, 0, 0, 0, 0);
    __builtin_trap();
}
