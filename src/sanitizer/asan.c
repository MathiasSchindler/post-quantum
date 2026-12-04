#include "asan.h"
#include "darwin.h"

#include <stdbool.h>

enum { USER_POISON = 0xf7 };
static const uintptr_t app_limit = UINT64_C(1) << 40;
uintptr_t __asan_shadow_memory_dynamic_address;

static void write_error(const char *text, size_t size)
{
    while (size) {
        int64_t n = darwin_call(D_WRITE, 2, (uintptr_t)text, size, 0, 0, 0);
        if (n == -D_EINTR) continue;
        if (n <= 0) break;
        text += (size_t)n;
        size -= (size_t)n;
    }
}

static _Noreturn void stop(void)
{
    darwin_call(D_EXIT, 72, 0, 0, 0, 0, 0);
    __builtin_trap();
}

static _Noreturn void configuration_error(void)
{
    static const char message[] = "asan: unsupported address layout or invalid shadow range\n";
    write_error(message, sizeof message - 1);
    stop();
}

static void hex(char *out, uintptr_t value)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 2 * sizeof value; i; value >>= 4) out[--i] = digits[value & 15];
}

static _Noreturn void violation(bool store, uintptr_t address, size_t size, uintptr_t caller)
{
    char message[] = "asan: READ  address=0x0000000000000000 size=0x0000000000000000 pc=0x0000000000000000\n";
    if (store) { message[6] = 'W'; message[7] = 'R'; message[8] = 'I'; message[9] = 'T'; message[10] = 'E'; }
    hex(message + 22, address);
    hex(message + 46, size);
    hex(message + 68, caller);
    write_error(message, sizeof message - 1);
    stop();
}

void __asan_init(void)
{
    if (__asan_shadow_memory_dynamic_address) return;
    if ((uintptr_t)__builtin_frame_address(0) >= app_limit) configuration_error();
    int64_t mapping = darwin_call(D_MMAP, 0, app_limit / ASAN_GRANULE,
                                  D_PROT_READ | D_PROT_WRITE, D_MAP_PRIVATE_ANON, UINT64_MAX, 0);
    if (mapping <= 0) configuration_error();
    __asan_shadow_memory_dynamic_address = (uintptr_t)mapping;
}

/* No non-local unwinding: all noreturn paths terminate the process. */
void __asan_handle_no_return(void) {}

static uint8_t *shadow(uintptr_t address)
{
    return (uint8_t *)(__asan_shadow_memory_dynamic_address + address / ASAN_GRANULE);
}

static bool supported(uintptr_t start, size_t size)
{
    uintptr_t base = __asan_shadow_memory_dynamic_address;
    return base && start && start < app_limit && size <= app_limit - start &&
           (start >= base + app_limit / ASAN_GRANULE || start + size <= base);
}

static inline void access(uintptr_t start, size_t size, bool store, uintptr_t caller)
{
    if (!size) return;
    if (!supported(start, size)) violation(store, start, size, caller);
    uintptr_t end = start + size - 1;
    const uint8_t *cell = shadow(start), *last = shadow(end);
    while (cell < last) {
        if (*cell++) violation(store, start, size, caller);
    }
    if (*last && (*last >= ASAN_GRANULE || end % ASAN_GRANULE >= *last))
        violation(store, start, size, caller);
}

void asan_buffer(const void *base, size_t capacity, size_t offset, size_t live)
{
    uintptr_t start = (uintptr_t)base;
    if ((start | capacity | offset) % ASAN_GRANULE ||
        offset > capacity || live > capacity - offset || !supported(start, capacity))
        configuration_error();
    uint8_t *first = shadow(start);
    size_t i = 0;
    for (; i < offset / ASAN_GRANULE; ++i) first[i] = USER_POISON;
    for (size_t n = 0; n < live / ASAN_GRANULE; ++n) first[i++] = 0;
    if (live % ASAN_GRANULE) first[i++] = (uint8_t)(live % ASAN_GRANULE);
    for (; i < capacity / ASAN_GRANULE; ++i) first[i] = USER_POISON;
}

void asan_poison_tail(const void *base, size_t capacity, size_t offset)
{
    uintptr_t start = (uintptr_t)base;
    if ((start | capacity) % ASAN_GRANULE || offset > capacity || !supported(start, capacity))
        configuration_error();
    uint8_t *cells = shadow(start);
    size_t i = offset / ASAN_GRANULE;
    size_t prefix = offset % ASAN_GRANULE;
    if (prefix) {
        uint8_t previous = cells[i];
        if (!previous || (previous < ASAN_GRANULE && previous > prefix))
            cells[i] = (uint8_t)prefix;
        ++i;
    }
    for (; i < capacity / ASAN_GRANULE; ++i) cells[i] = USER_POISON;
}

void __asan_alloca_poison(uintptr_t address, size_t size)
{
    enum { REDZONE = 32 };
    size_t rounded, span;
    if (address < REDZONE || address % REDZONE ||
        __builtin_add_overflow(size, (size_t)REDZONE - 1, &rounded) ||
        __builtin_add_overflow(rounded & ~(size_t)(REDZONE - 1), (size_t)2 * REDZONE, &span))
        configuration_error();
    asan_buffer((const void *)(address - REDZONE), span, REDZONE, size);
}

void __asan_allocas_unpoison(uintptr_t top, uintptr_t bottom)
{
    if (!top) return;
    if (bottom < top) configuration_error();
    asan_buffer((const void *)top, bottom - top, 0, bottom - top);
}

typedef struct {
    uintptr_t address;
    size_t size, padded;
    uintptr_t name, module, dynamic_init, location, odr;
} AsanGlobal;

_Static_assert(sizeof(AsanGlobal) == 8 * sizeof(uintptr_t), "Clang ASan global descriptor ABI");

void __asan_version_mismatch_check_v8(void) {}

void __asan_register_globals(const AsanGlobal *globals, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const AsanGlobal *g = &globals[i];
        if (g->dynamic_init || g->size >= g->padded) configuration_error();
        asan_buffer((const void *)g->address, g->padded, 0, g->size);
    }
}

static void set_shadow(uintptr_t start, size_t size, uint8_t value)
{
    uintptr_t base = __asan_shadow_memory_dynamic_address;
    uintptr_t end = base + app_limit / ASAN_GRANULE;
    if (!base || start < base || start > end || size > end - start) configuration_error();
    uint8_t *bytes = (uint8_t *)start;
    for (size_t i = 0; i < size; ++i) bytes[i] = value;
}

#define SET_SHADOW(n) \
    void __asan_set_shadow_##n(uintptr_t p, size_t size) { set_shadow(p, size, 0x##n); }
SET_SHADOW(00)
SET_SHADOW(f1)
SET_SHADOW(f2)
SET_SHADOW(f3)
SET_SHADOW(f8)
#undef SET_SHADOW

#define CALLER ((uintptr_t)__builtin_return_address(0))
#define FIXED_ACCESS(n) \
    void __asan_load##n(uintptr_t p) { access(p, n, false, CALLER); } \
    void __asan_store##n(uintptr_t p) { access(p, n, true, CALLER); }
FIXED_ACCESS(1)
FIXED_ACCESS(2)
FIXED_ACCESS(4)
FIXED_ACCESS(8)
FIXED_ACCESS(16)
#undef FIXED_ACCESS

void __asan_loadN(uintptr_t p, size_t n) { access(p, n, false, CALLER); }
void __asan_storeN(uintptr_t p, size_t n) { access(p, n, true, CALLER); }

_Noreturn void __asan_report_load1(uintptr_t p) { violation(false, p, 1, CALLER); }
_Noreturn void __asan_report_load2(uintptr_t p) { violation(false, p, 2, CALLER); }
_Noreturn void __asan_report_load4(uintptr_t p) { violation(false, p, 4, CALLER); }
_Noreturn void __asan_report_load8(uintptr_t p) { violation(false, p, 8, CALLER); }
_Noreturn void __asan_report_load16(uintptr_t p) { violation(false, p, 16, CALLER); }
_Noreturn void __asan_report_store1(uintptr_t p) { violation(true, p, 1, CALLER); }
_Noreturn void __asan_report_store2(uintptr_t p) { violation(true, p, 2, CALLER); }
_Noreturn void __asan_report_store4(uintptr_t p) { violation(true, p, 4, CALLER); }
_Noreturn void __asan_report_store8(uintptr_t p) { violation(true, p, 8, CALLER); }
_Noreturn void __asan_report_store16(uintptr_t p) { violation(true, p, 16, CALLER); }
_Noreturn void __asan_report_load_n(uintptr_t p, size_t n) { violation(false, p, n, CALLER); }
_Noreturn void __asan_report_store_n(uintptr_t p, size_t n) { violation(true, p, n, CALLER); }

void *__asan_memcpy(void *dst, const void *src, size_t n)
{
    access((uintptr_t)src, n, false, CALLER);
    access((uintptr_t)dst, n, true, CALLER);
    uint8_t *d = dst;
    const uint8_t *s = src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *__asan_memmove(void *dst, const void *src, size_t n)
{
    uintptr_t from = (uintptr_t)src, to = (uintptr_t)dst;
    access(from, n, false, CALLER);
    access(to, n, true, CALLER);
    uint8_t *d = dst;
    const uint8_t *s = src;
    if (to <= from || to - from >= n)
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    else
        while (n) { --n; d[n] = s[n]; }
    return dst;
}

void *__asan_memset(void *dst, int value, size_t n)
{
    access((uintptr_t)dst, n, true, CALLER);
    uint8_t *d = dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)value;
    return dst;
}
