#include "darwin.h"

uintptr_t __stack_chk_guard;

__attribute__((no_stack_protector))
static _Noreturn void stack_exit(const char *message, size_t size, uint64_t code)
{
    while (size) {
        int64_t n = darwin_call(D_WRITE, 2, (uintptr_t)message, size, 0, 0, 0);
        if (n == -D_EINTR) continue;
        if (n <= 0) break;
        message += (size_t)n;
        size -= (size_t)n;
    }
    darwin_call(D_EXIT, code, 0, 0, 0, 0, 0);
    __builtin_trap();
}

__attribute__((no_stack_protector, noinline))
void darwin_stack_init(void)
{
    int64_t result;
    do result = darwin_call(D_GETENTROPY, (uintptr_t)&__stack_chk_guard,
                            sizeof __stack_chk_guard, 0, 0, 0, 0);
    while (result == -D_EINTR);
    if (result != 0 || !__stack_chk_guard) {
        static const char message[] = "fatal: stack guard entropy unavailable\n";
        stack_exit(message, sizeof message - 1, 71);
    }
}

__attribute__((no_stack_protector, noinline))
_Noreturn void __stack_chk_fail(void)
{
    static const char message[] = "fatal: stack corruption detected\n";
    stack_exit(message, sizeof message - 1, 70);
}
