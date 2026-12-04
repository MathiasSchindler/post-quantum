#ifndef PQ_MACOS_CHECK_H
#define PQ_MACOS_CHECK_H

#include "darwin.h"

static void report(uint64_t fd, const char *text)
{
    size_t len = 0;
    while (text[len]) ++len;
    while (len) {
        int64_t size = darwin_call(D_WRITE, fd, (uintptr_t)text, len, 0, 0, 0);
        if (size == -D_EINTR) continue;
        if (size <= 0) {
            darwin_call(D_EXIT, 74, 0, 0, 0, 0, 0);
            __builtin_trap();
        }
        text += size;
        len -= (size_t)size;
    }
}

static void require(int condition, const char *label)
{
    if (condition) return;
    report(2, "FAIL: ");
    report(2, label);
    report(2, "\n");
    darwin_call(D_EXIT, 1, 0, 0, 0, 0, 0);
    __builtin_trap();
}

#endif
