#include "darwin.h"

uint64_t darwin_monotonic_ns(void)
{
    uint64_t ticks, frequency;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(ticks) :: "memory");
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    if (frequency == 0) return 0;
    return ticks / frequency * 1000000000u +
           ticks % frequency * 1000000000u / frequency;
}
