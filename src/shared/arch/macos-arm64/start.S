// Startup and syscall ABI adapted from Greenfield (CC0); see plan.md.
.section __TEXT,__text,regular,pure_instructions
.globl __start
.p2align 2
__start:
    hint #34
    mov x29, #0
    stp x0, x1, [sp, #-16]!
    bl _darwin_stack_init
#ifdef PQ_ASAN
    bl ___asan_init
    bl _pq_asan_register_image
#endif
    ldp x0, x1, [sp], #16
    bl _runtime_entry
    brk #1

.globl _darwin_call
.p2align 2
_darwin_call:
    hint #34
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0x80
    cneg x0, x0, cs
    ret
