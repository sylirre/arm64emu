/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The entry of every signal handler the native tier installs (sigsys.c,
 * cng_sig_entry): the host context the monitor's code runs in, made on the
 * thread the signal interrupted, whatever that thread's own was.
 *
 * void cng_hentry(int sig, siginfo_t *si, void *uc)
 *   The kernel enters it with the three arguments, sp at its frame, and x30 at
 *   the restorer. The host context is the thread's own (thread.c,
 *   cng_hentry_ctx: a guest thread of ours has its libc's TCB and shadow call
 *   stack; any other thread the main thread's), found first, on the
 *   interrupted context -- which the C side that finds it does not depend on.
 *   TPIDR_EL0 is the one register of the interrupted context the frame does
 *   not carry: it is saved here, the host's put in its place, and the saved
 *   one put back on the way out -- by then, whatever the C side has left in
 *   the save slot, which is how an emulated execve hands the new program none
 *   and a tracer's NT_ARM_TLS write takes effect (sigsys.c, struct cng_tps).
 *   A seccomp trap's handler runs on this thread's scratch stack from the
 *   start (sigsys.c, cng_hentry_stack), so that the guest's own holds the
 *   kernel's frame and nothing else -- unless the frame went to an alternate
 *   stack of the guest's, which it leaves later. Any other signal's stays
 *   where the kernel put it: a guest's handler run from there may never come
 *   back.
 *   What is kept until then is in x19-x24, which are free here: the way out is
 *   rt_sigreturn, and it takes every register from the frame.
 *   x18 is the host's for the handler too, Bionic's shadow call stack, and
 *   comes back with the rest of the frame at sigreturn, as do the FP/SIMD
 *   registers, which the C side is free to spend.
 *   The sp it is made with is the frame's, but for a tag in it that an execve
 *   leaves the kernel refusing (sigsys.c, leave_by_frame).
 *   One way out is not rt_sigreturn: a sleep the signal cut short, which goes
 *   on from a record on the guest's stack (sigsys.c, "the rest of a sleep").
 *   cng_handler_run returns the record then, every signal blocked.
 *
 * The slot is a struct cng_tps on this stack, handed to cng_handler_run as its
 * fourth argument: {tp, prev, host} at its start, the rest the C side's. */
    .text
    .balign 16
    .global cng_hentry
    .type cng_hentry, %function
cng_hentry:
    hint    #34                     /* bti c: entered as if by blr */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x30
    mov     x23, sp
    mov     x24, xzr
    cmp     w0, #31                 /* a seccomp trap: SIGSYS, */
    b.ne    1f
    ldr     w9, [x1, #8]            /* si_code SYS_SECCOMP */
    cmp     w9, #1
    b.ne    1f
    mov     x0, x2
    bl      cng_hentry_stack        /* -> {top, its busy flag}, or {0, 0} */
    cbz     x0, 1f
    mov     sp, x0
    mov     x24, x1
1:  stp     x29, x22, [sp, #-64]!
    mov     x29, sp
    bl      cng_hentry_ctx          /* -> {tp, x18} */
    ldp     x10, x11, [x0]
    mrs     x9, tpidr_el0
    stp     x9, xzr, [sp, #16]      /* {tp, prev} */
    str     x10, [sp, #32]          /* host */
    msr     tpidr_el0, x10
    mov     x18, x11
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #16
    bl      cng_handler_run         /* -> {0, bits of sp}, or {a record, FP/SIMD} */
    ldr     x9, [sp, #16]
    msr     tpidr_el0, x9
    cbnz    x0, 3f
    mov     x30, x22
    bic     x23, x23, x1            /* a tag the kernel would not take */
    mov     sp, x23
    cbz     x24, 2f
    str     wzr, [x24]              /* off the stack: it is free again */
2:  ret
3:  mov     x19, x0                 /* not by sigreturn: gate.S */
    mov     x20, x1
    mov     sp, x23
    cbz     x24, 4f
    str     wzr, [x24]
4:  b       cng_bounce_again
    .size cng_hentry, . - cng_hentry

/* A handler of the guest's, called from one of ours (sigsys.c,
 * cng_sig_call_guest): out of the host context the entry above made, for as
 * long as it runs, and back into it.
 *   void cng_guest_handler(int sig, siginfo_t *si, void *uc, void *h,
 *                          struct cng_gcall *c)
 * Called with every signal blocked. The guest's thread pointer and x18 go in
 * and our slot for the interrupted one is taken down first, and only then the
 * guest's mask, so that a signal finds either our handler whole or the
 * guest's; the same the other way round after. A handler that leaves by a
 * longjmp leaves nothing of ours behind that says otherwise. What it does to
 * the thread pointer stays, as sigreturn does not put that back, and what it
 * does to the registers a function keeps does not reach ours: for the kernel
 * it need not keep them. The svcs are the host's own code's. */
#define GC_TP   0               /* struct cng_gcall (asserted in sigsys.c) */
#define GC_X18  8
#define GC_MASK 16
#define GC_SLOT 24
#define GC_TPS  32
    .global cng_guest_handler
    .type cng_guest_handler, %function
cng_guest_handler:
    hint    #34                     /* bti c */
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     d8, d9, [sp, #96]
    stp     d10, d11, [sp, #112]
    stp     d12, d13, [sp, #128]
    stp     d14, d15, [sp, #144]
    mrs     x9, tpidr_el0
    stp     x9, x18, [sp, #160]
    str     x4, [sp, #176]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ldp     x9, x18, [x4, #GC_TP]
    msr     tpidr_el0, x9
    ldr     x9, [x4, #GC_SLOT]
    str     xzr, [x9]
    mov     x0, #2                  /* SIG_SETMASK */
    add     x1, x4, #GC_MASK
    mov     x2, #0
    mov     x3, #8
    mov     x8, #135                /* __NR_rt_sigprocmask */
    svc     #0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    blr     x22
    mov     x9, #-1                 /* every signal */
    str     x9, [sp, #184]
    mov     x0, #2
    add     x1, sp, #184
    mov     x2, #0
    mov     x3, #8
    mov     x8, #135
    svc     #0
    ldr     x4, [sp, #176]
    mrs     x9, tpidr_el0
    str     x9, [x4, #GC_TP]
    ldp     x9, x10, [x4, #GC_SLOT]
    str     x10, [x9]
    ldp     x9, x18, [sp, #160]
    msr     tpidr_el0, x9
    ldp     d14, d15, [sp, #144]
    ldp     d12, d13, [sp, #128]
    ldp     d10, d11, [sp, #112]
    ldp     d8, d9, [sp, #96]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
    .size cng_guest_handler, . - cng_guest_handler

/* A context to come back to, and the way back (thread.c: a guest thread's
 * exit unwinds to its start routine).
 *   long cng_ctx_save(struct cng_ctx *c): 0, and 1 when cng_ctx_jump(c) comes
 *     back to it -- with the callee-saved registers, sp, and x18 as they were.
 *   void cng_ctx_jump(const struct cng_ctx *c): never returns.
 * The context is 22 words: x19..x30, sp, x18, d8..d15. */
    .global cng_ctx_save
    .type cng_ctx_save, %function
cng_ctx_save:
    hint    #34
    stp     x19, x20, [x0, #0]
    stp     x21, x22, [x0, #16]
    stp     x23, x24, [x0, #32]
    stp     x25, x26, [x0, #48]
    stp     x27, x28, [x0, #64]
    stp     x29, x30, [x0, #80]
    mov     x9, sp
    stp     x9, x18, [x0, #96]
    stp     d8, d9, [x0, #112]
    stp     d10, d11, [x0, #128]
    stp     d12, d13, [x0, #144]
    stp     d14, d15, [x0, #160]
    mov     x0, #0
    ret
    .size cng_ctx_save, . - cng_ctx_save

    .global cng_ctx_jump
    .type cng_ctx_jump, %function
cng_ctx_jump:
    hint    #34
    ldp     x19, x20, [x0, #0]
    ldp     x21, x22, [x0, #16]
    ldp     x23, x24, [x0, #32]
    ldp     x25, x26, [x0, #48]
    ldp     x27, x28, [x0, #64]
    ldp     x29, x30, [x0, #80]
    ldp     x9, x18, [x0, #96]
    mov     sp, x9
    ldp     d8, d9, [x0, #112]
    ldp     d10, d11, [x0, #128]
    ldp     d12, d13, [x0, #144]
    ldp     d14, d15, [x0, #160]
    mov     x0, #1
    ret
    .size cng_ctx_jump, . - cng_ctx_jump

/* void cng_thread_enter(void *frame, unsigned long tp)
 *   Into the guest (thread.c): the guest's thread pointer in the register,
 *   and rt_sigreturn on the frame built for it, which sets everything else.
 *   The svc is the host's own code's, which the filters let through. */
    .global cng_thread_enter
    .type cng_thread_enter, %function
cng_thread_enter:
    hint    #34
    msr     tpidr_el0, x1
    mov     sp, x0
    mov     x8, #139                /* __NR_rt_sigreturn */
    svc     #0
    brk     #0
    .size cng_thread_enter, . - cng_thread_enter

    .section .note.GNU-stack,"",%progbits
