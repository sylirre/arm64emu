/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* SIGSYS handler + signal installation.
 *
 * On a seccomp RET_TRAP the kernel delivers SIGSYS with the interrupted
 * context: args in x0..x5, syscall nr in x8, and pc already advanced past the
 * svc. We emulate the syscall (translating paths) and write the result into x0;
 * on return the restorer runs rt_sigreturn and the guest continues.
 */
#include "cng/broker.h" /* cng_broker_env: the monitor calls no getenv */
#include "cng/loader.h"
#include "cng/monitor.h"
#include "cng/pin.h"
#include "cng/procreg.h"
#include "cng/ptrace.h"
#include "cng/rt.h"
#include "cng/seccomp.h"
#include "cng/shm.h"
#include "cng/syscall.h"
#include "cng/uapi.h"
#include "cng/ucontext.h"

/* Kernel struct sigaction for AArch64 (generic layout). */
struct cng_ksigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    cng_sigset_t mask;
};

extern void cng_sigrestore(void); /* monitor/sig.S */

int cng_sig_install(int signo, cng_sighandler_t h) {
    struct cng_ksigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = cng_sig_entry(signo, h);
    /* SA_NODEFER keeps SIGSYS unmasked inside the handler: when we re-issue a
     * translated syscall through the gate and Android's own seccomp filter
     * blocks it, a *nested* SIGSYS must be deliverable (a masked seccomp SIGSYS
     * force-kills). The nested trap is caught by the gate-net below.
     *
     * SA_ONSTACK delivers the signal on the thread's registered alt-stack. This
     * matters for small-stack guests: the kernel pushes the ~4.5 KiB signal
     * frame (siginfo + ucontext incl. the FP/SVE reserved area) onto the
     * interrupted stack *before* our handler can switch to its scratch stack, so
     * on Go's ~8 KiB goroutine stacks that delivery alone overflows. Go (and any
     * runtime that calls sigaltstack) provides a per-thread alt-stack; where none
     * is registered the flag is a no-op and delivery uses the (large) normal
     * stack, as before. The heavy dispatcher still runs on our own scratch
     * stack — the alt-stack only has to hold the frame + handler prologue. */
    sa.flags = CNG_SA_SIGINFO | CNG_SA_RESTORER | CNG_SA_RESTART |
               CNG_SA_NODEFER | CNG_SA_ONSTACK;
    /* Mask every other signal for the duration of the handler. With SA_ONSTACK
     * the kernel delivers our frame on the alt-stack; we then switch SP to the
     * scratch stack, leaving that frame behind on the alt-stack. If another
     * signal (notably Go's very frequent SIGURG async-preemption) were delivered
     * while we run on the scratch stack, the kernel — seeing SP no longer on the
     * alt-stack — would place its frame at the alt-stack top, clobbering our
     * abandoned frame; returning through it then crashes/corrupts. Blocking all
     * signals during the handler closes that window (they queue and fire on
     * sigreturn). SIGSYS stays unmasked (SA_NODEFER) so the gate-net can still
     * catch a nested trap; our own re-issues avoid Android-blocked syscalls via
     * the block-list, so a nested SIGSYS does not arise in practice. The cost
     * is that nothing reaches a call made in here, which is why a call that
     * can block is not made in here at all (the bounce, below). */
    sa.mask.sig[0] = ~0UL & ~(1UL << (CNG_SIGSYS - 1));
    sa.restorer = (void *)cng_sigrestore;
    long r = cng_syscall6(signo, (long)&sa, 0, sizeof(cng_sigset_t), 0, 0,
                          __NR_rt_sigaction);
    return (int)r;
}

/* ---- the mask-taking waits ------------------------------------------------
 *
 * rt_sigsuspend, rt_sigtimedwait, ppoll, pselect6, epoll_pwait and
 * epoll_pwait2 install a signal mask of the caller's for their duration. The
 * mask is a guest sigset, and a guest sigset can name SIGSYS — sigfillset()
 * does — which no guest thread may ever have blocked: a thread parked in
 * ppoll(&fullmask) could not be reached by the de_thread an emulated execve
 * on another thread needs, and the exec would wait for it as long as the
 * poll lasted. So these are trapped when they carry a mask (the filter tests
 * the argument; a plain poll or epoll_wait, which is what libc's
 * poll()/epoll_wait() are, never traps), and SIGSYS is taken out of the copy
 * the kernel is handed.
 *
 * The handler cannot run them itself, though. It runs with every other
 * signal blocked — the kernel would install the guest's mask for the wait,
 * and every guest signal that arrived would then run its handler nested
 * inside ours, on our stack, free to siglongjmp out and leave the outer
 * frame and the scratch-stack bookkeeping behind. So the wait is bounced: the
 * guest's registers are saved into a record on the guest's own stack below
 * sp, the mask argument is pointed at the stripped copy in that record, and
 * the frame is set to resume at the gate's own svc (cng_bounce_wait) with sp
 * lowered past the record. sigreturn then runs the wait in the guest's own
 * context, on the guest's own mask, with the guest's handlers delivered
 * where they belong; the svc after it traps (cng_bounce_svc_end), and the
 * handler puts the registers back from the record and resumes the guest
 * after its own svc with the wait's result. Two traps per masked wait.
 *
 * The masked waits were the first calls bounced, and not the last: every
 * trapped call that can block has the same problem in the handler, with the
 * guest's mask or without one. Run there, it cannot be interrupted by anything
 * but SIGKILL — a server in accept() ignored SIGTERM and ^C until a
 * connection came, a FIFO open until the other end did, and a ptrace attach
 * hung its tracer, since the kick is masked too. So the dispatcher answers
 * such a call with a request to be bounced (CNG_EBOUNCE_*, see monitor.h), and
 * it is, in one of two ways. One the dispatcher would make exactly as the
 * guest made it — a tracee's read(), a recv on an inet socket — runs from
 * cng_bounce_wait like a wait, its own registers in place (BOUNCE_RAW). One
 * that has paths or socket addresses to translate runs the dispatcher itself
 * from guest context (BOUNCE_DISP): sigreturn resumes at cng_bounce_dispatch,
 * which calls into it with the record as the register file, and the
 * completion trap puts the registers back from the record, result and all. Either way the call blocks
 * on the guest's own mask, and a signal ends or restarts it by the kernel's
 * own rules. A wait for children the kernel can answer runs as it stands too
 * (BOUNCE_CHILD), with its thread put down as being in it (ptrace.c, "a wait,
 * and who makes it"); and so does the rest of a sleep a handler of ours cut
 * short, as the kernel's restart of it (BOUNCE_AGAIN, below). */
struct cng_bounce {
    unsigned long magic;
    /* Where cng_bounce_dispatch runs the dispatch (BOUNCE_DISP), read by the
     * assembly at these offsets: the top of a stack of ours (0: none, run in
     * place), the busy flag of the slot it is (0: a stack mapped for the
     * call), and that mapping's extent, given back after. */
    unsigned long stk, busyp, temp, templen;
    unsigned long long regs[31], sp, pc, pstate; /* a struct cng_uregs */
    unsigned long set;    /* the stripped sigset */
    unsigned long sel[2]; /* pselect6's {sigset *, size} */
    long nr;              /* the call made, which a tracer may have redirected */
    int kind;             /* BOUNCE_* */
    int owed;             /* its entry stop was reported: an exit stop is owed */
    unsigned long long orig_x0; /* x0 as the trap found it, before the entry
                                 * stop: what a restart is made with */
    unsigned long prev;   /* BOUNCE_CHILD: the record of the wait it is made
                           * inside of, by a handler of the guest's; or 0 */
    struct cng_timespec until; /* BOUNCE_WAIT: when the wait ends, by
                                * CLOCK_MONOTONIC, where what is left of it is
                                * told nobody (0: never, or not asked) */
    struct cng_timespec left;  /* ...and that, for the call made again */
};
#define CNG_BOUNCE_MAGIC 0x636e67426f756e63UL
_Static_assert(__builtin_offsetof(struct cng_bounce, stk) == 8 &&
                   __builtin_offsetof(struct cng_bounce, busyp) == 16 &&
                   __builtin_offsetof(struct cng_bounce, temp) == 24 &&
                   __builtin_offsetof(struct cng_bounce, templen) == 32 &&
                   __builtin_offsetof(struct cng_bounce, regs) == 40 &&
                   __builtin_offsetof(struct cng_bounce, set) == 312,
               "rt/gate.S reads these at fixed offsets");
#define BOUNCE_WAIT 0 /* a mask-taking wait, its mask the record's copy */
#define BOUNCE_RAW  1 /* the guest's call as it stands */
#define BOUNCE_DISP 2 /* the dispatch, from guest context */
#define BOUNCE_CHILD 3 /* a wait for children, as it stands */
#define BOUNCE_AGAIN 4 /* the rest of a sleep, its mask in `set` */

/* Where the record goes: below the guest's sp, 16-aligned as sp must be. */
static unsigned long bounce_rec(const struct cng_ucontext *uc) {
    return (uc->uc_mcontext.sp - sizeof(struct cng_bounce)) & ~15UL;
}

/* The record of the guest's registers as the frame has them. */
static void bounce_fill(struct cng_bounce *b, const struct cng_ucontext *uc,
                        int kind, long nr) {
    memset(b, 0, sizeof *b);
    b->magic = CNG_BOUNCE_MAGIC;
    b->kind = kind;
    b->nr = nr;
    b->owed = cng_pt_entry_owed();
    b->orig_x0 = cng_pt_orig_x0(uc->uc_mcontext.regs[0]);
    for (int i = 0; i < 31; i++)
        b->regs[i] = uc->uc_mcontext.regs[i];
    b->sp = uc->uc_mcontext.sp;
    b->pc = uc->uc_mcontext.pc;
    b->pstate = uc->uc_mcontext.pstate;
}

static void bounce_stack(struct cng_bounce *b);
static void scr_temp_free(unsigned long base);

/* A bounce of the guest's own call (BOUNCE_RAW, and BOUNCE_CHILD, made inside
 * of the wait at `prev`) or of its dispatch (BOUNCE_DISP). 0 when there is no
 * room below the guest's sp, and the caller makes the call in the handler, as
 * every call was made before. */
static int bounce_call(struct cng_ucontext *uc, long nr, int kind,
                       unsigned long prev) {
    struct cng_bounce b;
    bounce_fill(&b, uc, kind, nr);
    b.prev = prev;
    if (kind == BOUNCE_DISP)
        bounce_stack(&b);
    unsigned long rec = bounce_rec(uc);
    if (cng_user_copyout((void *)rec, &b, sizeof b) < 0) {
        if (b.temp)
            scr_temp_free(b.temp + cng_page_size);
        return 0;
    }
    uc->uc_mcontext.sp = rec;
    if (kind != BOUNCE_DISP) {
        uc->uc_mcontext.regs[8] = (unsigned long long)nr;
        uc->uc_mcontext.pc = (unsigned long long)(unsigned long)cng_bounce_wait;
    } else {
        uc->uc_mcontext.pc =
            (unsigned long long)(unsigned long)cng_bounce_dispatch;
    }
    return 1;
}

/* cng_bounce_dispatch's call into the dispatcher, with the record, on the
 * stack the gate switched to; `gsp` is the guest's sp it left (0 when it
 * stays on the guest's stack), `fpsave` the guest's FP/SIMD registers. */
void cng_bounce_dispatch_c(struct cng_bounce *b, void *fpsave,
                           unsigned long gsp) {
    cng_dispatch_bounced((struct cng_uregs *)&b->regs[0], b->nr, b->owed, gsp,
                         fpsave);
}

/* Which argument carries the sigset pointer, and where its size is; -1 for
 * pselect6, whose sixth argument is a {sigset *, size} pair. */
static int wait_mask_arg(long nr, int *size_arg) {
    switch (nr) {
    case __NR_rt_sigsuspend:
        *size_arg = 1;
        return 0;
    case __NR_rt_sigtimedwait:
        *size_arg = 3;
        return 0;
    case __NR_ppoll:
        *size_arg = 4;
        return 3;
    case __NR_epoll_pwait:
    case __NR_epoll_pwait2:
        *size_arg = 5;
        return 4;
    case __NR_pselect6:
        *size_arg = -1;
        return -1;
    }
    return -2;
}

int cng_is_masked_wait(long nr) {
    int sz;
    return wait_mask_arg(nr, &sz) != -2;
}

/* The errno `err` of a signal set refused, or that of the timeout where the
 * kernel looks at it first: ppoll, pselect6 and epoll_pwait2 read theirs
 * before the set (rt_sigtimedwait and epoll_pwait after it), so one that
 * cannot be read, or is none, is the answer whatever is wrong with the set. */
long cng_wait_refusal(long nr, const long *a, long err) {
    int ti = nr == __NR_ppoll          ? 2
             : nr == __NR_pselect6     ? 4
             : nr == __NR_epoll_pwait2 ? 3
                                       : -1;
    struct cng_timespec ts;
    if (ti < 0 || !a[ti])
        return err;
    if (cng_user_copyin(&ts, (const void *)a[ti], sizeof ts) < 0)
        return -EFAULT;
    if (ts.tv_sec < 0 || (unsigned long)ts.tv_nsec > 999999999UL)
        return -EINVAL;
    return err;
}

/* When a wait that says nowhere how long it still had is to end, for one that
 * a kick of ours cuts short and the kernel would not have (bounce_reenter):
 * the others write what is left to their timeout themselves. Nothing for one
 * with no end, or one so far off that it is none. */
static void wait_until(struct cng_bounce *b, long nr,
                       const unsigned long long *r) {
    struct cng_timespec t = {0, 0};
    if (nr == __NR_epoll_pwait) {
        int ms = (int)r[3];
        if (ms <= 0)
            return;
        t.tv_sec = ms / 1000;
        t.tv_nsec = ms % 1000 * 1000000L;
    } else {
        unsigned long p = nr == __NR_rt_sigtimedwait ? r[2]
                          : nr == __NR_epoll_pwait2  ? r[3]
                                                     : 0;
        if (!p || cng_user_copyin(&t, (const void *)p, sizeof t) < 0 ||
            t.tv_sec < 0 || t.tv_sec > 1L << 40 ||
            (unsigned long)t.tv_nsec > 999999999UL)
            return;
    }
    if (sys_clock_gettime(1 /*CLOCK_MONOTONIC*/, &b->until) < 0) {
        b->until.tv_sec = b->until.tv_nsec = 0;
        return;
    }
    b->until.tv_sec += t.tv_sec;
    b->until.tv_nsec += t.tv_nsec;
    if (b->until.tv_nsec > 999999999L) {
        b->until.tv_nsec -= 1000000000L;
        b->until.tv_sec++;
    }
}

/* Run the wait from guest context (see above). Returns 0 when the frame was
 * redirected, 1 with the result in x0 when the call was answered here — a
 * mask the kernel would refuse (EINVAL, EFAULT) is refused at once; a stack
 * the record cannot be written to is the one case the wait is re-issued from
 * the handler with the stripped copy, which is what every blocking re-issue
 * from here has always been. */
static int bounce_start(struct cng_ucontext *uc, long nr) {
    unsigned long long *r = uc->uc_mcontext.regs;
    int size_arg, mi = wait_mask_arg(nr, &size_arg);
    struct cng_bounce b;
    bounce_fill(&b, uc, BOUNCE_WAIT, nr);
    unsigned long sel[2] = {0, 0};
    const unsigned long *setp = 0;
    unsigned long setsz = 0;
    if (mi >= 0) {
        setp = (const unsigned long *)r[mi];
        setsz = r[size_arg];
    } else if (r[5]) {
        if (cng_user_copyin(sel, (void *)r[5], sizeof sel) < 0) {
            r[0] = (unsigned long long)(long)-EFAULT;
            return 1;
        }
        setp = (const unsigned long *)sel[0];
        setsz = sel[1];
    }
    if (setp) {
        long e = setsz != sizeof(cng_sigset_t)                    ? -EINVAL
                 : cng_user_copyin(&b.set, setp, sizeof b.set) < 0 ? -EFAULT
                                                                   : 0;
        if (e) {
            r[0] = (unsigned long long)cng_wait_refusal(nr, (const long *)r, e);
            return 1;
        }
        b.set &= ~(1UL << (CNG_SIGSYS - 1));
    }
    wait_until(&b, nr, r);
    unsigned long rec = bounce_rec(uc);
    if (setp && mi < 0) {
        b.sel[0] = rec + __builtin_offsetof(struct cng_bounce, set);
        b.sel[1] = sel[1];
    } else if (mi < 0) {
        b.sel[0] = 0;
        b.sel[1] = sel[1];
    }
    if (cng_user_copyout((void *)rec, &b, sizeof b) < 0) {
        /* No room below the guest's sp: run it here, stripped. */
        if (cng_g_debug)
            cng_dprintf(2, "[cng] wait nr=%ld: no stack for the bounce\n", nr);
        unsigned long lsel[2] = {setp ? (unsigned long)&b.set : 0, sel[1]};
        long a[6];
        for (int i = 0; i < 6; i++)
            a[i] = (long)r[i];
        if (mi >= 0) {
            if (setp)
                a[mi] = (long)&b.set;
        } else if (r[5]) {
            a[5] = (long)lsel;
        }
        r[0] = (unsigned long long)cng_syscall6(a[0], a[1], a[2], a[3], a[4],
                                                a[5], nr);
        return 1;
    }
    if (mi >= 0) {
        if (setp)
            r[mi] = rec + __builtin_offsetof(struct cng_bounce, set);
    } else if (r[5]) {
        r[5] = rec + __builtin_offsetof(struct cng_bounce, sel);
    }
    /* The number the svc makes is the one the tracer left (an entry stop can
     * redirect it), not necessarily the x8 the guest trapped with. */
    r[8] = (unsigned long long)nr;
    uc->uc_mcontext.sp = rec;
    uc->uc_mcontext.pc = (unsigned long long)(unsigned long)cng_bounce_wait;
    return 0;
}

/* The guest's registers back from the record `b`, its own pc and sp, and the
 * call's result in x0 — the svc's, `res`, or the dispatch's own (BOUNCE_DISP
 * keeps it in the record). A wait for children is no longer one its thread is
 * in. */
static void bounce_restore(struct cng_ucontext *uc, const struct cng_bounce *b,
                           unsigned long long res) {
    unsigned long long *r = uc->uc_mcontext.regs;
    for (int i = 1; i < 31; i++)
        r[i] = b->regs[i];
    r[0] = b->kind == BOUNCE_DISP ? b->regs[0] : res;
    uc->uc_mcontext.sp = b->sp;
    uc->uc_mcontext.pc = b->pc;
    uc->uc_mcontext.pstate = b->pstate;
    if (b->kind == BOUNCE_CHILD)
        cng_pt_wait_left(b->prev);
}

/* The record of the wait for children that the one at `rec` was made inside
 * of; 0 when there is none, or `rec` is no such record any more. */
unsigned long cng_bounce_outer(unsigned long rec) {
    struct cng_bounce b;
    if (cng_user_copyin(&b, (const void *)rec, sizeof b) < 0 ||
        b.magic != CNG_BOUNCE_MAGIC || b.kind != BOUNCE_CHILD)
        return 0;
    return b.prev;
}

/* The completion trap. Returns 1 with the record in *b when the frame had one
 * behind it (a frame without is left alone), 0 otherwise. */
static int bounce_finish(struct cng_ucontext *uc, struct cng_bounce *b) {
    if (cng_user_copyin(b, (void *)uc->uc_mcontext.sp, sizeof *b) < 0 ||
        b->magic != CNG_BOUNCE_MAGIC)
        return 0;
    long res = (long)uc->uc_mcontext.regs[0];
    /* A kernel that has no such call, or a filter over us that refuses it:
     * nothing to go on with (cng_sig_can_again knows from here on). */
    if (b->kind == BOUNCE_AGAIN && res == -ENOSYS) {
        cng_blocked[__NR_restart_syscall] = 1;
        res = -EINTR;
    }
    bounce_restore(uc, b, (unsigned long long)res);
    if (b->kind == BOUNCE_CHILD)
        cng_pt_wait_done(b->nr, res);
    return 1;
}

/* The waits the kernel answers ERESTARTNOHAND when a signal cuts them short:
 * it turns that into EINTR only when a handler is run, and a ptrace stop is
 * not one, so an attach restarts them. Their timeouts are written back as
 * they run, so making one again is the kernel's own restart. */
static int bounce_nohand(long nr) {
    return nr == __NR_ppoll || nr == __NR_pselect6 || nr == __NR_rt_sigsuspend;
}

/* A wait at the bounce's svc that a kick of ours alone ended, where nobody is
 * to be stopped: made again where it stands, for what is left of it. The
 * kernel would not have cut it short at all. The registers are as the call
 * had them, but for the first, and for the time of one that did not write it
 * back. */
static void bounce_reenter(struct cng_ucontext *uc, const struct cng_bounce *b) {
    unsigned long long *r = uc->uc_mcontext.regs;
    unsigned long rec = uc->uc_mcontext.sp;
    int sz;
    r[0] = b->kind == BOUNCE_WAIT && wait_mask_arg(b->nr, &sz) == 0 && b->regs[0]
               ? rec + __builtin_offsetof(struct cng_bounce, set)
               : b->regs[0];
    r[8] = (unsigned long long)b->nr;
    uc->uc_mcontext.pc = (unsigned long long)(unsigned long)cng_bounce_wait;
    if (!b->until.tv_sec && !b->until.tv_nsec)
        return;
    struct cng_timespec now, left = {0, 0};
    sys_clock_gettime(1 /*CLOCK_MONOTONIC*/, &now);
    long s = b->until.tv_sec - now.tv_sec, n = b->until.tv_nsec - now.tv_nsec;
    if (n < 0) {
        n += 1000000000L;
        s--;
    }
    if (s >= 0) {
        left.tv_sec = s;
        left.tv_nsec = n;
    }
    if (b->nr == __NR_epoll_pwait) {
        r[3] = (unsigned long long)(left.tv_sec * 1000 +
                                    (left.tv_nsec + 999999) / 1000000);
        return;
    }
    unsigned long at = rec + __builtin_offsetof(struct cng_bounce, left);
    if (cng_user_copyout((void *)at, &left, sizeof left) == 0)
        r[b->nr == __NR_rt_sigtimedwait ? 2 : 3] = at;
}

int cng_bounce_unwind(struct cng_ucontext *uc, int stop, int *owed,
                      long *rval, long *nr, unsigned long long *ox) {
    unsigned long pc = (unsigned long)uc->uc_mcontext.pc;
    unsigned long long *r = uc->uc_mcontext.regs;
    unsigned long wait = (unsigned long)cng_bounce_wait,
                  disp = (unsigned long)cng_bounce_dispatch,
                  ddone = (unsigned long)cng_bounce_dispatch_done,
                  done = (unsigned long)cng_bounce_complete,
                  open = (unsigned long)cng_bounce_opened;
    /* The dispatch's entry is its first two instructions, which read the
     * record and nothing else; it is done from the label on, the stack and
     * the guest's FP/SIMD registers back as they were. */
    int at_wait = pc == wait, after_wait = pc == wait + 4 || pc == wait + 8,
        at_disp = pc == disp || pc == disp + 4,
        after_disp = pc == ddone || pc == ddone + 4, at_done = pc == done,
        at_open = pc >= open && pc < wait;
    if (!at_wait && !after_wait && !at_disp && !after_disp && !at_done &&
        !at_open)
        return CNG_UNWIND_NONE;
    struct cng_bounce b;
    if (cng_user_copyin(&b, (void *)uc->uc_mcontext.sp, sizeof b) < 0 ||
        b.magic != CNG_BOUNCE_MAGIC)
        return CNG_UNWIND_NONE;
    /* Undone: the call had not been made, or was cut short and is to be made
     * again — at the svc of a raw or wait bounce (not reached, or a restart the
     * kernel has pending), or at the dispatch's entry. So are a wait of the
     * restarting kind that the kick ended with EINTR, and a sleep it cut short:
     * the kick, not the guest, ended them. What is left of the sleep the kernel
     * still has (`live`; ptrace.c, pt_again), as it has of one that was about to
     * be gone on with. */
    int cut = after_wait && (s64)r[0] == -EINTR && b.kind != BOUNCE_DISP;
    int restart = cut && bounce_nohand(b.nr);
    int slept = cut && cng_pt_restart_code(b.nr, (const u64 *)b.regs) == -516;
    int live = b.kind == BOUNCE_AGAIN ? cut || at_wait || at_open : slept;
    int undo = restart || live || (stop && (at_wait || at_disp));
    /* Without a stop, a sleep is undone all the same: it takes more than the
     * svc to go on with it. So is a wait for children that is to be made, or
     * that the kernel is about to restart, to ask who makes it now. Any other
     * call the kick alone ended is made again where it is, and nothing else is
     * touched: a pending restart is the kernel's to make, and the completion
     * trap finishes a call that is over. */
    if (!stop && live && !cng_sig_can_again(uc))
        live = 0; /* the whole of it again, as the last resort */
    if (!stop && !live && !(b.kind == BOUNCE_CHILD && at_wait)) {
        if (cut && (b.kind == BOUNCE_WAIT || restart ||
                    (b.kind == BOUNCE_RAW && slept)))
            bounce_reenter(uc, &b);
        return CNG_UNWIND_NONE;
    }
    undo |= !stop;
    *owed = b.owed;
    if (nr)
        *nr = b.nr;
    if (ox)
        *ox = b.orig_x0;
    if (undo) {
        /* A stack mapped for a dispatch that will not run now. */
        if (at_disp && b.temp)
            scr_temp_free(b.temp + cng_page_size);
        /* ...from orig_x0: the restart do_signal sets up, whatever a tracer
         * changed at the entry stop. */
        bounce_restore(uc, &b, b.orig_x0);
        uc->uc_mcontext.pc = b.pc - 4;
        *rval = live      ? -516 /*ERESTART_RESTARTBLOCK*/
                : restart ? -514 /*ERESTARTNOHAND*/
                          : -512 /*ERESTARTSYS*/;
        return CNG_UNWIND_UNDONE;
    }
    /* Done: the svc returned (x0 its result), or the dispatch did (its result
     * in the record), with only the completion trap left to make. The
     * dispatch reported its own exit stop. */
    bounce_restore(uc, &b, r[0]);
    if (b.kind == BOUNCE_DISP)
        *owed = 0;
    if (b.kind == BOUNCE_CHILD)
        cng_pt_wait_done(b.nr, (long)uc->uc_mcontext.regs[0]);
    *rval = (long)uc->uc_mcontext.regs[0];
    return CNG_UNWIND_DONE;
}

/* sigaltstack, answered from the frame. The guest's alternate stack is what the
 * kernel saved in uc_stack at delivery and what rt_sigreturn puts back —
 * sigsys_on_scratch disarms the live one for the length of the handler, so that
 * nothing nests onto it — and a call re-issued as it stands changes the
 * disarmed one and is undone by that same restore. Only a tracee's
 * trap-everything filter sends this call here, and it is the call bionic makes
 * on the way out of every thread that has a stack of its own: disable it, then
 * unmap it. Re-issued, the disable was lost at the sigreturn, the thread was
 * handed the stale stack again at its next trap, and the kernel wrote that
 * trap's frame into the unmapped pages and killed the process with a SIGSEGV
 * nothing can catch.
 *
 * What the kernel judges stays the kernel's: the new stack is applied for real
 * (it validates the flags and the size, and the live one is disarmed anyway),
 * read back into the frame, and disarmed again. Two answers cannot come from
 * it, because it measures "on the stack" against the stack pointer it runs on,
 * which is ours: the old stack's SS_ONSTACK, which is measured here against
 * the guest's own sp at the trap (the frame has the flags as they were set,
 * and never that one), and the EPERM for changing the stack one is on. The old
 * stack is written out last, after the new one has taken effect, as the
 * kernel's own sigaltstack does. */
static long sigsys_altstack(struct cng_ucontext *uc, const void *uss,
                            void *uoss) {
    cng_stack_t neu, now, off = {0, CNG_SS_DISABLE, 0};
    cng_stack_t old = uc->uc_stack;
    int on = cng_on_altstack(&old, uc->uc_mcontext.sp);
    old.ss_flags = (old.ss_flags & CNG_SS_AUTODISARM) |
                   (!old.ss_size ? CNG_SS_DISABLE : on ? CNG_SS_ONSTACK : 0);
    if (uss) {
        if (cng_user_copyin(&neu, uss, sizeof neu) < 0)
            return -EFAULT;
        if (on)
            return -EPERM;
        long r = CNG_SYS(__NR_sigaltstack, (long)&neu, 0, 0, 0, 0, 0);
        if (r < 0)
            return r;
        if (CNG_SYS(__NR_sigaltstack, 0, (long)&now, 0, 0, 0, 0) == 0) {
            /* A frame has the flags as they were given: SS_ONSTACK in them is
             * taken, means nothing, and is only ever seen there. */
            if (now.ss_size)
                now.ss_flags |= neu.ss_flags & CNG_SS_ONSTACK;
            uc->uc_stack = now;
        }
        if (now.ss_size)
            CNG_SYS(__NR_sigaltstack, (long)&off, 0, 0, 0, 0, 0);
    }
    if (uoss && cng_user_copyout(uoss, &old, sizeof old) < 0)
        return -EFAULT;
    return 0;
}

/* The trapped syscall itself: the cases the handler must own (they need the
 * signal context), then the dispatcher for everything else. Returns 1 when the
 * result is in x0 and the caller still owes a syscall-exit stop, 0 when the
 * context was redirected instead — an emulated execve enters the new program
 * and reports its own post-exec stops, its exit stop among them
 * (cng_pt_report_exec), so there is none left to give here. */
static int sigsys_syscall(struct cng_ucontext *uc, long nr) {
    unsigned long long *r = uc->uc_mcontext.regs;
    struct cng_uregs *ur = cng_pt_uregs(uc);

    /* rt_sigprocmask: apply the guest's requested mask but never let SIGSYS be
     * blocked (a masked seccomp SIGSYS force-kills). We edit uc_sigmask, which
     * sigreturn restores — re-issuing the syscall here would be undone by that
     * same restore. */
    if (nr == __NR_rt_sigprocmask) {
        int how = (int)r[0];
        unsigned long *pset = (unsigned long *)r[1];
        unsigned long *pold = (unsigned long *)r[2];
        unsigned long cur = uc->uc_sigmask.sig[0];
        /* The kernel refuses a sigsetsize that is not its own before it looks at
         * anything else — the check that stops a caller assuming some other
         * width from half-working — and this call is answered entirely here, so
         * nothing else was going to make it. */
        if (r[3] != sizeof(cng_sigset_t)) {
            r[0] = (unsigned long long)(long)-EINVAL;
            return 1;
        }
        /* Both are guest pointers we dereference ourselves rather than handing
         * to the kernel, so a bad one must come back -EFAULT (see uaccess.c).
         * They are taken in the kernel's order — the new mask read and applied
         * first, the old one written after — which is also what makes the two
         * pointers safe to alias. `sigprocmask(how, &m, &m)` is a legal call,
         * and the writability probe validates a range by ZEROING it: probing
         * the old-mask pointer before reading the new mask out of the same
         * address handed us a zeroed set, so SIG_UNBLOCK cleared the guest's
         * whole mask and SIG_BLOCK became a silent no-op. */
        unsigned long set;
        if (pset) {
            if (cng_user_copyin(&set, pset, sizeof set) < 0) {
                r[0] = (unsigned long long)(long)-EFAULT;
                return 1;
            }
            /* ...and only then `how`, which the kernel validates inside
             * sigprocmask() and only when a new mask was supplied. Anything but
             * the three it defines was silently taken as SIG_SETMASK here, so a
             * miscalled SIG_BLOCK REPLACED the mask it meant to add to. */
            if (how != 0 && how != 1 && how != 2) {
                r[0] = (unsigned long long)(long)-EINVAL;
                return 1;
            }
            unsigned long neu = (how == 0)   ? (cur | set)   /* SIG_BLOCK */
                                : (how == 1) ? (cur & ~set)  /* SIG_UNBLOCK */
                                             : set;          /* SIG_SETMASK */
            uc->uc_sigmask.sig[0] = neu & ~(1UL << (CNG_SIGSYS - 1));
            cng_sig_note_mask(2 /*SETMASK: the mask that results*/, neu);
        }
        if (pold && cng_user_copyout(pold, &cur, sizeof cur) < 0) {
            r[0] = (unsigned long long)(long)-EFAULT;
            return 1;
        }
        r[0] = 0;
        return 1;
    }

    /* sigaltstack is the same kind of call: state the sigreturn restores from
     * the frame, so it is answered there (sigsys_altstack). */
    if (nr == __NR_sigaltstack) {
        long rr;
        if (!cng_thread_altstack(uc, (const void *)r[0], (void *)r[1], &rr))
            rr = sigsys_altstack(uc, (const void *)r[0], (void *)r[1]);
        r[0] = (unsigned long long)rr;
        return 1;
    }

    /* execve/execveat are emulated in-process (they'd otherwise wipe us). */
    /* Made outside cng_dispatch, so what the resolver kept for a pin (a
     * failed exec's, the image never opened) is dropped here as it is there:
     * the next descriptor the guest makes would land above it. */
    if (nr == __NR_execve) {
        cng_emulate_execve(uc, CNG_AT_FDCWD, (const char *)r[0], (char **)r[1],
                           (char **)r[2], 0);
        cng_stash_drop();
        return cng_is_err((long)r[0]); /* success redirected the context */
    }
    if (nr == __NR_execveat) {
        cng_emulate_execve(uc, (int)r[0], (const char *)r[1], (char **)r[2],
                           (char **)r[3], (int)r[4]);
        cng_stash_drop();
        return cng_is_err((long)r[0]);
    }

    /* clone: the vfork-style kinds the filter traps are converted to a COW
     * fork, and the child's stack goes into the context for sigreturn to
     * install (cng_clone_convert has the whole story). */
    if (nr == __NR_clone) {
        unsigned long fl = (unsigned long)r[0];
        if ((fl & CNG_CLONE_VM) && !(fl & CNG_CLONE_VFORK)) {
            unsigned char fp[528];
            int ev = 0;
            cng_frame_fpsimd(uc, fp);
            r[0] = (unsigned long long)cng_thread_clone(
                ur, fp, uc->uc_sigmask.sig[0], cng_guest_tp(), &ev);
            /* A thread the tracer follows: its event, the tid in x0. */
            cng_pt_report_thread(ur, ev, (long)r[0]);
            return 1;
        }
        cng_clone_convert(ur, uc);
        return 1;
    }

    /* A wait that installs a mask of its own: run from guest context. */
    if (cng_is_masked_wait(nr))
        return bounce_start(uc, nr);

    /* A wait for children: the kernel's to make, in here where it only looks
     * and from guest context where it can block, or the registry's, by the
     * dispatcher (ptrace.c, "a wait, and who makes it"). */
    if (nr == __NR_wait4 || nr == __NR_waitid) {
        unsigned long prev;
        long done;
        switch (cng_pt_wait_route(uc, nr, bounce_rec(uc), &prev, &done)) {
        case CNG_PT_WAIT_DONE:
            r[0] = (unsigned long long)done;
            return 1;
        case CNG_PT_WAIT_BLOCK:
            if (bounce_call(uc, nr, BOUNCE_CHILD, prev))
                return 0;
            cng_pt_wait_left(prev); /* no stack for it: polled in here */
            cng_pt_wait_polls(uc);
            break;
        }
    }

    long res = cng_dispatch(nr, (long)r[0], (long)r[1], (long)r[2], (long)r[3],
                            (long)r[4], (long)r[5], CNG_DISP_HANDLER);
    /* A call that can block, sent out of the handler (see the bounce above),
     * or made here after all when the guest's stack has no room for it. */
    if (res == -CNG_EBOUNCE_RAW || res == -CNG_EBOUNCE_DISP) {
        if (bounce_call(uc, nr,
                        res == -CNG_EBOUNCE_RAW ? BOUNCE_RAW : BOUNCE_DISP, 0))
            return 0;
        res = cng_dispatch(nr, (long)r[0], (long)r[1], (long)r[2], (long)r[3],
                           (long)r[4], (long)r[5], CNG_DISP_TRAP);
    }
    /* A wait polled here, cut short by a signal the guest takes delivery of
     * (cng_pt_wait4): the kernel's do_wait answers ERESTARTSYS. A tracee's
     * exit stop shows it, and the signal's delivery, on its stop, decides the
     * restart as do_signal does (cng_pt_restart_settle): made again from its
     * svc with orig_x0, or EINTR by a handler without SA_RESTART. Anyone
     * else's call is decided here, by the signal the kernel will deliver once
     * this handler returns. It used to be EINTR every time, and a traced
     * program's wait4 failed where a kernel's is made again. */
    if (res == -CNG_ESIGCUT) {
        unsigned long long a0 = cng_pt_orig_x0(r[0]);
        int traced = cng_pt_active();
        r[0] = (unsigned long long)(long)-512 /*ERESTARTSYS*/;
        if (traced)
            cng_pt_syscall_exit(ur);
        if ((long)r[0] == -512) {
            if (traced || cng_sig_restarts(uc, -512)) {
                r[0] = a0;
                uc->uc_mcontext.pc -= 4;
                if (traced)
                    cng_pt_restart_arm(uc->uc_mcontext.pc, -512);
            } else {
                r[0] = (unsigned long long)(long)-EINTR;
            }
        }
        return 0;
    }
    /* A wait made here that a ptrace kick is waiting to interrupt: undone, so
     * that the kick lands at the guest's svc, which is where the kernel shows
     * a call it is going to restart, and the svc makes it again after. An
     * entry stop reported for it owes an exit stop first, with the restart
     * code the kernel's tracer sees there. */
    if (res == -CNG_ERESTART) {
        /* The restart is made from orig_x0, as do_signal makes it. */
        unsigned long long a0 = cng_pt_orig_x0(r[0]);
        r[0] = (unsigned long long)(long)-512 /*ERESTARTSYS*/;
        cng_pt_syscall_exit(ur);
        /* ...where a tracer that changes the code takes the restart away, as
         * do_signal decides it from x0 after that stop. */
        if ((long)r[0] == -512) {
            r[0] = a0;
            uc->uc_mcontext.pc -= 4;
        }
        return 0;
    }
    if (cng_g_debug && res < 0 && res != -ENOENT)
        cng_dprintf(2, "[cng] dispatch nr=%ld -> errno=%ld\n", nr, -res);
    r[0] = (unsigned long long)res;
    return 1;
}

void cng_sigsys_body(struct cng_ucontext *uc, cng_siginfo_t *si) {
    unsigned long long *r = uc->uc_mcontext.regs;

    /* Only seccomp traps are ours to emulate. A guest-directed SIGSYS never
     * gets this far, one dressed as a trap included (sigsys_is_trap) —
     * sigsys_handler delivers it to the guest's own disposition
     * before switching stacks — so this is a guard for a caller handing the
     * body a frame of its own making, which leaves it untouched. */
    if (si->si_code != CNG_SYS_SECCOMP)
        return;

    /* Gate-net: the trapped svc is our own gate, i.e. Android blocked a syscall
     * we re-issued. Return -ENOSYS instead of re-dispatching (which would loop
     * or, if masked, force-kill). */
    unsigned long ca = (unsigned long)si->_u._sigsys.call_addr;
    if (ca >= (unsigned long)__cng_gate_start &&
        ca < (unsigned long)__cng_gate_end) {
        int bnr = si->_u._sigsys.syscall;
        cng_note_blocked(bnr);
        /* Record it so `reissue` short-circuits future calls without going
         * through the gate — a re-issue that traps here is the only source of a
         * nested SIGSYS, so this keeps nesting to at most once per syscall. */
        if (bnr >= 0 && bnr < CNG_NR_MAX)
            cng_blocked[bnr] = 1;
        r[0] = (unsigned long long)(long)-ENOSYS;
        return;
    }
    /* A trap out of the guest: the filter is live, and a trap a SIGSYS of
     * ours displaces is something that can happen here (cng_seccomp_traps). */
    cng_g_traps_live = 1;
    /* ...and the filter that caught it said so, which is all a task that
     * inherited one has to go by (cng_pt_note_trap). */
    cng_pt_note_trap(si->si_errno);

    long nr = (long)r[8];

    /* The completion of a bounce (see bounce_start and bounce_call): not a
     * syscall of the guest's, and its site is ours.
     * What is owed is the exit stop of the syscall that was bounced, whose
     * entry stop was reported when it trapped (it was recorded then, since a
     * guest handler that ran over the bounced call reported stops of its own
     * since), unless the bounce was a dispatch, which gave it itself. */
    if (ca == (unsigned long)cng_bounce_svc_end) {
        struct cng_bounce b;
        if (bounce_finish(uc, &b) && b.kind != BOUNCE_DISP &&
            cng_pt_active()) {
            struct cng_uregs *ur = cng_pt_uregs(uc);
            cng_pt_set_frame(ur, uc);
            cng_pt_call_set(b.owed, b.nr);
            cng_pt_syscall_exit(ur);
            cng_pt_step_report(ur);
        }
        return;
    }

    /* Untraced — which is every guest until something in the session starts
     * tracing — goes straight to the syscall with no ptrace work at all. A
     * tracee's syscall is wrapped in the two stops the kernel would have given
     * it: the tracer sees the arguments before the call and may rewrite them,
     * redirect the call or cancel it outright (proot's whole method), and sees
     * the result afterwards. */
    cng_pt_set_frame(cng_pt_uregs(uc), uc);
    if (!cng_pt_active()) {
        sigsys_syscall(uc, nr);
        return;
    }
    struct cng_uregs *ur = cng_pt_uregs(uc);
    if (!cng_pt_syscall_entry(ur, &nr)) {
        cng_pt_syscall_exit(ur); /* cancelled: x0 is the tracer's own answer */
        return;
    }
    if (!sigsys_syscall(uc, nr))
        return; /* redirected into a new program, which reported its stops */
    cng_pt_syscall_exit(ur);
    /* A single-step over a syscall stops once the syscall is done and before
     * the next instruction — where TIF_SINGLESTEP reports it — so it needs no
     * breakpoint. */
    cng_pt_step_report(ur);
}

/* Per-thread scratch stacks for the handler. The path dispatcher needs tens of
 * KiB (multiple PATH_MAX buffers deep); a seccomp SIGSYS can fire on any thread,
 * and Go goroutine stacks are only ~8 KiB, so we run the dispatcher on a large
 * stack of our own keyed by TID. Slots are claimed lock-free. If the table is
 * full or mmap fails we fall back to the interrupted stack — which is not a
 * fault but something worse: cng_dispatch's frame is bigger than a guard page,
 * so on a small stack it steps over the guard and writes into ordinary guest
 * memory below, silently. That is the reason a slot has to be recoverable.
 *
 * The table is sized above any realistic count of threads alive *at once*, which
 * is not the same as the number of TIDs a process gets through: a runtime that
 * spawns short-lived threads (Go, a JVM's GC workers) runs through hundreds, and
 * a slot keyed by a TID that has since exited was never coming back into use. So
 * when the table is full, a slot whose thread is gone is taken over, stack and
 * all. Otherwise a slot is given back only by a thread of ours that leaves
 * through its start routine (cng_scratch_release) and, for all the parent's
 * other threads, in a fork's child (cng_sig_fork_child): there is no exit hook
 * for any other thread -- exit_group is not trapped, and a SIGKILL never could
 * be. */
extern long cng_run_on_stack(void *newsp, void *fn, void *a0, void *a1);

#define CNG_SCR_N  256
#define CNG_SCR_SZ (256 * 1024)
/* The top of the stack, kept for the handler's entry (cng_hentry_stack): `hi`,
 * where a dispatch starts, is below it. */
#define CNG_SCR_ENTRY 4096
static struct {
    long tid;
    unsigned long lo, hi;
    /* The stack is in use: by a trap's handler, from its entry until that is
     * back off it, or by a dispatch bounced to guest context. */
    int busy;
    /* The signal frame the dispatcher on this stack is running for. Its
     * uc_sigmask is the guest's own mask — the one sigreturn will restore —
     * which the blocking IPC waits need and cannot get any other way, since the
     * live mask while the handler runs is ours. */
    struct cng_ucontext *uc;
    /* The guest's own mask asks for every signal blocked (cng_sig_note_mask).
     * Not the live mask, which keeps SIGSYS open whatever the guest asked: this
     * is what the exec's de_thread reads to leave a thread that is leaving. */
    int sigfull;
    /* The innermost dispatch this thread is running from guest context
     * (cng_run_bounced), for a ptrace stop that lands inside it. */
    struct cng_gframe *gf;
    /* A ptrace request carried by SIGSYS that landed where no stop can be
     * taken, left for the handler it interrupted to take (sigsys_kick); and
     * how deep this thread is in our other handlers' own work, which is
     * such a place (cng_sig_in_handler). */
    int attach;
    int inh;
    /* The frame a handler of ours last returned this thread to: part of the
     * register file, enough to tell it from any frame the guest has since
     * run to (cng_sig_returned_to). */
    struct {
        unsigned long long pc, sp, x0, x1, x2, x8, x30;
    } back;
    /* The thread pointer the innermost handler of ours on this thread found
     * and gives back (cng_handler_run). */
    struct cng_tps *tps;
    /* The directory the resolver's optimistic route opened for this thread's
     * call, kept for its pin (cng_stash_put): the descriptor plus one (0 for
     * none: the table is zero-filled, and 0 is a descriptor), the directory
     * it was opened on, and a count of the puts, which tells a take that a
     * put came in between its look and its exchange. */
    int stfd1;
    unsigned stgen;
    unsigned stlen;
    char stdir[CNG_STASH_DIR];
} cng_scr[CNG_SCR_N];

/* Stashes kept anywhere in the process: while there is none, which is
 * nearly always between calls, a take or a drop asks nothing of the kernel. */
static int g_stash_out;

/* Claim `*p` from `want` to `tid` (inline LL/SC so we need no libgcc atomics
 * helper; works on any ARMv8). Returns 1 if this call performed the store. */
static int cng_claim_slot(volatile long *p, long want, long tid) {
    long old;
    int fail;
    __asm__ volatile("1: ldaxr %[old], [%[p]]\n"
                     "   cmp   %[old], %[want]\n"
                     "   b.ne  2f\n"             /* already someone else's */
                     "   stlxr %w[f], %[tid], [%[p]]\n"
                     "   cbnz  %w[f], 1b\n"      /* store lost; retry */
                     "   b     3f\n"
                     "2: clrex\n"
                     "   mov   %w[f], #1\n"
                     "3:\n"
                     : [old] "=&r"(old), [f] "=&r"(fail)
                     : [p] "r"(p), [want] "r"(want), [tid] "r"(tid)
                     : "cc", "memory");
    return fail == 0;
}

/* One stack, straight from the kernel, with an inaccessible page on each side.
 * Returns the base of the usable part, or 0.
 *
 * The guards are not there for overflow alone. The kernel merges adjacent
 * anonymous mappings of equal permissions into one VMA, and a bare stack lands
 * wherever the allocator put it — in the middle of a guest's own mappings, a
 * thread's stack and the page the guest then maps beside it among them. The
 * VMA that results holds our stack pointer, and an mprotect(PROT_EXEC) on any
 * page of it is judged by SELinux as a stack being made executable (see the
 * mprotect case in dispatch.c), which an Android app domain is refused: the
 * JVM's startup probe died of exactly that, issued from the handler's own
 * stack. A PROT_NONE page on each side cannot merge with a read-write
 * neighbour, so this VMA is ours alone. */
static unsigned long scr_mmap(void) {
    unsigned long g = cng_page_size, len = CNG_SCR_SZ + 2 * g;
    void *map = sys_mmap(0, len, CNG_PROT_NONE,
                         CNG_MAP_PRIVATE | CNG_MAP_ANONYMOUS, -1, 0);
    if (map == CNG_MAP_FAILED || cng_is_err((long)map))
        return 0;
    unsigned long base = (unsigned long)map + g;
    if (sys_mprotect((void *)base, CNG_SCR_SZ,
                     CNG_PROT_READ | CNG_PROT_WRITE) < 0) {
        sys_munmap(map, len);
        return 0;
    }
    return base;
}

/* The whole of what scr_mmap mapped, guards included. */
static void scr_unmap(unsigned long base) {
    sys_munmap((void *)(base - cng_page_size), CNG_SCR_SZ + 2 * cng_page_size);
}

/* Map a stack into a slot this thread has just claimed. 0, or -1 with the slot
 * given back. `hi` is what publishes it: see the re-entry note below. */
static int scr_map(unsigned i) {
    unsigned long base = scr_mmap();
    if (!base) {
        cng_scr[i].tid = 0;
        return -1;
    }
    cng_scr[i].lo = (unsigned long)base;
    __atomic_store_n(&cng_scr[i].hi,
                     ((unsigned long)base + CNG_SCR_SZ - CNG_SCR_ENTRY) & ~15UL,
                     __ATOMIC_RELEASE);
    return 0;
}

/* Does [lo, hi) hold anything a dispatch on a scratch stack is standing on?
 * The exec reclaim asks, and there are two such things.
 *
 * The stack itself is the monitor's memory, not the outgoing program's, and it
 * is the one region of ours that appears after the floor is taken and is not
 * in the own-map registry — this table already records every slot's bounds, so
 * asking it cannot drift out of step the way a second record would.
 *
 * The signal frame is the guest's. The SIGSYS tier returns into the new program
 * through rt_sigreturn, and what that reads is the frame the kernel built when
 * it delivered the trap — which sits on the guest's alternate signal stack
 * whenever the guest registered one. bionic registers one for every thread, so
 * an emulated execve by an Android guest returned through a frame the sweep had
 * just unmapped: SIGSEGV on the first exec, measured. The frame is dead one
 * generation later, when the next trap's frame is somewhere else, so keeping
 * the mapping it lies in costs one alternate stack and not a chain of them.
 * Its address is told from that stack's, tag and all (cng_untag): compared as
 * it was, a frame on a stack from Bionic's malloc was in no mapping at all. */
int cng_scr_hit(unsigned long lo, unsigned long hi) {
    for (int i = 0; i < CNG_SCR_N; i++) {
        if (!__atomic_load_n(&cng_scr[i].hi, __ATOMIC_ACQUIRE))
            continue; /* never mapped, or not published yet */
        unsigned long b = cng_scr[i].lo;
        if (lo < b + CNG_SCR_SZ + cng_page_size && b - cng_page_size < hi)
            return 1; /* the guards are ours too: see scr_mmap */
        unsigned long f = cng_untag((unsigned long)__atomic_load_n(
            &cng_scr[i].uc, __ATOMIC_ACQUIRE));
        if (f && f >= lo && f < hi)
            return 1;
    }
    return 0;
}

/* What is ours around a signal frame, whose own extent is the kernel's. One on
 * an alternate stack has that stack, which the frame tells. Of any other it is
 * as much as these of the mapping it is in: its siginfo and the entry's own use
 * of the stack are below the ucontext, and the register state of a vector unit
 * can be some 100 KB above it. */
#define FRAME_BELOW (64UL * 1024)
#define FRAME_ABOVE (256UL * 1024)

int cng_scr_range(int i, int frames, unsigned long mlo, unsigned long mhi,
                  unsigned long *lo, unsigned long *hi) {
    if (i >= (frames ? 2 : 1) * CNG_SCR_N)
        return -1;
    int k = i % CNG_SCR_N;
    if (!__atomic_load_n(&cng_scr[k].hi, __ATOMIC_ACQUIRE))
        return 0;
    if (i < CNG_SCR_N) {
        *lo = cng_scr[k].lo - cng_page_size;
        *hi = cng_scr[k].lo + CNG_SCR_SZ + cng_page_size;
        return *lo < mhi && mlo < *hi;
    }
    unsigned long f =
        cng_untag((unsigned long)__atomic_load_n(&cng_scr[k].uc, __ATOMIC_ACQUIRE));
    const struct cng_ucontext *uc = (const struct cng_ucontext *)f;
    if (!f || f < mlo || f >= mhi)
        return 0;
    cng_stack_t alt;
    *lo = f - mlo > FRAME_BELOW ? f - FRAME_BELOW : mlo;
    *hi = mhi - f > FRAME_ABOVE ? f + FRAME_ABOVE : mhi;
    if (cng_user_lookin(&alt, &uc->uc_stack, sizeof alt) == 0 &&
        f - cng_untag((unsigned long)alt.ss_sp) < alt.ss_size) {
        *lo = cng_untag((unsigned long)alt.ss_sp);
        *hi = *lo + alt.ss_size;
    }
    return 1;
}

int cng_frame_alt(const struct cng_ucontext *uc, unsigned long *lo,
                  unsigned long *hi) {
    const cng_stack_t *alt = &uc->uc_stack;
    unsigned long sp = cng_untag(uc->uc_mcontext.sp);
    *lo = cng_untag((unsigned long)alt->ss_sp);
    *hi = *lo + alt->ss_size;
    if ((alt->ss_flags & CNG_SS_DISABLE) ||
        cng_untag((unsigned long)uc) - *lo >= alt->ss_size)
        return 0;
    if (sp > *lo && sp < *hi)
        *hi = sp; /* a handler of the guest's is on it: its own from there up */
    return 1;
}

/* Is `tid` still a thread of this process? tgkill with signal 0 does the
 * existence check and delivers nothing — one syscall, where a /proc read would
 * be several, and this runs inside the handler. */
static int scr_tid_live(long tid) {
    return CNG_SYS(__NR_tgkill, sys_getpid(), tid, 0, 0, 0, 0) == 0;
}

/* What slot `i` keeps, closed: it is ours. */
static void stash_close(int i) {
    int f = __atomic_exchange_n(&cng_scr[i].stfd1, 0, __ATOMIC_ACQ_REL);
    if (f) {
        __atomic_sub_fetch(&g_stash_out, 1, __ATOMIC_RELAXED);
        sys_close(f - 1);
    }
}

/* ARM64EMU_SCRATCH_FORCE_NONE=1: answer as a process whose table has no slot to give —
 * 256 live threads already holding one, or an mmap the host refused. A working
 * host does not reach that on its own, and what happens when it does is the
 * whole question here, so it is settled once at monitor install rather than
 * read per dispatch. Same testing convention as ARM64EMU_PROCTAB_FORCE_NONE. */
static int cng_g_scratch_none;

/* Find this thread's scratch slot (allocating one on first use). Returns the
 * slot index, or -1 if the table is full of live threads or mmap failed. */
static int cng_scratch_slot(long tid) {
    if (cng_g_scratch_none)
        return -1;
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    /* A slot given back (cng_scratch_release) is -1: the probe goes on past
     * it, since the tid may be further along, and takes the first such once
     * the end shows the tid is not there. */
    int tomb = -1;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = cng_scr[i].tid;
        if (t == -1 && tomb < 0)
            tomb = (int)i;
        if (t == 0 && tomb >= 0 &&
            cng_claim_slot(&cng_scr[tomb].tid, -1, tid))
            return scr_map((unsigned)tomb) == 0 ? tomb : -1;
        if (t == tid)
            /* Ours, but the stack is published after the TID, so a re-entry
             * landing between the two would be handed a slot with no stack and
             * switch SP to 0 — an unblockable SIGSEGV. The window is one mmap
             * wide and reachable from a dispatch bounced to guest context,
             * where a guest signal can be delivered on the way out of that
             * very syscall and its handler make a call that traps. Run in
             * place until it closes. */
            return __atomic_load_n(&cng_scr[i].hi, __ATOMIC_ACQUIRE) ? (int)i
                                                                     : -1;
        if (t == 0 && cng_claim_slot(&cng_scr[i].tid, 0, tid))
            return scr_map(i) == 0 ? (int)i : -1;
        /* slot taken by another thread (or we lost the CAS): keep probing */
    }
    /* Full: take over a slot whose thread has exited, stack and all. The busy
     * flag and the frame pointer are that thread's, not ours. */
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = cng_scr[i].tid;
        if (t == 0 || t == tid || scr_tid_live(t))
            continue;
        if (!cng_claim_slot(&cng_scr[i].tid, t, tid))
            continue; /* another thread reclaimed it first */
        stash_close((int)i); /* its thread's, and ours: nothing else closes it */
        cng_scr[i].busy = 0;
        cng_scr[i].uc = 0;
        cng_scr[i].sigfull = 0;
        cng_scr[i].gf = 0;
        cng_scr[i].attach = 0;
        cng_scr[i].inh = 0;
        cng_scr[i].tps = 0;
        memset(&cng_scr[i].back, 0, sizeof cng_scr[i].back);
        /* Its owner can have died between claiming the slot and mapping it. */
        if (!cng_scr[i].hi && scr_map(i) != 0)
            return -1;
        return (int)i;
    }
    return -1;
}

/* Does the interrupted context have an alternate stack that is still armed, so
 * that a nested signal's frame goes to its top as soon as sp is off it
 * (scr_run)? The flags are what the kernel saved in the frame. */
static inline __attribute__((always_inline)) int
scr_alt_armed(const struct cng_ucontext *uc) {
    int fl = uc->uc_stack.ss_flags;
    return uc->uc_stack.ss_size && !(fl & CNG_SS_DISABLE) &&
           !(fl & CNG_SS_AUTODISARM);
}

/* The stack a trap's handler is entered on (hentry.S): the top of this
 * thread's scratch stack, marked in use, or none -- {0, 0} -- where the thread
 * has no slot yet or the stack is taken, and the handler stays where the
 * kernel put it. It stays there too with an alternate stack of the guest's
 * still armed: leaving that one takes SIGSYS blocked until it is disarmed
 * (scr_run), and the frame is then on it, where there is room.
 *
 * The kernel's frame goes onto the guest's stack, where the guest has no
 * alternate one, and there is nothing to be done about its 4.7 KiB. What the
 * handler ran on before it moved to the scratch stack went below that, 368
 * bytes of it, and they were one too many: musl's posix_spawn gives its child
 * 5120 bytes, with the child's arguments under them, and the exec it ends in
 * found its path written over ("cannot execute 'cc1': posix_spawn: Bad
 * address", every compile on an Alpine guest).
 *
 * So nothing may be put on the stack here either: this is a leaf, its system
 * call its own rather than the gate's, and it calls nothing. It runs on the
 * guest's thread pointer, like cng_hentry_ctx. The flag is the one that says a
 * dispatch holds the stack, since a frame nested in the entry's lands at the
 * stack's dispatch end: whoever comes second goes elsewhere (sigsys_handler).
 * The entry clears it once it is off the stack again. */
struct cng_estk {
    unsigned long top;
    int *busy;
};
__attribute__((noinline)) struct cng_estk
cng_hentry_stack(const struct cng_ucontext *uc) {
    struct cng_estk none = {0, 0};
    if (cng_g_scratch_none || scr_alt_armed(uc))
        return none;
    register long x8 __asm__("x8") = __NR_gettid;
    register long tid __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(tid) : "r"(x8) : "memory", "cc");
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = __atomic_load_n(&cng_scr[i].tid, __ATOMIC_ACQUIRE);
        if (t == 0)
            break;
        if (t != tid)
            continue;
        unsigned long hi = __atomic_load_n(&cng_scr[i].hi, __ATOMIC_ACQUIRE);
        if (!hi || cng_scr[i].busy)
            break;
        /* Before the stack is stepped onto: a SIGSYS that comes in between
         * finds it taken, and one that came in before this is over. */
        __atomic_store_n(&cng_scr[i].busy, 1, __ATOMIC_RELAXED);
        struct cng_estk e = {hi + CNG_SCR_ENTRY, &cng_scr[i].busy};
        return e;
    }
    return none;
}

/* Is this handler the one that was entered on slot `i`'s stack? One nested in
 * it runs below, where the kernel put its frame. */
static int scr_entered(int i) {
    unsigned long sp = (unsigned long)__builtin_frame_address(0);
    return sp >= cng_scr[i].hi && sp < cng_scr[i].hi + CNG_SCR_ENTRY;
}

static unsigned long scr_temp(void);

/* Where a dispatch bounced to guest context is to run (rt/gate.S,
 * cng_bounce_dispatch): this thread's scratch stack, which the handler
 * setting the bounce up stands on and leaves as it returns -- the gate marks
 * it busy again once it is on it -- or, when the handler is not on it (an
 * outer dispatch holds the slot, or there is no slot), a stack mapped for the
 * call and given back after it. With neither, nothing is set, and the
 * dispatch runs in place on the guest's stack, as it did before there was a
 * scratch stack at all. */
static void bounce_stack(struct cng_bounce *b) {
    int i = cng_scratch_slot(sys_gettid());
    unsigned long sp = (unsigned long)&i;
    if (i >= 0 && sp >= cng_scr[i].lo && sp < cng_scr[i].hi) {
        b->stk = cng_scr[i].hi;
        b->busyp = (unsigned long)&cng_scr[i].busy;
        return;
    }
    unsigned long base = scr_temp();
    if (!base)
        return;
    b->stk = (base + CNG_SCR_SZ) & ~15UL;
    b->temp = base - cng_page_size;
    b->templen = CNG_SCR_SZ + 2 * cng_page_size;
}

/* A thread of a program that calls pthread_exit on a detached thread — bionic
 * and musl both — blocks every signal, unmaps its own stack and exits, the
 * three of them without a syscall the filter traps. The first is there so that
 * no signal frame is wanted once the second has happened, and we do not let it
 * mean that: SIGSYS is never blocked for real (a trap taken while it is would
 * kill the process), so the exec's de_thread request can arrive between the
 * unmap and the exit, where the kernel has nowhere to put the frame and force-
 * kills the whole process with a SIGSEGV nothing can catch (measured: a chain
 * of short-lived detached threads under an exec, one run in four).
 *
 * So what the guest asked for is kept, per thread, for de_thread to read: a
 * thread that has asked for every signal to be blocked is, for a moment, left
 * alone and waited for, like the kernel's de_thread does for one already
 * exiting. It is a hint with a deadline (execve.c gives it a few milliseconds,
 * and up to a second while it is not asleep), not a refusal: a thread that
 * really does sit with everything blocked — the sigwait thread of a daemon —
 * is told after that as it always was. `how` and
 * `set` are the call's own; the SIGSYS tier, which computes the resulting mask,
 * passes it as a SETMASK. */
void cng_sig_note_mask(int how, unsigned long set) {
    int full = (set | (1UL << (CNG_SIGSYS - 1))) == ~0UL;
    int i = cng_scratch_slot(sys_gettid());
    if (i < 0) {
        if (full && how != 1 && cng_dethread_doomed())
            cng_dethread_die();
        return;
    }
    int cur = __atomic_load_n(&cng_scr[i].sigfull, __ATOMIC_RELAXED);
    if (how == 2 /*SETMASK*/)
        cur = full;
    else if (how == 0 /*BLOCK*/ && full)
        cur = 1;
    else if (how == 1 /*UNBLOCK*/ && set)
        cur = 0;
    /* The mask first, then whether an exec is killing this thread: de_thread
     * says so first and reads the mask after, and the four are sequentially
     * consistent, so one side always sees the other. A thread whose whole
     * mask the exec read too early sees the exec, and exits here: it was
     * told without its mask, and the request, sent microseconds after the
     * read, used to be delivered as its unmap returned, onto no stack. */
    __atomic_store_n(&cng_scr[i].sigfull, cur, __ATOMIC_SEQ_CST);
    if (cur && cng_dethread_doomed())
        cng_dethread_die();
}

/* Has thread `tid` asked for every signal to be blocked? Read by another thread
 * and never allocates: a thread with no slot has asked for nothing. */
int cng_sig_all_blocked(long tid) {
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = __atomic_load_n(&cng_scr[i].tid, __ATOMIC_ACQUIRE);
        if (t == tid)
            return __atomic_load_n(&cng_scr[i].sigfull, __ATOMIC_SEQ_CST);
        if (t == 0)
            return 0;
    }
    return 0;
}

/* A handler's work, on a stack of ours, with the alt-stack out of the picture
 * for the duration.
 *
 * The kernel picks where a signal frame goes with sigsp(): SA_ONSTACK plus an SP
 * that is not currently on the alt-stack means the alt-stack TOP. That is how
 * our own frame got there — and having moved SP to the scratch stack, it is also
 * true of a *nested* SIGSYS, which SA_NODEFER deliberately leaves deliverable so
 * the gate-net can catch a re-issue Android's own filter blocks, and of a kick or
 * a sibling's de_thread request, which another thread or process sends when it
 * will. So the nested frame is written at the alt-stack top: the same address
 * as the outer one when the trap came from off the alt-stack (measured on the
 * host and under qemu — delta from the outer frame, exactly 0), and over the
 * guest's own frames when it came from a guest handler running on it. The
 * outer frame is then rubble, and the sigreturn that reads it resumes a
 * context from the middle of our own re-issue; in the repro that is an endless
 * loop of the handler re-entering itself, with every signal but SIGSYS masked.
 * The guest's are rubble the same way: bionic's crash handler, its pseudothread
 * and crash_dump done, returned through a frame a kick from that crash_dump's
 * attach had been written over, died of "stack corruption detected", and then
 * hung in the abort that re-entered it (m23's past-EOF leg, one run in twenty
 * on a 4.19 Pixel).
 *
 * Disarming the alt-stack sends a nested frame to the current SP instead —
 * the scratch stack, below the dispatcher's own frames, where it belongs. It
 * needs no undo: the kernel saves the alt-stack settings in each signal frame
 * and rt_sigreturn restores them, so the guest gets its own back at every exit
 * from here, including the nested one's. The kernel refuses to change the
 * stack SP is on, so the disarm is made from the stack of ours -- and between
 * the switch and the disarm a SIGSYS sent from elsewhere still found the
 * alt-stack armed and SP off it. So SIGSYS is blocked across the two, from the
 * alt-stack, where a frame delivered first goes below this one: nothing in
 * between makes a syscall a filter traps (ours admit our code, Android's has
 * both calls), and what was sent meanwhile is delivered once the stack is
 * disarmed, onto ours.
 *
 * The check is free: uc_stack is what the kernel saved in the frame, so a guest
 * with no alt-stack registered costs nothing, and neither does a thread of ours
 * on a kernel with SS_AUTODISARM, whose stack the kernel disarmed as it
 * delivered onto it. One registered without the flag -- bionic's on every
 * thread, Go's on every M, ours before 4.7 -- costs three syscalls a trap
 * where it cost one; two of them, the block and the unblock, are about 2% of a
 * translated call on a 4.19 Pixel. */
int cng_g_traps_live;

struct scr_call {
    void (*fn)(void *, void *);
    void *a0, *a1;
    int disarm;
};

/* ARM64EMU_ALTSTACK_DELAY=N, a test aid: N microseconds spent on the stack of
 * ours before the alt-stack is disarmed, which makes of the few instructions
 * between the two a window a SIGSYS sent from elsewhere can be aimed at.
 * Counter ticks, 0 for none. */
static unsigned long g_alt_delay;

static void scr_delay(void) {
    unsigned long t0, t;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(t0));
    do
        __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(t));
    while (t - t0 < g_alt_delay);
}

static void scr_enter(void *cv, void *unused) {
    (void)unused;
    struct scr_call *c = cv;
    if (c->disarm) {
        if (g_alt_delay)
            scr_delay();
        cng_stack_t off = {0, CNG_SS_DISABLE, 0};
        unsigned long sys = 1UL << (CNG_SIGSYS - 1);
        CNG_SYS(__NR_sigaltstack, (long)&off, 0, 0, 0, 0, 0);
        CNG_SYS(__NR_rt_sigprocmask, 1 /*SIG_UNBLOCK*/, (long)&sys, 0, sizeof sys,
                0, 0);
    }
    c->fn(c->a0, c->a1);
}

/* fn(uc, a1) on the stack whose top is `top`. */
static void scr_run(unsigned long top, void (*fn)(void *, void *),
                    struct cng_ucontext *uc, void *a1) {
    struct scr_call c = {fn, uc, a1, 0};
    if (scr_alt_armed(uc)) {
        unsigned long sys = 1UL << (CNG_SIGSYS - 1);
        c.disarm = 1;
        CNG_SYS(__NR_rt_sigprocmask, 0 /*SIG_BLOCK*/, (long)&sys, 0, sizeof sys,
                0, 0);
    }
    cng_run_on_stack((void *)top, (void *)scr_enter, &c, 0);
}

static void sigsys_on_scratch(void *ucv, void *si) {
    cng_sigsys_body((struct cng_ucontext *)ucv, si);
}

/* A stack for a call that cannot have this thread's slot: the table is full of
 * live threads, its mmap failed, or an outer dispatch on this thread is on it
 * already (a nested trap). Mapped for the one call and given back after it.
 *
 * The alternative was the interrupted stack, and that is not a fallback but the
 * failure itself: cng_dispatch's own frame is ~24 KiB and a translated openat
 * runs ~66 KiB deep, against Go's ~8 KiB goroutine stacks, musl's 128 KiB
 * thread stacks and whatever size a guest hands sigaltstack — and because the
 * frame is bigger than a guard page it steps clean over the guard into ordinary
 * guest memory, where nothing faults and nothing is reported. Three
 * syscalls (map, protect, unmap), on a path taken at most once per blocked
 * syscall number (the gate-net records it) or by the 257th live thread, buy
 * that away.
 *
 * If even this mmap fails there is no stack to be had anywhere and the caller
 * runs where it stands, which is where it always ran. */
static unsigned long scr_temp(void) { return scr_mmap(); }

static void scr_temp_free(unsigned long base) { scr_unmap(base); }

/* Run the dispatcher on this thread's scratch stack, or on a stack taken for
 * the call when the slot cannot be had. The busy flag (not an SP-range test) is
 * what detects nesting: with SA_ONSTACK the nested signal is delivered on the
 * alt-stack, not on the scratch stack, so a range test would miss it and wrongly
 * re-switch, clobbering the outer dispatcher frame. */
/* An exec handed to this thread, the group leader, by a sibling (execve.c):
 * carried out on a stack of ours, with the guest's alt-stack disarmed like a
 * dispatch (scr_run), since the commit is the dispatcher's own code. */
static void takeover_on_scratch(void *ucv, void *si) {
    (void)si;
    cng_exec_takeover_frame((struct cng_ucontext *)ucv);
}

/* ---- the host context of our handlers ----
 *
 * Every handler of ours is entered through cng_hentry (hentry.S), which saves
 * the thread pointer the signal interrupted into a struct cng_tps on its own
 * frame and runs the handler on the host's; the C side is here. The table
 * says which handler each signal of ours runs: dispositions are process-wide,
 * and so is this. */
extern void cng_hentry(int, cng_siginfo_t *, void *);
static cng_sighandler_t g_hfn[65];

void *cng_sig_entry(int sig, cng_sighandler_t h) {
    if (sig > 0 && sig <= 64)
        __atomic_store_n(&g_hfn[sig], h, __ATOMIC_RELEASE);
    return (void *)cng_hentry;
}

/* ---- the rest of a sleep ----
 *
 * A handler that cut a sleep of the guest's short, for a request of a tracer's
 * or a signal that runs nothing of the guest's, goes on with it as the kernel
 * would have (ptrace.c, "a sleep a handler of ours cut short", says what, and
 * why): by restart_syscall, which has what was left of the sleep for as long
 * as no sigreturn was made. So this is the one way out of a handler that is
 * none: the guest's registers go into a record below its sp, as for any call
 * run from guest context, its FP/SIMD registers and its alternate stack come
 * back from the frame here, and the thread enters the gate at
 * cng_bounce_open (gate.S, cng_bounce_again), which opens the guest's signal
 * mask and makes the call. The completion trap does the rest, and the kernel's
 * frame is simply left behind, above the sp of nothing.
 *
 * What the kernel's sigreturn puts back besides has to be nothing: a frame is
 * good for this if what its records hold is in the registers still, or is the
 * FP/SIMD state (`fp` is where that is, `end` the end of the records). */
static int again_frame(const struct cng_ucontext *uc, unsigned long *fp,
                       unsigned long *end) {
    unsigned long p = (unsigned long)uc->uc_mcontext.__reserved;
    unsigned long lim = p + sizeof uc->uc_mcontext.__reserved, more = 0;
    *fp = 0;
    for (;;) {
        if (p + 16 > lim)
            return 0;
        const unsigned *h = (const unsigned *)p;
        unsigned long v = *(const unsigned long *)(p + 8);
        if (!h[0]) {
            if (!more)
                break;
            p = more; /* the records that had no room in the frame proper */
            more = 0;
            continue;
        }
        if (h[1] < 16 || (h[1] & 15) || h[1] > lim - p)
            return 0;
        switch (h[0]) {
        case 0x46508001: /* FPSIMD */
            if (h[1] < 528)
                return 0;
            *fp = p;
            break;
        case 0x45535201: /* ESR */
            break;
        case 0x53564501: /* SVE: a system call leaves none of it */
        case 0x54366345: /* ZA, off */
            if (h[1] != 16)
                return 0;
            break;
        case 0x54504902: /* TPIDR2_EL0 */
        case 0x46504d52: /* FPMR */
            if (v)
                return 0;
            break;
        case 0x504f4530: /* POR_EL0, as the kernel sets it for a handler */
            if (v != 7)
                return 0;
            break;
        case 0x45585401: /* EXTRA: where the rest of them are, and how much */
            more = v;
            lim = v + h[4];
            p += h[1];
            if (*(const unsigned *)p) /* the end of this part is next */
                return 0;
            continue;
        default: /* ZT0, a guarded control stack, what is yet to come */
            return 0;
        }
        p += h[1];
    }
    *end = p + 16;
    return *fp != 0;
}

static struct cng_tps *tps_cur(void);

int cng_sig_note_hold(int on) {
    struct cng_tps *t = tps_cur();
    if (t)
        t->hold = on;
    return t != 0;
}

int cng_sig_can_again(const struct cng_ucontext *uc) {
    const struct cng_tps *t = tps_cur();
    unsigned long fp, end, rec = bounce_rec(uc);
    return t && t->uc == uc && !cng_blocked[__NR_restart_syscall] &&
           again_frame(uc, &fp, &end) &&
           /* The record goes where the kernel's frame begins, below the same
            * sp, in the part of it that holds nothing. */
           (rec >= end || rec + sizeof(struct cng_bounce) <= (unsigned long)uc);
}

int cng_sig_again(struct cng_ucontext *uc, unsigned long svc, int how) {
    struct cng_tps *t = tps_cur();
    if (!cng_sig_can_again(uc))
        return 0;
    t->again = svc;
    t->how = how;
    return 1;
}

/* The handler is over: on with the sleep, or back to the frame. */
static struct cng_leave again_leave(struct cng_ucontext *uc,
                                    const struct cng_tps *t) {
    struct cng_leave out = {0, 0};
    unsigned long long *r = uc->uc_mcontext.regs;
    unsigned long fp, end, rec = bounce_rec(uc);
    struct cng_bounce b;
    int owed = (t->how & CNG_AGAIN_OWED) != 0;
    if (uc->uc_mcontext.pc != t->again || !cng_sig_can_again(uc))
        return out; /* sent elsewhere, or its time is the guest's handler's */
    if ((t->how & CNG_AGAIN_QUIET) ||
        (cng_pt_active() && cng_sig_deliverable_in(uc))) {
        /* Nobody was shown anything of it, or there is a signal to take
         * first, which finds it not made yet. */
        uc->uc_mcontext.pc += 4;
    } else {
        if (!cng_pt_again_entry(uc))
            return out;
        owed = cng_pt_entry_owed();
    }
    bounce_fill(&b, uc, BOUNCE_AGAIN, (long)r[8]);
    b.owed = owed;
    b.set = uc->uc_sigmask.sig[0] & ~(1UL << (CNG_SIGSYS - 1));
    if (cng_user_copyout((void *)rec, &b, sizeof b) < 0) {
        r[0] = (unsigned long long)(long)-EINTR;
        if (owed)
            cng_pt_syscall_exit(cng_pt_uregs(uc));
        return out;
    }
    unsigned long all = ~0UL;
    CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, &all, 0, 8, 0, 0);
    /* Off for the length of the handler, or it is the one we are on, and then
     * the kernel has left it as it was and refuses. */
    CNG_SYS(__NR_sigaltstack, &uc->uc_stack, 0, 0, 0, 0, 0);
    /* A request that came in by SIGSYS while this handler ran, and was left
     * for it: sent once more, to land on the sleep. */
    cng_pt_take_requests(uc, cng_sig_take_deferred());
    /* The FP/SIMD registers in the shape the gate loads, in place. */
    again_frame(uc, &fp, &end);
    unsigned long long crs = *(const unsigned long long *)(fp + 8);
    memmove((void *)fp, (const void *)(fp + 16), 512);
    *(unsigned long long *)(fp + 512) = crs;
    out.rec = rec;
    out.arg = fp;
    return out;
}

/* The bits of sp the frame `uc` is not to be returned through with. The kernel
 * takes a frame at a tagged address (cng_untag) from a thread with the
 * tagged-address ABI on, and from any other it is a SIGSEGV. An execve turns
 * that ABI off as a kernel's does, and is itself on its way out through the
 * frame of the old program's: with a signal stack from Bionic's malloc, every
 * program such a one started died before its first instruction. It leaves no
 * alternate stack, by which all but a few frames are told from its own without
 * a call. The tag stays where the ABI is on: with MTE it is checked. */
static unsigned long leave_by_frame(struct cng_ucontext *uc) {
    unsigned long f = (unsigned long)uc, tag = f ^ cng_untag(f);
    if (!tag || !(uc->uc_stack.ss_flags & CNG_SS_DISABLE))
        return 0;
    long abi = sys_prctl(CNG_PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0);
    if (abi > 0 && (abi & 1)) /* PR_TAGGED_ADDR_ENABLE */
        return 0;
    /* Records with no room in the frame proper are right behind it, which the
     * kernel checks by the address it left for them. */
    unsigned long p = (unsigned long)uc->uc_mcontext.__reserved;
    unsigned long lim = p + sizeof uc->uc_mcontext.__reserved;
    while (lim - p >= 16) {
        const unsigned *h = (const unsigned *)p;
        if (!h[0] || h[1] < 16 || h[1] > lim - p)
            break;
        if (h[0] == 0x45585401) /* EXTRA */
            *(unsigned long *)(p + 8) &= ~tag;
        p += h[1];
    }
    return tag;
}

/* The slot is published as this thread's innermost for as long as the
 * handler runs. One whose saved pointer is not the host's interrupted the
 * guest -- its own code, or a dispatch running in guest context -- and has
 * no handler of ours below it on this thread: a handler that interrupted
 * one of ours finds the host's there, and chains onto the one it
 * interrupted. A table with no slot for this thread publishes nothing, and
 * the slot is then only the frame's own. What is returned says how the entry
 * is to leave: by the frame, at its address less some bits (leave_by_frame),
 * or, with a record, for the rest of a sleep. */
struct cng_leave cng_handler_run(int sig, cng_siginfo_t *si, void *uc,
                                 struct cng_tps *t) {
    struct cng_leave out = {0, 0};
    t->uc = uc;
    t->again = 0;
    t->hold = 0;
    cng_sighandler_t fn =
        sig > 0 && sig <= 64 ? __atomic_load_n(&g_hfn[sig], __ATOMIC_ACQUIRE) : 0;
    int i = cng_scratch_slot(sys_gettid());
    if (i >= 0) {
        t->prev = t->tp == t->host ? cng_scr[i].tps : 0;
        cng_scr[i].tps = t;
    }
    if (fn)
        fn(sig, si, uc);
    if (t->again)
        out = again_leave(uc, t);
    if (t->hold) { /* SIGSYS blocked until the sigreturn */
        unsigned long sys = 1UL << (CNG_SIGSYS - 1);
        CNG_SYS(__NR_rt_sigprocmask, 0 /*SIG_BLOCK*/, &sys, 0, 8, 0, 0);
        cng_pt_take_requests(uc, 0);
    }
    if (i >= 0)
        cng_scr[i].tps = t->prev;
    if (!out.rec)
        out.arg = leave_by_frame(uc);
    return out;
}

static struct cng_tps *tps_cur(void) {
    int i = cng_scratch_slot(sys_gettid());
    return i >= 0 ? cng_scr[i].tps : 0;
}

unsigned long *cng_tp_slot(void) {
    struct cng_tps *t = tps_cur();
    return t ? &t->tp : 0;
}

/* The slot holding the guest's own: the outermost, the one that interrupted
 * the guest. */
unsigned long *cng_guest_tp_slot(void) {
    for (struct cng_tps *t = tps_cur(); t; t = t->prev)
        if (t->tp != t->host)
            return &t->tp;
    return 0;
}

unsigned long cng_guest_tp(void) {
    unsigned long *p = cng_guest_tp_slot(), v;
    if (p)
        return *p;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
    return v;
}

void cng_guest_tp_set(unsigned long v) {
    unsigned long *p = cng_guest_tp_slot();
    if (p)
        *p = v;
    else
        __asm__ volatile("msr tpidr_el0, %0" ::"r"(v));
}

/* A handler of the guest's, run by one of ours standing in for it (ptsig.c),
 * with what the kernel would have entered it with: the guest's thread pointer
 * and x18, and `mask` as the thread's. It used to run on the host's thread
 * pointer, which every handler of ours is entered with, so that its errno and
 * every other variable of a thread's own were looked for in the host libc's:
 * under glibc it wrote over what it found there, and under Bionic, where the
 * words in front of the thread pointer are a guard page's, a traced bash died
 * of its first SIGCHLD. */
struct cng_gcall { /* hentry.S */
    unsigned long tp, x18, mask;
    struct cng_tps **slot; /* where this thread's innermost is published */
    struct cng_tps *tps;
};
_Static_assert(offsetof(struct cng_gcall, x18) == 8 &&
                   offsetof(struct cng_gcall, mask) == 16 &&
                   offsetof(struct cng_gcall, slot) == 24 &&
                   offsetof(struct cng_gcall, tps) == 32,
               "monitor/hentry.S says so");
extern void cng_guest_handler(int sig, cng_siginfo_t *si, void *uc, void *h,
                              struct cng_gcall *c);

void cng_sig_call_guest(void *h, int sig, cng_siginfo_t *si,
                        struct cng_ucontext *uc, unsigned long mask) {
    unsigned long all = ~0UL;
    CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, &all, 0, 8, 0, 0);
    struct cng_tps *none = 0;
    int i = cng_scratch_slot(sys_gettid());
    struct cng_gcall c = {cng_guest_tp(), uc->uc_mcontext.regs[18], mask,
                          i >= 0 ? &cng_scr[i].tps : &none, tps_cur()};
    cng_guest_handler(sig, si, uc, h, &c);
    /* The slot, which is the thread's at its index in a fork's child too. */
    cng_guest_tp_set(c.tp);
}

/* ---- a ptrace request carried by SIGSYS ----
 *
 * The kick that stops a running task for its tracer (PTRACE_ATTACH, SEIZE's
 * INTERRUPT, a routed stop signal) is a real-time signal, and a thread can
 * block it: GLib's worker threads block nearly everything, gmain among them.
 * The kernel attaches with SIGSTOP, which no mask holds back, so a crashed
 * Chrome's crashpad stopped every thread and the kick to gmain sat pending
 * for good, the reporter waiting on it, the browser never exiting. SIGSYS is
 * the one signal of ours a guest can never block, so a tracer whose target
 * holds the kick blocked sends the request as a SIGSYS too (ptrace.c,
 * pt_kick_attach), and it is taken here.
 *
 * Where it lands decides what can be done with it. In guest code, or in a
 * stub or a dispatch running in guest context, the stop is taken at once, the
 * same way the kick's handler takes one (cng_pt_sigsys_kick). Anywhere else
 * in the native tier — a dispatch this handler is making, or one of our other
 * handlers — the frame is ours and no stop can be taken on it, so the request
 * is noted and left: the handler underneath takes it on its way out, a wait it
 * polls ends for it (cng_sig_kick_pending), and the tracer sends it again
 * while it is not taken.
 *
 * SIGSYS also costs something the kick does not: it is a standard signal, of
 * which a thread holds one pending at most, so a trap the thread takes while
 * ours is pending is merged into ours and lost — the kernel skips the call
 * and hands the handler our siginfo instead. cng_pt_sigsys_kick makes such a
 * call again, which takes knowing whether the call behind the frame trapped
 * at all (cng_seccomp_traps) and whether a handler of ours answered it and
 * just returned (the frame noted below). */
static int sigsys_is_kick(const cng_siginfo_t *si) {
    return si->si_code == -1 /*SI_QUEUE*/ &&
           (int)si->_u._pad[1] == CNG_PT_KICK_ATTACH;
}

/* Note the frame a handler of ours is returning this thread to. */
static void scr_note_back(int i, const struct cng_ucontext *uc) {
    if (i < 0)
        return;
    const unsigned long long *r = uc->uc_mcontext.regs;
    cng_scr[i].back.pc = uc->uc_mcontext.pc;
    cng_scr[i].back.sp = uc->uc_mcontext.sp;
    cng_scr[i].back.x0 = r[0];
    cng_scr[i].back.x1 = r[1];
    cng_scr[i].back.x2 = r[2];
    cng_scr[i].back.x8 = r[8];
    cng_scr[i].back.x30 = r[30];
}

void cng_sig_note_return(const struct cng_ucontext *uc) {
    scr_note_back(cng_scratch_slot(sys_gettid()), uc);
}

void cng_sig_in_handler(int d) {
    int i = cng_scratch_slot(sys_gettid());
    if (i >= 0)
        cng_scr[i].inh += d;
}

int cng_sig_take_deferred(void) {
    int i = cng_scratch_slot(sys_gettid());
    if (i < 0 || !cng_scr[i].attach)
        return 0;
    cng_scr[i].attach = 0;
    return 1;
}

int cng_sig_returned_to(const struct cng_ucontext *uc) {
    int i = cng_scratch_slot(sys_gettid());
    if (i < 0)
        return 0;
    const unsigned long long *r = uc->uc_mcontext.regs;
    return cng_scr[i].back.pc == uc->uc_mcontext.pc &&
           cng_scr[i].back.sp == uc->uc_mcontext.sp &&
           cng_scr[i].back.x0 == r[0] && cng_scr[i].back.x1 == r[1] &&
           cng_scr[i].back.x2 == r[2] && cng_scr[i].back.x8 == r[8] &&
           cng_scr[i].back.x30 == r[30];
}

/* ---- asking the kernel whether this task carries the tracee's filter ----
 *
 * The tag on a trap says which filter caught it (monitor.h), but the trap a
 * SIGSYS of ours displaced left no tag: its siginfo is ours. A task that
 * inherited the filter and has not trapped through it since has no record of
 * it either. So the question is put to the kernel: a call that only that
 * filter traps, getppid, made from the probe's svc, outside the gate, and
 * answered by the handler below without dispatching it. A first argument the
 * trap is merged into (another SIGSYS pending) comes back as it was, and is
 * asked again; one an ambient filter refuses is not asked. */
extern long cng_probe_svc(long a0, long nr);
extern char cng_probe_ret[];
#define PROBE_HIT    (-1000L) /* what the handler answers a probe's trap with */
#define PROBE_MERGED (-1001L) /* the first argument: no answer was given */

int cng_sig_traceall_stacked(void) {
    if (!cng_g_traps_live || cng_blocked[__NR_getppid])
        return 0;
    for (int k = 0; k < 8; k++) {
        long r = cng_probe_svc(PROBE_MERGED, __NR_getppid);
        if (r != PROBE_MERGED)
            return r == PROBE_HIT;
    }
    return 0;
}

/* Is `pc` in one of the bounce stubs, at a point that runs in guest context?
 * The dispatch's own is that only at its entry and from its done label on:
 * in between it is ours, switching stacks and keeping the guest's FP/SIMD
 * registers, and a request landing there is left like any other in our code. */
static int pc_in_stub(unsigned long pc) {
    unsigned long w = (unsigned long)cng_bounce_wait,
                  d = (unsigned long)cng_bounce_dispatch,
                  dd = (unsigned long)cng_bounce_dispatch_done;
    return (pc >= (unsigned long)cng_bounce_opened && pc <= w + 8) ||
           pc == (unsigned long)cng_bounce_complete ||
           pc == (unsigned long)cng_bounce_svc_end || pc == d || pc == d + 4 ||
           pc == dd || pc == dd + 4;
}

/* The request, served on the scratch stack with the guest's alt-stack out of
 * the way, as a dispatch is (scr_run). `direct` is non-null for one
 * delivered straight onto the frame (see cng_pt_sigsys_kick). */
static void kick_on_scratch(void *ucv, void *direct) {
    cng_pt_sigsys_kick((struct cng_ucontext *)ucv, direct != 0);
}

/* The process that forked last, by pid (cng_sig_fork_begin), and 0 in a
 * fork child once its hooks have run (cng_sig_fork_end). A fork child comes
 * back from the kernel inside the host libc's fork() -- or the raw clone --
 * with the parent's tables, before anything of its own has run, and a
 * request taken there is undone by those hooks: an attach carried by SIGSYS
 * was adopted on the child's first instruction, and cng_pt_fork_child then
 * cleared the per-task table it lived in, its flag consumed, so the tracee
 * ran on untraced (one SEIZE in thirty, right after a fork, on a Pixel 5).
 * Set before every fork and never cleared by the parent: another thread of
 * it may be forking meanwhile, and the parent is told from its child by the
 * pid alone. */
static int g_fork_owner;

void cng_sig_fork_begin(void) {
    __atomic_store_n(&g_fork_owner, (int)sys_getpid(), __ATOMIC_RELAXED);
}

void cng_sig_fork_end(void) { __atomic_store_n(&g_fork_owner, 0, __ATOMIC_RELAXED); }

static int fork_hooks_owed(void) {
    int f = __atomic_load_n(&g_fork_owner, __ATOMIC_RELAXED);
    return f > 0 && f != (int)sys_getpid();
}

static void sigsys_kick(struct cng_ucontext *uc) {
    /* A fork child its hooks have yet to make one: left, and no slot looked
     * up -- under its new tid that is a fresh one, before cng_sig_fork_child
     * hands it the forking thread's. The kick the request came with is
     * pending behind the fork's mask, and lands once the guest's is back. */
    if (fork_hooks_owed())
        return;
    int i = cng_scratch_slot(sys_gettid());
    unsigned long pc = (unsigned long)uc->uc_mcontext.pc;
    /* Left for later: inside a dispatch this handler is making, inside the
     * work of another handler of ours (one taking a stop, above all — a stop
     * nested in it would be a second stop, its writes undone when that
     * handler returns), or in any other code of the host's but a dispatch
     * running in guest context, which is where the kick's own stops are taken
     * too. The host's is the libc's as well as ours: a fork's child comes
     * back from the kernel inside the libc's fork(), before its hooks have
     * marked anything (dispatch.c, cng_clone_convert), and a frame there is
     * no guest's to stop on. */
    int later = i >= 0 && ((cng_scr[i].busy && cng_scr[i].uc) || cng_scr[i].inh);
    if (!later &&
        ((pc >= cng_image_lo() && pc < cng_image_hi()) || cng_seccomp_host_pc(pc)) &&
        !pc_in_stub(pc) && !(i >= 0 && cng_scr[i].gf))
        later = 1;
    if (later) {
        if (i >= 0)
            cng_scr[i].attach = 1;
        return;
    }
    cng_pt_hold_requests();
    /* The first pass is the request itself, delivered onto this frame; a
     * further one is a request left for it meanwhile, which displaced
     * nothing here. */
    int direct = 1;
    do {
        if (i >= 0)
            cng_scr[i].attach = 0;
        if (i >= 0 && !cng_scr[i].busy) {
            cng_scr[i].busy = 1;
            cng_scr[i].uc = uc;
            scr_run(cng_scr[i].hi, kick_on_scratch, uc, direct ? (void *)1 : 0);
            cng_scr[i].uc = 0;
            cng_scr[i].busy = 0;
        } else {
            /* A dispatch from guest context holds the stack: in place, as the
             * kick's handler serves one. */
            if (i >= 0)
                cng_scr[i].inh++;
            cng_pt_sigsys_kick(uc, direct);
            if (i >= 0)
                cng_scr[i].inh--;
        }
        scr_note_back(i, uc);
        direct = 0;
    } while (i >= 0 && cng_scr[i].attach);
}

/* A seccomp trap, and not a signal dressed as one: a task may queue itself
 * any siginfo, a SIGSYS with SYS_SECCOMP's code among them, and a seccomp
 * monitor's tests raise one that way. The kernel forces a trap's signal on the
 * instruction it stopped, and names that in si_call_addr. */
static int sigsys_is_trap(const cng_siginfo_t *si, const void *ucv) {
    const struct cng_ucontext *uc = ucv;
    return si->si_code == CNG_SYS_SECCOMP &&
           (unsigned long)si->_u._sigsys.call_addr == uc->uc_mcontext.pc;
}

static void sigsys_handler(int sig, cng_siginfo_t *si, void *ucv) {
    (void)sig;
    /* A request from another thread of this process (execve.c's de_thread):
     * die here and now — wherever this thread was, in the guest or nested
     * inside a dispatch of its own — or carry the exec it planned. */
    void (*fn)(void *, void *) = sigsys_on_scratch;
    /* A sibling's exec is killing this thread: whatever this SIGSYS is, it is
     * the request too. One sent while another SIGSYS was pending (a trap's)
     * was merged into it, and execve.c tells a thread only once. */
    int req = cng_dethread_request(si);
    if (!req && cng_dethread_doomed())
        req = CNG_DT_DIE;
    switch (req) {
    case CNG_DT_DIE:
        cng_dethread_die(); /* killed by a sibling's exec */
    case CNG_DT_EXEC:
        fn = takeover_on_scratch;
        break;
    default:
        /* A SIGSYS that is not a seccomp trap is the guest's signal — kill(2),
         * tgkill, sigqueue — and goes to the guest's own disposition, from the
         * frame the kernel built and on the stack it chose, with no scratch
         * stack and none of the bookkeeping below: a handler the guest
         * installed may siglongjmp out and never come back, which a busy flag
         * or a disarmed alt-stack would not survive. It used to be consumed
         * here and nothing happened, where the default action is a core dump. */
        /* A probe's trap (cng_sig_traceall_stacked): answered, nothing more. */
        if (si->si_code == CNG_SYS_SECCOMP &&
            si->_u._sigsys.call_addr == (void *)cng_probe_ret) {
            ((struct cng_ucontext *)ucv)->uc_mcontext.regs[0] =
                (unsigned long long)PROBE_HIT;
            return;
        }
        if (sigsys_is_kick(si)) {
            sigsys_kick((struct cng_ucontext *)ucv);
            return;
        }
        if (!sigsys_is_trap(si, ucv)) {
            cng_pt_deliver_sigsys(si, ucv);
            cng_sig_note_return((struct cng_ucontext *)ucv);
            return;
        }
    }
    long tid = sys_gettid();
    int i = cng_scratch_slot(tid);
    int entered = i >= 0 && scr_entered(i);
    if (i < 0 || (cng_scr[i].busy && !entered)) {
        unsigned long base = scr_temp();
        if (!base) {
            if (fn == sigsys_on_scratch)
                cng_sigsys_body((struct cng_ucontext *)ucv, si);
            else
                cng_exec_takeover_frame((struct cng_ucontext *)ucv);
            return;
        }
        scr_run(base + CNG_SCR_SZ, fn, (struct cng_ucontext *)ucv, si);
        scr_temp_free(base);
        return;
    }
    cng_scr[i].busy = 1;
    cng_scr[i].uc = (struct cng_ucontext *)ucv;
    scr_run(cng_scr[i].hi, fn, (struct cng_ucontext *)ucv, si);
    scr_note_back(i, (struct cng_ucontext *)ucv);
    /* A request that came in while this handler was busy (sigsys_kick): the
     * frame is the guest's again, and it is taken on that, here. */
    while (cng_scr[i].attach) {
        cng_scr[i].attach = 0;
        scr_run(cng_scr[i].hi, kick_on_scratch, (struct cng_ucontext *)ucv, 0);
        scr_note_back(i, (struct cng_ucontext *)ucv);
    }
    cng_scr[i].uc = 0;
    if (!entered) /* else the entry's to clear, once it is off the stack */
        cng_scr[i].busy = 0;
}

/* A dispatch bounced to guest context reaches the path dispatcher from an
 * ordinary call rather than from the handler, and on a stack the gate
 * switched it to (rt/gate.S, cng_bounce_dispatch): this thread's scratch
 * stack, or one mapped for the call when an outer dispatch holds it -- the
 * guest's own will not do, for the reasons the handler's does not use it:
 * `cng_dispatch`'s own frame is ~24 KiB and a translated openat runs ~66 KiB
 * deep, against musl's 128 KiB thread stacks, Go's ~8 KiB goroutine stacks,
 * and whatever size a guest hands sigaltstack. What is left here is the
 * gframe, published for the kick handler as the stack switch once did. The
 * record is published with a plain store: the only reader is a kick handler
 * on this same thread, which a signal delivery orders after it. */
void cng_run_bounced(void (*fn)(void *), void *arg, struct cng_gframe *f) {
    int i = cng_scratch_slot(sys_gettid());
    if (i >= 0) {
        f->prev = cng_scr[i].gf;
        cng_scr[i].gf = f;
    }
    fn(arg);
    if (i >= 0)
        cng_scr[i].gf = f->prev;
}

/* ---- the resolver's directory, kept for the pin ---------------------------
 *
 * The resolver's optimistic route (dispatch.c) opens the directory a path's
 * last component is in, to learn whether the path holds a link; the pin of
 * the same call (pin.c) needs exactly that directory open, and used to open
 * it again by its whole host path. The two are far apart -- the host path is
 * a string by then, in the call's arguments -- so the descriptor is kept for
 * the thread in its scratch slot, with the directory it is on, and the pin
 * takes it when it asks for that directory. One per thread: a call that
 * resolves two paths keeps the second's, and the first is pinned the old way.
 *
 * It is a descriptor of ours at the lowest number free while it is kept, and
 * one the guest's next allocation would land above, so it never outlives
 * the dispatch it was opened in: cng_dispatch drops what no pin took, a put
 * closes what it replaces, and a fork's child, an exec, a thread's slot
 * given back or taken over close what was kept there. The slot is found by
 * the thread's id -- the monitor has no thread pointer of its own -- and a
 * dispatch run on top of another on the same thread (a guest handler's call)
 * replaces or drops the outer one's stash; the outer pin then finds nothing,
 * or a later put, which `stgen` tells it of, and opens the directory itself. */
static int scr_find(long tid) {
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = __atomic_load_n(&cng_scr[i].tid, __ATOMIC_ACQUIRE);
        if (t == tid)
            return (int)i;
        if (t == 0)
            return -1;
    }
    return -1;
}

void cng_stash_put(int fd, const char *dir, size_t len) {
    int i = len < CNG_STASH_DIR ? scr_find(sys_gettid()) : -1;
    if (i < 0) {
        sys_close(fd);
        return;
    }
    /* Emptied before the directory is written, so a take that runs on top of
     * this (a handler's call) finds nothing rather than a name half made. */
    stash_close(i);
    memcpy(cng_scr[i].stdir, dir, len);
    cng_scr[i].stdir[len] = '\0';
    cng_scr[i].stlen = (unsigned)len;
    __atomic_add_fetch(&cng_scr[i].stgen, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_stash_out, 1, __ATOMIC_RELAXED);
    int old = __atomic_exchange_n(&cng_scr[i].stfd1, fd + 1, __ATOMIC_ACQ_REL);
    if (old) { /* one put on top of this one, between its close and here */
        __atomic_sub_fetch(&g_stash_out, 1, __ATOMIC_RELAXED);
        sys_close(old - 1);
    }
}

int cng_stash_take(const char *dir, size_t len) {
    if (!__atomic_load_n(&g_stash_out, __ATOMIC_RELAXED))
        return -1;
    int i = scr_find(sys_gettid());
    if (i < 0)
        return -1;
    unsigned g = __atomic_load_n(&cng_scr[i].stgen, __ATOMIC_ACQUIRE);
    if (!__atomic_load_n(&cng_scr[i].stfd1, __ATOMIC_ACQUIRE) ||
        cng_scr[i].stlen != len || memcmp(cng_scr[i].stdir, dir, len) != 0)
        return -1;
    int f = __atomic_exchange_n(&cng_scr[i].stfd1, 0, __ATOMIC_ACQ_REL);
    if (!f)
        return -1;
    __atomic_sub_fetch(&g_stash_out, 1, __ATOMIC_RELAXED);
    if (__atomic_load_n(&cng_scr[i].stgen, __ATOMIC_ACQUIRE) != g) {
        sys_close(f - 1); /* another directory's, put after the look */
        return -1;
    }
    return f - 1;
}

void cng_stash_drop(void) {
    if (!__atomic_load_n(&g_stash_out, __ATOMIC_RELAXED))
        return;
    int i = scr_find(sys_gettid());
    if (i >= 0)
        stash_close(i);
}

void cng_stash_drop_all(void) {
    for (int i = 0; i < CNG_SCR_N; i++)
        stash_close(i);
}

struct cng_gframe *cng_gframe_cur(void) {
    long tid = sys_gettid();
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = __atomic_load_n(&cng_scr[i].tid, __ATOMIC_ACQUIRE);
        if (t == tid)
            return cng_scr[i].gf;
        if (t == 0)
            return 0;
    }
    return 0;
}

/* Give the stack back for a call that will not return through the gate:
 * an exit made from a guest-context dispatch ends the thread there. Left set,
 * the flag would send every later SIGSYS on this thread back onto the guest's
 * own stack — the thing this all exists to avoid. */
void cng_scratch_leave(void) {
    int i = cng_scratch_slot(sys_gettid());
    if (i >= 0)
        cng_scr[i].busy = 0;
}

/* A thread that has left for good gives its slot back, stack and all, once
 * it is off that stack (thread.c, as its start routine returns). */
void cng_scratch_release(long tid) {
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        long t = __atomic_load_n(&cng_scr[i].tid, __ATOMIC_ACQUIRE);
        if (t == 0)
            return;
        if (t != tid)
            continue;
        stash_close((int)i);
        unsigned long lo = cng_scr[i].lo;
        __atomic_store_n(&cng_scr[i].hi, 0, __ATOMIC_RELEASE);
        if (lo)
            scr_unmap(lo);
        cng_scr[i].lo = 0;
        cng_scr[i].busy = 0;
        cng_scr[i].uc = 0;
        cng_scr[i].sigfull = 0;
        cng_scr[i].gf = 0;
        cng_scr[i].attach = 0;
        cng_scr[i].inh = 0;
        cng_scr[i].tps = 0;
        __atomic_store_n(&cng_scr[i].tid, -1, __ATOMIC_RELEASE);
        return;
    }
}

void cng_scratch_gone(void) {
    int i = cng_scratch_slot(sys_gettid());
    if (i < 0)
        return;
    cng_scr[i].busy = 0;
    cng_scr[i].uc = 0;
    cng_scr[i].gf = 0;
    cng_scr[i].tps = 0;
    cng_scr[i].attach = 0;
    cng_scr[i].inh = 0;
}

/* A fork's child (dispatch.c, cng_clone_convert, before anything else
 * there): one thread, the one that forked, in a table that came across with
 * every thread of the parent's, this one's slot among them under the
 * parent's tid `ptid`. The handler making the fork stands on that slot's
 * stack and holds the slot by its index -- its busy flag, the frame it
 * returns the guest to (cng_sig_note_return), a request left for it -- and
 * so does a dispatch running in guest context (cng_run_bounced, the gate's
 * pointer to the busy flag). So the slot keeps its index and takes the
 * child's tid, and the slots on a probe's way to it from that tid's hash are
 * marked given back (-1), which a probe goes on past.
 *
 * Looked up under the new tid, it used to be a fresh slot instead, and the
 * frame the handler noted on its way out went to the parent's index. A
 * tracer's attach carried by SIGSYS that landed on the child's first guest
 * instruction, the fork's own svc behind it, then took the fork for a trap
 * it had displaced and made it again: the child forked a child of its own
 * and went on as its parent, about one run in eight on a slow device.
 *
 * The other slots are threads the child has none of, and their stacks are
 * given back. SIGSYS is held off meanwhile, so that no request comes in to
 * take a slot halfway; nothing here can trap. */
void cng_sig_fork_child(long ptid) {
    if (cng_g_scratch_none)
        return;
    long tid = sys_gettid();
    unsigned long sp = (unsigned long)&tid, g = cng_page_size;
    unsigned long sys = 1UL << (CNG_SIGSYS - 1), was = 0;
    CNG_SYS(__NR_rt_sigprocmask, 0 /*SIG_BLOCK*/, &sys, &was, 8, 0, 0);
    int keep = -1;
    for (int i = 0; i < CNG_SCR_N; i++) {
        if (keep < 0 && ptid > 0 && cng_scr[i].tid == ptid) {
            keep = i;
            continue;
        }
        unsigned long lo = cng_scr[i].lo;
        if (lo && !(sp >= lo - g && sp < lo + CNG_SCR_SZ + g))
            scr_unmap(lo);
        /* Another thread's stash came over with the descriptor table, and
         * no call of the child's will take it. */
        stash_close(i);
        memset(&cng_scr[i], 0, sizeof cng_scr[i]);
    }
    if (keep >= 0) {
        unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
        for (unsigned i = h; i != (unsigned)keep; i = (i + 1) % CNG_SCR_N)
            cng_scr[i].tid = -1;
        cng_scr[keep].tid = tid;
    }
    CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, &was, 0, 8, 0, 0);
}

/* The FP/SIMD registers of the frame `uc`, as a user_fpsimd_state: its
 * FPSIMD record's q registers, fpsr and fpcr, which every frame has. */
void cng_frame_fpsimd(const struct cng_ucontext *uc, void *out) {
    unsigned char *o = out;
    memset(o, 0, 528);
    const unsigned char *p = uc->uc_mcontext.__reserved;
    const unsigned char *end = p + sizeof uc->uc_mcontext.__reserved;
    while (p + 8 <= end) {
        unsigned magic = *(const unsigned *)p, size = *(const unsigned *)(p + 4);
        if (!magic || size < 8 || size > (unsigned long)(end - p))
            return;
        if (magic == 0x46508001 && size >= 528) {
            memcpy(o, p + 16, 512);
            memcpy(o + 512, p + 8, 8);
            return;
        }
        p += size;
    }
}

/* Is a signal pending that the guest would take delivery of?
 *
 * A blocking System V IPC wait has to end in EINTR exactly when a real one
 * would, and it cannot find out the usual way: the handler runs with every
 * signal but SIGSYS masked (see cng_sig_install), so a signal arriving mid-wait
 * queues instead of interrupting anything. The pending set is therefore polled
 * against the mask the signal frame will restore — the guest's own — and against
 * the disposition, since a signal the guest ignores would not have interrupted a
 * real semop either. A signal that is pending only because *we* blocked it, and
 * whose default action is to be discarded, is likewise not an interruption.
 *
 * A dispatch from guest context has no signal frame; there the live mask is
 * already the guest's, so it is read straight from the kernel (`uc` is then
 * NULL). A caller
 * that already holds the frame passes it; cng_sig_deliverable() below finds it.
 * The answer is the signal, the lowest such, which get_signal takes first (0:
 * none). */
int cng_sig_deliverable_in(const struct cng_ucontext *uc) {
    unsigned long pend = 0;
    if (CNG_SYS(__NR_rt_sigpending, &pend, sizeof pend, 0, 0, 0, 0) < 0 || !pend)
        return 0;

    unsigned long blocked = 0;
    if (uc)
        blocked = uc->uc_sigmask.sig[0];
    else if (CNG_SYS(__NR_rt_sigprocmask, 0 /*SIG_BLOCK*/, 0, &blocked,
                     sizeof blocked, 0, 0) < 0)
        blocked = 0;

    unsigned long live = pend & ~blocked;
    for (int sig = 1; sig <= 64 && live; sig++) {
        unsigned long bit = 1UL << (sig - 1);
        if (!(live & bit))
            continue;
        live &= ~bit;
        /* The ptrace kick is ours, not the guest's: queued at a tracer on every
         * event of its tracees and never in its mask, so it is pending more
         * often than not while the tracer waits here — and no wait the guest
         * could have made is ended by it. Where it does end a native wait
         * (that is its other job) the call is simply made again. */
        if (sig == cng_g_kicksig)
            continue;
        /* SIGCHLD, SIGCONT, SIGURG and SIGWINCH are discarded at delivery when
         * the disposition is still the default, so their arrival is not an
         * interruption; every other default action is (it terminates). */
        struct cng_ksigaction sa;
        memset(&sa, 0, sizeof sa);
        if (CNG_SYS(__NR_rt_sigaction, sig, 0, &sa, sizeof(cng_sigset_t), 0,
                    0) < 0)
            return sig; /* cannot ask: assume it interrupts, as the kernel would */
        if (sa.handler == (void *)1) /* SIG_IGN */
            continue;
        if (!sa.handler && /* SIG_DFL */
            (sig == 17 /*CHLD*/ || sig == 18 /*CONT*/ || sig == 23 /*URG*/ ||
             sig == 28 /*WINCH*/))
            continue;
        return sig;
    }
    return 0;
}

/* Is a call the handler cut short, with the kernel's restart code `code`, made
 * again? do_signal's rule, for the signal get_signal will take: a handler makes
 * an ERESTARTNOINTR call again, and an ERESTARTSYS one when it has SA_RESTART;
 * every other code it turns into EINTR. A default action (a stop, after which
 * the call goes on) and nothing to take at all make the call again. */
int cng_sig_restarts(const struct cng_ucontext *uc, long code) {
    int sig = cng_sig_deliverable_in(uc);
    if (!sig)
        return 1;
    struct cng_ksigaction sa;
    memset(&sa, 0, sizeof sa);
    if (CNG_SYS(__NR_rt_sigaction, sig, 0, &sa, sizeof(cng_sigset_t), 0, 0) < 0 ||
        !sa.handler || sa.handler == (void *)1)
        return 1;
    return code == -513 || (code == -512 && (sa.flags & CNG_SA_RESTART));
}

/* Is a ptrace kick waiting for a wait made inside the handler to end — queued,
 * and not blocked by the mask the frame will restore? A kick the guest's own
 * mask holds back would not be delivered at the restart either. */
int cng_sig_kick_pending(const struct cng_ucontext *uc) {
    unsigned long pend = 0, bit = 1UL << (cng_g_kicksig - 1);
    if (!uc)
        return 0;
    /* ...or one carried by SIGSYS, left for this handler (sigsys_kick). */
    int i = cng_scratch_slot(sys_gettid());
    if (i >= 0 && cng_scr[i].attach)
        return 1;
    if (uc->uc_sigmask.sig[0] & bit)
        return 0;
    return CNG_SYS(__NR_rt_sigpending, &pend, sizeof pend, 0, 0, 0, 0) == 0 &&
           (pend & bit);
}

/* The frame the dispatch on this thread's scratch stack is running for, or 0
 * when it is not in the handler. */
static struct cng_ucontext *scr_cur_uc(void) {
    long tid = sys_gettid();
    unsigned h = (unsigned)((unsigned long)tid * 2654435761u) % CNG_SCR_N;
    for (unsigned k = 0; k < CNG_SCR_N; k++) {
        unsigned i = (h + k) % CNG_SCR_N;
        if (__atomic_load_n(&cng_scr[i].tid, __ATOMIC_ACQUIRE) == tid)
            return cng_scr[i].uc;
    }
    return 0;
}

int cng_sig_kick_waiting(void) { return cng_sig_kick_pending(scr_cur_uc()); }

/* The same question for the frame this thread is in, found by its tid: for a
 * caller that is not handed one. */
int cng_sig_deliverable(void) { return cng_sig_deliverable_in(scr_cur_uc()); }

int cng_install_monitor(struct cng_fs *fs) {
    cng_g_fs = fs;
    int sr = cng_sig_install(CNG_SIGSYS, sigsys_handler);
    if (sr < 0)
        return sr; /* -errno: cng_run reports it, so it has to be the real one */
    /* From here a trapping filter is survivable. Anything that stacks one on
     * demand (the ptrace roles) must not do so before this point: a
     * SECCOMP_RET_TRAP with no handler for the signal kills the process. */
    cng_g_sigsys_ready = 1;
    cng_g_scratch_none = cng_broker_env("ARM64EMU_SCRATCH_FORCE_NONE") != 0;
    const char *ad = cng_broker_env("ARM64EMU_ALTSTACK_DELAY");
    if (ad) {
        unsigned long us = 0, f;
        while (*ad >= '0' && *ad <= '9' && us < 1000000)
            us = us * 10 + (unsigned long)(*ad++ - '0');
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
        g_alt_delay = us * f / 1000000;
    }
    /* The ptrace kick signal is answered by every guest process, whether or not
     * it ever traces anything: it is how a tracer reaches a running task
     * (PTRACE_ATTACH), and how a process is told its child asked to be traced. */
    cng_pt_sig_install_kick();
    /* Which syscalls Android blocks is measured already (run.c, before the
     * first lookup). Settle which guest-pointer probe this host supports, here
     * rather than on the first trapped syscall: the question is itself a
     * syscall, and asking it from inside the handler would need nested SIGSYS
     * delivery. */
    cng_uaccess_probe_setup();
    int r = cng_install_seccomp();
    /* NO_NEW_PRIVS is now set; on Android that can revoke anon executable memory,
     * so switch the loader to file-backed mapping if so (before the guest execs). */
    cng_loader_check_execmem();
    return r;
}
