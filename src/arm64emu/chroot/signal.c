/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Guest signal delivery.
 *
 * Host side: one SA_SIGINFO catcher (no SA_RESTART, everything masked while it
 * runs) is installed for each signal whose guest disposition is a handler; it
 * only queues {signo, translated siginfo} and sets a flag. Synchronous guest
 * faults (SIGSEGV/SIGILL/...) never come through the host — they arrive from
 * the interpreter as pending exceptions and are delivered directly.
 *
 * Guest side: an arm64 kernel rt_sigframe is built on the guest stack (or the
 * guest sigaltstack), the kernel's 4688 bytes whatever it holds: 128-byte
 * siginfo + ucontext with sigcontext (x0-x30, sp, pc, pstate, fault_address)
 * + fpsimd_context (magic 0x46508001) in __reserved, then esr_context (magic
 * 0x45535201) while the thread's fault record holds one (thread.h),
 * terminator record; above it a frame record of the interrupted x29/x30,
 * which x29 points at. x30 is the handler's SA_RESTORER restorer, or a
 * trampoline page containing `mov x8, #139; svc #0` standing for the vDSO's
 * sigreturn the kernel uses otherwise. rt_sigreturn restores everything from
 * the frame at SP, checked as the kernel checks it, and a frame it refuses
 * is the guest's SIGSEGV (sig_return). */
#include <dirent.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <ucontext.h>
#include <unistd.h>

#include "machine.h"
#include "ptrace.h"
#include "guest_abi.h"
#include "coherence.h"

#define GSIG_DFL 0
#define GSIG_IGN 1

/* si_code of a SIGSYS raised by a seccomp filter (SYS_SECCOMP). */
#define SIG_SECCOMP_CODE 1

/* guest SA_* flag values (arm64 == asm-generic) */
#define G_SA_NOCLDSTOP 0x00000001
#define G_SA_NOCLDWAIT 0x00000002
#define G_SA_SIGINFO   0x00000004
#define G_SA_ONSTACK   0x08000000
#define G_SA_RESTART   0x10000000
#define G_SA_NODEFER   0x40000000
#define G_SA_RESETHAND 0x80000000
#define G_SA_EXPOSE_TAGBITS 0x00000800
#define G_SA_RESTORER  0x04000000
/* do_sigaction's UAPI_SA_FLAGS: the flags a kernel knows, all an action keeps
 * -- any other is dropped as it is installed, SA_UNSUPPORTED (0x400) among
 * them, which is there for a program to see that happen. */
#define G_UAPI_SA_FLAGS (G_SA_NOCLDSTOP | G_SA_NOCLDWAIT | G_SA_SIGINFO | G_SA_ONSTACK | \
                         G_SA_RESTART | G_SA_NODEFER | G_SA_RESETHAND |            \
                         G_SA_EXPOSE_TAGBITS | G_SA_RESTORER)

/* ---- host-side capture queue (async-signal-safe: handlers are installed
 * with everything masked, so they never nest) ----
 *
 * Per-thread: the kernel delivers a host signal on one specific thread
 * (tgkill picks it explicitly; process-directed signals go to one thread with
 * it unblocked), host_catcher queues it there, and the same thread consumes
 * it from its run loop — single producer, single consumer, program-ordered.
 * A shared ring would be multi-producer under Go's SIGURG async preemption
 * and tears on weakly-ordered hosts (garbage signo -> bogus handler PC).
 *
 * This queue *is* the guest's pending set (sig_pending_set): a signal the
 * guest has blocked is caught host-side all the same and waits here until the
 * guest unblocks it. So it has to hold what a kernel's pending queue holds,
 * and by the same rules:
 *
 *   - A standard signal (below SIGRTMIN, i.e. 1..31) does not queue. One
 *     instance can be pending; further ones are dropped with their siginfo,
 *     which is what the kernel's legacy_queue() does. Queuing them instead
 *     ran the guest's handler once per host delivery where a kernel runs it
 *     once -- a guest that blocks SIGUSR1, is sent it forty times and then
 *     unblocks got forty handler entries -- and, before that, filled the
 *     queue with entries a kernel would never have kept.
 *
 *   - A real-time signal does queue, every instance of it, until the kernel's
 *     limit (RLIMIT_SIGPENDING) refuses the *sender* with EAGAIN. A fixed
 *     32-entry ring is nothing like that limit: an rt_sigqueueinfo the host
 *     accepted -- so the guest sender was told it succeeded -- was then
 *     dropped here, and with it a sigqueue payload, a POSIX timer expiry, or
 *     a signal some other thread sits in sigwaitinfo() for. The queue grows
 *     on demand up to sigq_limit() instead.
 *
 * Growth cannot happen in the capture handler (it would have to allocate), so
 * the handler asks -- sigq_grow_req -- and the next consumer, all of which
 * run in ordinary context and pass through sigq_sync(), does it with signals
 * blocked.
 *
 * That leaves the burst: signals the kernel delivers back to back, with none
 * of the emulator's own code running in between, so that no consumer gets the
 * chance to honour the request. It is not a corner case -- a thread parked in
 * a host syscall while a flood of signals queues up behind it wakes to exactly
 * that, every pending one delivered before it returns to user code -- and no
 * fixed amount of headroom is enough for it.
 *
 * So the queue does not wait to be full: while it still has room it pushes
 * back. sigq_gate blocks every signal it may block in the host mask the
 * handler *returns to*, which leaves the rest of the burst queued in the
 * kernel -- keeping its order, its payloads and its RLIMIT_SIGPENDING
 * accounting, so a guest sender really is refused with EAGAIN at the limit,
 * exactly as it would be on a kernel. The next consumer with room opens the
 * gate again (sigq_ungate) and the kernel hands the signals straight back,
 * oldest first. The queue here is then a window onto the kernel's, and what a
 * kernel would not lose, this does not lose either.
 *
 * (One caveat, for whoever debugs this: the gate needs the host to honour
 * the mask in the frame it built. A kernel does, and so does qemu-user, which
 * restores the target mask from the frame's uc_sigmask on sigreturn. Valgrind
 * keeps a private copy and restores that instead, so under valgrind the gate
 * does nothing and a burst is back to dropping what will not fit.)
 *
 * The gate has to shut *early*, with slots to spare: a signal that reaches
 * this handler has already come off the kernel's queue, and there is no
 * putting it back -- blocking it then would drop the very instance in hand.
 * SIGQ_GATE slots of headroom is what "early" means, and it is enough for
 * what a shut gate still lets through (sig_gateable): five synchronous fault
 * numbers and SIGSYS, which are standard signals and so coalesce to one
 * instance each. The seventh is the control-channel kick, and a guest is
 * free to send that number itself -- the one arrival that can still find the
 * queue full, and the one the notice in sigq_push is there for. */
typedef struct {
    int signo;
    int code;
    int err;     /* si_errno; only a seccomp trap's RET_DATA uses it */
    int pid, uid, status;
    s64 utime, stime;   /* a child's notice (si_code > 0): its CPU time in
                         * clock ticks, as do_notify_parent puts it there */
    u64 addr;
    s64 value;   /* full guest sigval width, even on a 32-bit host */
    int thr;     /* aimed at this thread alone (tkill/tgkill, a SIGEV_THREAD_ID
                  * timer, a traced self-stop): the kernel keeps such a signal
                  * on the thread's own queue, and it dies with the thread --
                  * never handed to another (sig_retarget) */
    int ptraced; /* past its signal-delivery stop (sig_inject_local): taken
                  * without being reported to a tracer again */
    int poll;    /* a _sigpoll's (sig_poll_layout): si_band in pid and uid,
                  * si_fd in status -- the bytes the guest's own layout puts
                  * them in -- for a signalfd record to name them */
    u32 gen;     /* a stop signal's: Machine.jc_contgen as it was sent; a
                  * SIGCONT's: jc_stopgen -- which one sent after it has
                  * flushed it (prepare_signal) if they moved on (jc_stamp) */
} PendSig;

#define SIGQ_MIN 32       /* the fixed ring this used to be; now the floor */
#define SIGQ_MAX 16384    /* ...and the ceiling, whatever the rlimit says */

/* The floor lives in thread-local storage so an ordinary guest -- which never
 * has more than a signal or two pending -- allocates nothing at all. */
static __thread PendSig sigq_base[SIGQ_MIN];
static __thread PendSig *sigq;          /* == sigq_base until grown */
static __thread int sigq_cap;
static __thread volatile sig_atomic_t sigq_head, sigq_tail;
static __thread volatile sig_atomic_t sigq_grow_req;
/* Instances queued per signal number. The producer and the consumers are the
 * same thread (one interrupts the other), so these need atomicity but no
 * ordering: a plain read-modify-write in a consumer would lose the handler's
 * update if the handler landed inside it. They answer "what is pending" in
 * constant time, which a queue that may hold thousands of entries needs --
 * sig_pending_deliverable is polled from every blocking wait there is. */
static __thread u16 sigq_cnt[65];
/* ...and the entries a ptrace stop just handed on (PendSig.ptraced) and the
 * thread-directed ones (PendSig.thr), which sigq_pick ranks first: while there
 * are none, its scan can stop at the first entry of the number it wants. */
static __thread u32 sigq_ninj, sigq_nthr;
/* Host signals the gate blocked, and so the ones it may unblock again: the
 * emulator's own mask is not the guest's, and what was blocked before the
 * gate shut stays blocked after it opens. */
static __thread u64 sigq_gated;
#define SIGQ_GATE 8   /* free slots kept in hand for the gate to shut in */
__thread volatile sig_atomic_t g_sig_npend;

void sig_npend_raise(void) {
    g_sig_npend = 1;
    as_cpu_attn();   /* after: the loop the engine returns to reads the flag */
}

/* Read one of those counts. Atomic for the compiler's sake as much as the
 * CPU's: a plain load can be hoisted out of a poll loop, and the store that
 * would end the loop comes from a signal handler the optimizer cannot see. */
static u16 sigq_pend(int sig) {
    return __atomic_load_n(&sigq_cnt[sig], __ATOMIC_RELAXED);
}

/* How deep one thread's queue may go. The kernel bounds its pending queues
 * with RLIMIT_SIGPENDING, counted per user across the whole system; per thread
 * is the closest a per-thread queue gets, and it is never the stricter of the
 * two. Clamped at both ends so a guest can neither shrink it below the ring
 * that was always here nor make the emulator allocate without bound, and read
 * once -- it bounds an emulator-side buffer, not a guest-visible resource. */
static int sigq_limit(void) {
    static int cached;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (v) return v;
    struct rlimit rl;
    v = SIGQ_MAX;
    if (getrlimit(RLIMIT_SIGPENDING, &rl) == 0 &&
        rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < (rlim_t)SIGQ_MAX)
        v = (int)rl.rlim_cur;
    /* ARM64EMU_SIGQ_MAX caps it further, which is how the gate below gets tested:
     * pin the queue at its floor and every flood has to go through the
     * kernel's queue and back. */
    const char *cap = getenv("ARM64EMU_SIGQ_MAX");
    if (cap && *cap) {
        int n = atoi(cap);
        if (n > 0 && n < v) v = n;
    }
    if (v < SIGQ_MIN) v = SIGQ_MIN;
    __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    return v;
}

static int sigq_next(int t) { return t + 1 == sigq_cap ? 0 : t + 1; }

/* The queue's critical sections, where the capture handler must not land:
 * every host signal blocked but the host libc's own (32 up to its SIGRTMIN --
 * glibc's setxid broadcast and musl's __synccall wait for every thread to
 * answer theirs, and a thread that exits with one blocked never does), and
 * the mask before, to put back. By the raw syscall with the kernel's 64-bit
 * set: a sigfillset'd sigset_t is four bytes on 32-bit Bionic and blocked
 * nothing above 32 there -- none of the RT signals a flood is made of. */
u64 sig_helper_mask(void) {
    u64 all = ~0ULL;
    for (int s = 32; s < SIGRTMIN && s <= 64; s++) all &= ~(1ULL << (s - 1));
    return all;
}

static u64 host_block_all(void) {
    u64 all = sig_helper_mask(), prev = 0;
#ifdef SYS_rt_sigprocmask
    if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, &all, &prev, (size_t)8) == 0)
        return prev;
#endif
    sigset_t s, o;
    sigfillset(&s);
    sigemptyset(&o);
    pthread_sigmask(SIG_BLOCK, &s, &o);
    for (int i = 1; i <= 64; i++)
        if (sigismember(&o, i) == 1) prev |= 1ULL << (i - 1);
    return prev;
}

static void host_set_mask(u64 mask);   /* the restore: SIG_SETMASK, raw */

/* Ordinary context: double the queue, up to the limit. Signals are blocked
 * across the swap only -- the allocation itself is done first, outside it --
 * so the capture handler can never be appending into the buffer being
 * replaced, and never has to allocate. */
static void sigq_regrow(void) {
    sigq_grow_req = 0;
    int lim = sigq_limit();
    if (sigq_cap >= lim) return;
    int want = sigq_cap * 2;
    if (want > lim) want = lim;
    PendSig *nb = malloc((size_t)want * sizeof *nb);
    if (!nb) return;   /* keep what we have: the gate covers the shortfall */
    u64 prev = host_block_all();
    int n = 0;
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t)) nb[n++] = sigq[t];
    PendSig *old = sigq == sigq_base ? NULL : sigq;
    sigq = nb;
    sigq_cap = want;
    sigq_tail = 0;
    sigq_head = n;
    host_set_mask(prev);
    free(old);
}

/* What the gate must never hold back, whatever it costs. The control-channel
 * kick is itself the wake that gets a thread to a consumer, so blocking it is
 * a deadlock rather than a delay; a seccomp SIGSYS that arrives blocked
 * force-kills the process; and the synchronous fault numbers -- which reach
 * this handler only when a guest raises one deliberately -- are the numbers
 * the emulator's own nets need deliverable at every instant. */
static int sig_gateable(int hostsig) {
    if (hostsig == g_sig_kicksig || hostsig == SIGSYS) return 0;
    switch (hostsig) {
    case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
        return 0;
    default:
        return 1;
    }
}

/* Block `want` (host numbers, the kernel's 64-bit set) in the mask this
 * handler returns to, and remember what that added as the gate's to open
 * again. Async-signal-safe -- it is a few stores into the frame the kernel
 * built for us. */
static void sigq_gate_bits(void *uctx, u64 want) {
    if (!uctx) return;
    ucontext_t *uc = uctx;
    /* The kernel's own sigset -- 64 bits on every Linux architecture -- sits
     * at the front of this field whatever width the libc declares for it, and
     * rt_sigreturn restores the thread's mask from exactly there. Bionic's
     * 32-bit sigset_t is four bytes (it aliases the 64-bit one in a union), so
     * taking the declared width there gated only signals 1..32 -- and the RT
     * signals a flood is made of are all above that, which is why the gate did
     * nothing on an armv7 Android device and the queue went back to dropping.
     * The full width is used wherever the field demonstrably has the room for
     * it, which is the same thing the kernel already relies on. */
    u64 m = 0;
    size_t w = sizeof uc->uc_sigmask;
    if (w < sizeof m &&
        sizeof(ucontext_t) - offsetof(ucontext_t, uc_sigmask) >= sizeof m)
        w = sizeof m;
    if (w > sizeof m) w = sizeof m;
    memcpy(&m, &uc->uc_sigmask, w);
    u64 gate = want;
    if (w < sizeof m) gate &= (1ULL << (w * 8)) - 1;
    gate &= ~m;                     /* what was already blocked is not ours */
    if (!gate) return;
    m |= gate;
    memcpy(&uc->uc_sigmask, &m, w);
    __atomic_fetch_or(&sigq_gated, gate, __ATOMIC_RELAXED);
}

/* Shut the gate: block every signal that may be blocked, so the queue takes
 * nothing more until a consumer has made room. */
static void sigq_gate(void *uctx) {
    u64 gate = 0;
    for (int i = 1; i <= 64; i++)
        if (sig_gateable(i)) gate |= 1ULL << (i - 1);
    sigq_gate_bits(uctx, gate);
}

/* A standard signal that arrives while one of its number is pending here is
 * discarded, as a kernel discards it -- but a kernel's discarding costs the
 * target nothing, while here every instance has already been delivered to
 * this handler: a host signal frame and a sigreturn apiece, on the thread the
 * signal is for. A thread sent one in a loop (fixtures/sigtramp.c's flood, a
 * watchdog poking a busy worker) did hardly anything else, and where host
 * delivery is dear it hardly ran at all: 20000 guest deliveries took 5 s
 * here, 53 s on a CI runner's VM and over an hour in its 32-bit build. So
 * the number is held in the mask the handler returns to, like the gate's own,
 * and the next instances coalesce in the kernel's pending set, costing this
 * thread nothing, while ours waits for the guest; the next consumer opens it
 * again (sigq_ungate), and the one instance the kernel kept comes in then --
 * the kernel's one-pending rule, with the guest's delivery as the moment that
 * ends it. Not the job-control numbers, whose pending instances a kernel
 * flushes against each other (prepare_signal: a held SIGTSTP would come in
 * after the SIGCONT that flushed it), nor SIGCHLD, whose notices the watcher
 * keeps account of; and never one the gate may not hold. Host and guest
 * numbers agree below 32 (sig_set_to_host maps only the ones held out). */
static u64 sig_set_to_host(u64 gset);
static void sigq_hold(int sig, void *uctx) {
    switch (sig) {
    case SIGCHLD: case SIGCONT: case SIGTSTP: case SIGTTIN: case SIGTTOU:
        return;
    }
    if (!sig_gateable(sig)) return;
    u64 bit = sig_set_to_host(1ULL << (sig - 1));
    if (bit == 1ULL << (sig - 1)) sigq_gate_bits(uctx, bit);
}

/* Unblock a set given as the kernel's own 64-bit mask. A libc's sigset_t may
 * be narrower (Bionic's 32-bit one is four bytes, and its sigaddset refuses
 * every RT signal), and RT signals are exactly what the gate holds, so the raw
 * syscall is the only thing that can express the set. */
static void host_unblock_mask(u64 mask) {
    if (!mask) return;
#ifdef SYS_rt_sigprocmask
    u64 k = mask;
    if (syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &k, (void *)0, (size_t)8) == 0)
        return;
#endif
    sigset_t s;
    sigemptyset(&s);
    for (int i = 1; i <= 64; i++)
        if (mask & (1ULL << (i - 1))) sigaddset(&s, i);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
}

/* Ordinary context: open the gate, whatever the queue looks like. The kernel
 * delivers the unblocked signals inside this call, so a caller that runs it
 * first sees a queue that is up to date -- and if the flood is still coming,
 * the gate simply shuts again a few entries later. */
static u64 sig_host_blockmask(void);
static void sigq_ungate_now(void) {
    u64 host = __atomic_exchange_n(&sigq_gated, 0, __ATOMIC_RELAXED);
    if (!host) return;
    /* Whatever the guest has since blocked stays blocked: its mask is
     * mirrored onto the host's (sig_sync_host_mask), and that mirroring
     * outranks the gate and undoes itself when the guest unblocks. */
    host &= ~sig_host_blockmask();
    host_unblock_mask(host);
}

/* ...and the same, once there is room for what comes back through it. This is
 * the one every consumer calls. */
static void sigq_ungate(void) {
    if (!__atomic_load_n(&sigq_gated, __ATOMIC_RELAXED)) return;
    int used = sigq_head - sigq_tail;
    if (used < 0) used += sigq_cap;
    if (sigq_cap - 1 - used < 2 * SIGQ_GATE) return;   /* not enough room yet */
    sigq_ungate_now();
}

/* Forget what the gate holds without unblocking any of it: the caller has
 * taken the host mask over for its own reasons (leader_park's parked zombie,
 * whose queue nobody drains) and those signals are better left with the
 * kernel, where its own unblock will find them. */
void sig_gate_forget(void) {
    __atomic_store_n(&sigq_gated, 0, __ATOMIC_RELAXED);
}

/* Every consumer's first act: make sure this thread's queue exists (a thread
 * that never ran sig_tls_prewarm cannot be one guest code runs on, but the
 * check costs a load) and honour a growth request the handler left behind. */
static void sigq_sync(void) {
    if (!sigq) { sigq = sigq_base; sigq_cap = SIGQ_MIN; }
    if (sigq_grow_req) sigq_regrow();
    if (sigq_gated) sigq_ungate();
}

/* Give up any grown buffer and empty the queue. Ordinary context (a fork
 * child, thread exit); signals are blocked across it because the handler may
 * still fire on this thread afterwards -- it lands back in the static floor. */
static void sigq_reset(void) {
    /* Before the mask is captured below, so the restore cannot put the gate's
     * blocks back: this thread is starting over (a fork child) or ending, and
     * nothing here is holding anything for the kernel. */
    sigq_ungate_now();
    u64 prev = host_block_all();
    PendSig *old = sigq == sigq_base ? NULL : sigq;
    sigq = sigq_base;
    sigq_cap = SIGQ_MIN;
    sigq_head = sigq_tail = 0;
    sigq_grow_req = 0;
    sigq_gated = 0;   /* anything caught during the ungate above goes with the
                       * entries: the queue this reset leaves behind is empty */
    memset((void *)sigq_cnt, 0, sizeof sigq_cnt);
    sigq_ninj = sigq_nthr = 0;
    g_sig_npend = 0;
    host_set_mask(prev);
    free(old);
}

void sig_tls_release(void) { sigq_reset(); }

/* fork(2) gives the child an empty pending set -- "the child does not inherit
 * its parent's pending signals". Every other emulator queue is per-process
 * state the child re-derives; this one is per-thread and came across in the
 * copy, so the child would deliver signals aimed at its parent. A shell that
 * blocks SIGINT or SIGCHLD around fork -- which is what a shell does -- is all
 * it takes: whatever was pending at that moment ran in the child too, at its
 * next unblock.
 *
 * A signal sent to the CHILD is its own from the moment it has a pid, though,
 * and the copied queue cannot tell the two apart: caught before the queue was
 * emptied, the child's went with its parent's. That was no narrow window, the
 * child setting itself up first: a kill() right after the fork was lost every
 * time, and `cmd & kill $!` left cmd running. So the host's signals are held
 * from before the fork (sig_hold_all) until the queue is the child's own: the
 * parent's are in the copy or never reach the child, and the child's wait in
 * the kernel until this opens the mask, to the guest's own blocked set -- what
 * the gate had blocked host-side for the parent is not held back here. */
static void rq_fork_child(void);
static u32 cw_on, cw_tok, cw_hold, cw_turn, cw_poked;   /* (the SIGCHLD watcher's, below) */
static u64 sig_host_blockmask(void);

u64 sig_hold_all(void) { return host_block_all(); }
void sig_release(u64 mask) { host_set_mask(mask); }

void sig_fork_child(void) {
    sig_gate_forget();   /* or the reset would open it ahead of time */
    sigq_reset();
    rq_fork_child();
    /* No watcher came across (no thread does), and nothing of its is ours --
     * nor what it held, where it could not be parked in time: nobody would
     * ever be done with that, and every unblock of SIGCHLD wait for it. */
    __atomic_store_n(&cw_on, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cw_tok, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cw_hold, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cw_turn, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cw_poked, 0, __ATOMIC_RELAXED);
    /* The kick timer is the forking thread's and did not come across (no
     * POSIX timer does): this thread, the child's only one, makes its own
     * (the inherited handle is not deleted -- it is not ours to delete). */
    sig_kick_timer_init();
    host_set_mask(sig_host_blockmask());
}

/* Append one captured signal. Async-signal-safe: no allocation, no lock, and
 * the only producer is this thread's own handlers, which never nest -- or the
 * thread itself with them kept out (sigq_push_local). Returns
 * 0 when it is not queued -- because a standard signal is already pending, as
 * on a kernel, or because the queue is full and it had to be dropped. */
static int sigq_push(const PendSig *p, void *uctx) {
    int sig = p->signo;
    if (sig < 1 || sig > 64 || !sigq) return 0;
    if (sig < 32 && sigq_pend(sig)) {   /* standard: one pending instance */
        sigq_hold(sig, uctx);
        return 0;
    }
    int cap = sigq_cap, head = sigq_head, tail = sigq_tail;
    int used = head - tail;
    if (used < 0) used += cap;
    if (used * 4 >= cap * 3) sigq_grow_req = 1;   /* ask, before it is too late */
    int next = head + 1 == cap ? 0 : head + 1;
    if (next == tail) {
        /* Nothing left but to drop it -- and to say so. The gate below is
         * what makes this unreachable in practice: it shuts with SIGQ_GATE
         * slots still free, and only the signals it may not block
         * (sig_gateable) can go on arriving after that. Composed by hand and
         * written with write(2): this is a signal handler. */
        static char warned;
        if (!warned && emu_notice_on()) {
            warned = 1;
            static const char msg[] = "arm64emu: pending-signal queue full, "
                                      "dropping signals\n";
            emu_notice(msg, sizeof msg - 1);
        }
        return 0;
    }
    sigq[head] = *p;
    __atomic_fetch_add(&sigq_cnt[sig], 1, __ATOMIC_RELAXED);
    if (p->ptraced) __atomic_fetch_add(&sigq_ninj, 1, __ATOMIC_RELAXED);
    if (p->thr) __atomic_fetch_add(&sigq_nthr, 1, __ATOMIC_RELAXED);
    sigq_head = next;
    sig_npend_raise();
    /* Room for SIGQ_GATE more and no consumer in sight: shut the gate now,
     * while this handler still has a frame to shut it in. Shutting it again
     * on every later arrival costs nothing -- the mask bits are already set,
     * and sigq_gate sees that and returns. */
    if (cap - 2 - used < SIGQ_GATE) sigq_gate(uctx);
    return 1;
}

/* sigq_push from ordinary context. The capture handler is the ring's
 * producer, and the only writer of its head: one landing between this
 * thread's read of the head and its store of the next one wrote the same slot
 * -- one of the two entries lost, and its count left raised, after which a
 * standard signal of that number was taken for pending and never queued
 * again. So the handler is kept out for the push. */
static int sigq_push_local(const PendSig *p) {
    u64 prev = host_block_all();
    int r = sigq_push(p, NULL);
    host_set_mask(prev);
    return r;
}

/* The flag is the lever the emulator's own call-outs pull as well -- a
 * tracer's kick (g_ptrace_kick), execve's de_thread (stop_gen), a sibling's
 * fork holding the group (fork_gate_due) -- and an empty queue says nothing
 * about those: one that came after the run loop served kicks and before the
 * delivery lowered the flag was left with the flag down, so the check at the
 * next SVC did not see it, and a tracee went back into its pause() with a
 * PTRACE_INTERRUPT unserved -- its tracer waiting for a stop that never came
 * (a quarter of the runs of tests/ptrace/execstopped.c under qemu-user, whose
 * signals arrive late). */
static int sig_callout_waiting(void) {
    return g_ptrace_kick ||
           __atomic_load_n(&g_machine.stop_gen, __ATOMIC_ACQUIRE) != g_tls.stop_gen ||
           fork_gate_due(&g_machine);
}

/* Lower g_sig_npend for a queue the consumer has just seen empty -- but
 * lower it FIRST and look again after. The capture handler lands anywhere in
 * the consumer; it writes the entry, moves the head and then raises the flag,
 * so one that landed between the consumer's look and a plain store of 0 left
 * its entry queued behind a lowered flag. Nothing then brought the thread to
 * the delivery point (the engines leave guest code for the attention the
 * raise brings, and a standard signal already queued is not queued, or
 * flagged, again), and a thread
 * flooded with two standard signals stranded both and never ran a handler
 * again. Lowered first, a capture after the store raises it again, and one
 * before is in the queue the second look sees. */
static void sigq_lower_npend(void) {
    g_sig_npend = 0;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (sigq_tail != sigq_head || sig_callout_waiting()) sig_npend_raise();
}

/* Remove queue slot `t`, keeping the rest in arrival order: the entries older
 * than it shift up by one and the tail follows them. (Shifting the *newer*
 * ones down instead would have to move the head, which only the handler may
 * write.) */
static void sigq_take(int t) {
    __atomic_fetch_sub(&sigq_cnt[sigq[t].signo], 1, __ATOMIC_RELAXED);
    if (sigq[t].ptraced) __atomic_fetch_sub(&sigq_ninj, 1, __ATOMIC_RELAXED);
    if (sigq[t].thr) __atomic_fetch_sub(&sigq_nthr, 1, __ATOMIC_RELAXED);
    for (int u = t; u != sigq_tail; ) {
        int prev = u ? u - 1 : sigq_cap - 1;
        sigq[u] = sigq[prev];
        u = prev;
    }
    sigq_tail = sigq_next(sigq_tail);
    if (sigq_tail == sigq_head) sigq_lower_npend();
}

static int is_sync_sig(int sig);

/* Is an instance of `sig` queued that has not been through its
 * signal-delivery stop (PendSig.ptraced)? A walk of what the ring holds
 * now, as sigq_pick's: the handler only ever adds past the head. */
static int sigq_unstopped(int sig) {
    if (!sigq_pend(sig)) return 0;
    if (!__atomic_load_n(&sigq_ninj, __ATOMIC_RELAXED)) return 1;
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t))
        if (sigq[t].signo == sig && !sigq[t].ptraced) return 1;
    return 0;
}

/* The kernel's SYNCHRONOUS_MASK: taken ahead of any other pending signal of
 * the same queue, whatever its number (next_signal). */
static int sig_sync_prio(int sig) {
    return is_sync_sig(sig) || sig == SIGSYS;
}

/* The slot of the entry the kernel's dequeue_signal would take next, among
 * the numbers in `allowed` (-1 if none): the thread's own queue before the
 * process's, and within either a synchronous signal first, then the lowest
 * number, then the oldest of that number (next_signal) -- ahead of all of
 * them, one a ptrace stop has just handed on, which is in hand rather than
 * pending. The ring holds what the host dequeued for this thread in the
 * host's own order, which is this one for everything it took in one go; but
 * what piles up across time -- signals caught while the thread sat in a
 * ptrace stop, an attach's SIGSTOP (ptrace_service_kick) -- used to be taken
 * oldest first, whatever its number and queue. */
static int sigq_pick(u64 allowed) {
    u64 pend = 0;
    for (int s = 1; s <= 64; s++)
        if (sigq_pend(s)) pend |= 1ULL << (s - 1);
    pend &= allowed;
    if (!pend) return -1;
    u64 sync = pend & ((1ULL << (SIGSEGV - 1)) | (1ULL << (SIGBUS - 1)) |
                       (1ULL << (SIGILL - 1)) | (1ULL << (SIGTRAP - 1)) |
                       (1ULL << (SIGFPE - 1)) | (1ULL << (SIGSYS - 1)));
    int first = __builtin_ctzll(sync ? sync : pend) + 1;
    /* The best key there can be: with no injected or thread-directed entry
     * about, the first entry of `first` is it. */
    u32 floor = (__atomic_load_n(&sigq_ninj, __ATOMIC_RELAXED) ? 0 : 1u << 9) |
                (__atomic_load_n(&sigq_nthr, __ATOMIC_RELAXED) ? 0 : 1u << 8) |
                (sig_sync_prio(first) ? 0 : 1u << 7) | (u32)first;
    int best = -1;
    u32 bestkey = ~0u;
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t)) {
        const PendSig *q = &sigq[t];
        if (!(allowed & (1ULL << (q->signo - 1)))) continue;
        u32 key = (q->ptraced ? 0 : 1u << 9) | (q->thr ? 0 : 1u << 8) |
                  (sig_sync_prio(q->signo) ? 0 : 1u << 7) | (u32)q->signo;
        if (key < bestkey) {
            bestkey = key;
            best = t;
            if (key <= floor) break;
        }
    }
    return best;
}

/* Set by sig_kick_net for every one of the emulator's OWN uses of the reserved
 * signal -- a tracer's attach/INTERRUPT kick, a tracee's wake of its tracer,
 * execve's de_thread call-out. All three are deliberately delivered without
 * SA_RESTART so they interrupt whatever host syscall the thread is blocked in;
 * this flag is what lets the dispatcher tell that EINTR apart from one the guest
 * is entitled to see, and restart the call instead of reporting it
 * (syscall_restart_internal). Cleared per dispatch. */
__thread volatile sig_atomic_t g_sig_selfintr;

/* Guest rt-signal remap: guest signals 32/33 are the *guest* libc's internal
 * numbers (its SIGTIMER/SIGCANCEL) but collide with the *host* libc's own
 * internal handlers, so they can never be raised as host signals. A POSIX
 * timer the guest arms with signo 32/33 (glibc/musl SIGEV_THREAD helpers do
 * exactly this) is instead created with a reserved high host RT signal and
 * translated back to the guest number at capture time. Armed on first use so
 * a guest that never touches 32/33 keeps the host numbers for itself. */
static int g_sig_remap_host[2];           /* host carriers for guest 32, 33 */
#define SIG_REMAP32_HOST g_sig_remap_host[0]
#define SIG_REMAP33_HOST g_sig_remap_host[1]
static int g_sig_remap_armed[2];          /* [0]: 32, [1]: 33 (atomic flags) */

/* The third reserved number: the ptrace attach / de_thread call-out kick
 * (PTRACE_KICKSIG, ptrace.h). It lives here because all three are picked
 * together -- see sig_probe_reserved, which chroot_main() calls before anything can
 * read any of them (SIGRTMAX is a function call on glibc, so none of the three
 * can carry its default as a static initializer). */
int g_sig_kicksig;

/* ---- the capture kick: a guest signal must not sleep behind a syscall ------
 *
 * A guest signal reaches this thread as a host signal, and the host handler
 * (host_catcher) queues it for the run loop to deliver at its next safe
 * boundary. Where the thread is at that instant decides how it gets there:
 * in guest code, the engines' levers bring it out; blocked in a host
 * syscall, the handler's return gives that syscall EINTR (none of the
 * catchers has SA_RESTART) and the dispatcher brings it out. There is a third
 * place, and it used to be a hole: inside the dispatcher but BEFORE the
 * host syscall has been entered -- the handler runs, queues the signal, and
 * returns to a thread that then enters the syscall and sleeps, with nothing
 * left to interrupt it, the host signal having been consumed queuing it. A
 * kernel has no such hole: a signal that arrives before a task enters a
 * syscall is delivered before the task's next instruction, and one pending
 * at entry makes an interruptible wait return at once.
 *
 * Narrow as the window is, glibc's setxid broadcast walks straight into it:
 * every setresuid signals every other thread and waits for each to run its
 * handler, and a thread that has just returned from that handler re-enters
 * the futex it was interrupted in -- pthread_join, the setxid lock -- in the
 * same microseconds the next broadcast reaches it. tests/fixtures/sigsvc.c
 * wedged in three runs of three.
 *
 * So a capture that lands while the run loop is between its SVC check and
 * the dispatcher's return (g_sig_in_syscall, loop.c) arms a one-shot host
 * timer aimed at this thread (SIGEV_THREAD_ID, the reserved
 * kick signal, CLOCK_MONOTONIC), first at 200 us and then every millisecond
 * until the run loop reaches its delivery point and disarms it. Wherever the
 * thread is by then, the kick brings it to the boundary: a syscall it has
 * entered gets the EINTR the capture could not give it (sig_kick_net sets
 * the self-interrupt flag, so the guest never sees that EINTR: the call is
 * restarted around the delivery like any of our own interruptions); one it
 * has not yet entered is preceded by the SVC check (loop.c). A kick that
 * finds nothing to do -- the boundary was reached on its own before the
 * timer fired -- is the same invisible restart. The timer is per thread,
 * created before the thread runs guest code and deleted when it ends; it is
 * not inherited by fork (no POSIX timer is), so a child makes its own. Where
 * a timer cannot be had (a host out of them), the hole stays as it was and
 * says so once. */
#define SIGQ_KICK_MAGIC 0x6b49434b   /* 'kICK': si_value of the timer's signal */
__thread volatile sig_atomic_t g_sig_in_syscall;

/* An EINTR of ours, for the boundary to undo (syscall_restart_internal):
 * claimed only while a syscall dispatch is on this thread. One of our own
 * signals, or one the guest is never to have, handled anywhere else --
 * parked in a stop, at the boundary itself, in guest code -- interrupted no
 * call of the guest's. Claimed all the same, the mark outlived the moment and
 * restarted the next call the boundary found interrupted, whose fate a
 * signal's own disposition had just settled otherwise: a traced thread's
 * epoll_wait, cut short by a signal its tracer suppressed, ran on to its
 * timeout where a kernel answers EINTR, whenever a kick reached the thread
 * during that stop -- every time under qemu-user, which hands signals on late. */
static inline void sig_selfintr(void) {
    if (g_sig_in_syscall) g_sig_selfintr = 1;
}
static __thread timer_t g_kick_timer;
static __thread int g_kick_timer_ok;
__thread volatile sig_atomic_t g_kick_armed;   /* machine.h */

void sig_kick_timer_init(void) {
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = g_sig_kicksig;
    sev.sigev_value.sival_int = SIGQ_KICK_MAGIC;
#ifdef sigev_notify_thread_id
    sev.sigev_notify_thread_id = (pid_t)syscall(SYS_gettid);
#else
    sev._sigev_un._tid = (pid_t)syscall(SYS_gettid);   /* glibc union field */
#endif
    g_kick_armed = 0;
    g_kick_timer_ok = timer_create(CLOCK_MONOTONIC, &sev, &g_kick_timer) == 0;
    if (!g_kick_timer_ok) {
        static int warned;
        int e = errno;
        if (emu_notice_on() && !__atomic_exchange_n(&warned, 1, __ATOMIC_RELAXED))
            emu_noticef("arm64emu: no host timer for the signal kick "
                        "(%s); a guest signal caught as a thread enters a "
                        "blocking syscall may wait for it\n", strerror(e));
    }
}

void sig_kick_timer_fini(void) {
    if (!g_kick_timer_ok) return;
    timer_delete(g_kick_timer);
    g_kick_timer_ok = 0;
    g_kick_armed = 0;
}

/* From the capture handler: timer_settime is a bare syscall, and the flag is
 * this thread's own. */
static void sig_kick_timer_arm(void) {
    if (!g_kick_timer_ok || g_kick_armed) return;
    g_kick_armed = 1;
    struct itimerspec its = { { 0, 1000000L }, { 0, 200000L } };
    timer_settime(g_kick_timer, 0, &its, NULL);
}

/* From the run loop, at its delivery point, when g_kick_armed is up. */
void sig_kick_timer_disarm(void) {
    if (!g_kick_armed) return;
    g_kick_armed = 0;
    struct itimerspec its = { { 0, 0 }, { 0, 0 } };
    timer_settime(g_kick_timer, 0, &its, NULL);
}

static int sig_remap_to_guest(int sig) {
    if (sig == SIG_REMAP32_HOST &&
        __atomic_load_n(&g_sig_remap_armed[0], __ATOMIC_ACQUIRE)) return 32;
    if (sig == SIG_REMAP33_HOST &&
        __atomic_load_n(&g_sig_remap_armed[1], __ATOMIC_ACQUIRE)) return 33;
    return sig;
}

/* Host signal number -> the guest number it stands for: the inverse of
 * sig_send_host_nr, for reading back a number the guest gave us to install on
 * the host (fcntl F_GETSIG). */
int sig_guest_nr(int sig) { return sig_remap_to_guest(sig); }

/* ---- picking the three reserved host signals ----
 *
 * The emulator needs three host signal numbers of its own: the control-channel
 * kick and the two carriers above. The top of the RT range is the natural
 * choice -- nothing in practice sends SIGRTMAX, and the host libcs reserve from
 * the *bottom* (32/33) -- but choosing them at compile time assumed something
 * that is not always true: that the host can deliver the number we picked.
 *
 * Under a user-mode emulator it may not. qemu-user reserves host RT signals for
 * itself and shifts the guest's range up, so the top three *target* RT signals
 * have no host number left to map onto: sigaction on them succeeds, and then
 * kill fails with ESRCH and rt_sigqueueinfo with EINVAL. That is a silent trap,
 * because every user of these signals is a wake-up whose absence looks like a
 * hang rather than an error -- a tracer blocked in wait4 that the tracee can no
 * longer knock out of it, an execve waiting for siblings that never hear the
 * call-out, a guest POSIX timer that never fires. The whole ptrace tier of the
 * suite deadlocked exactly this way on an armhf-under-qemu-arm host.
 *
 * So probe instead of assume: take the three highest RT numbers this host will
 * actually deliver to itself. On a host with nothing in the way that is
 * SIGRTMAX, SIGRTMAX-1, SIGRTMAX-2 -- the three these numbers were fixed at
 * before -- so this changes nothing where nothing is wrong. The kick is
 * assigned first, being the one whose loss deadlocks the emulator itself.
 *
 * ARM64EMU_SIGRT_MAX=N caps the search, which is how the fallback gets exercised on
 * a host that has no hole of its own. */
static volatile sig_atomic_t sig_probe_hit;   /* not __thread: see sig_tls_prewarm */

static void sig_probe_catcher(int sig, siginfo_t *si, void *uctx) {
    (void)sig; (void)si; (void)uctx;
    sig_probe_hit = 1;
}

/* Can this host both queue `sig` to us and run a handler for it? Delivery is
 * synchronous on the unblocking below, so one round trip answers it. */
static int sig_deliverable(int sig) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = sig_probe_catcher;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(sig, &sa, &old) != 0) return 0;

    sigset_t one, prev;
    sigemptyset(&one);
    sigaddset(&one, sig);
    sigprocmask(SIG_UNBLOCK, &one, &prev);   /* an inherited block would hide it */

    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = sig;
    si.si_code = SI_QUEUE;                   /* the form every kick uses */
    si.si_pid = getpid();
    si.si_uid = (int)getuid();
    si.si_value.sival_int = 0;
    sig_probe_hit = 0;
    int ok = syscall(SYS_rt_sigqueueinfo, (pid_t)getpid(), sig, &si) == 0 &&
             sig_probe_hit;

    sigprocmask(SIG_SETMASK, &prev, NULL);
    sigaction(sig, &old, NULL);
    return ok;
}

static void sig_probe_host(void);

void sig_probe_reserved(void) {
    int *slot[3] = { &g_sig_kicksig, &g_sig_remap_host[0], &g_sig_remap_host[1] };
    g_sig_kicksig = SIGRTMAX;                 /* the defaults, in case the host */
    g_sig_remap_host[0] = SIGRTMAX - 1;       /* answers nothing below */
    g_sig_remap_host[1] = SIGRTMAX - 2;

    const char *cap = getenv("ARM64EMU_SIGRT_MAX");
    int top = SIGRTMAX;
    if (cap && *cap) {
        int n = atoi(cap);
        if (n > 0 && n < top) top = n;
    }
    int n = 0;
    for (int s = top; s >= SIGRTMIN && n < 3; s--) {
        if (s == 32 || s == 33) continue;     /* host-libc internal rt signals */
        if (sig_deliverable(s)) *slot[n++] = s;
    }
    /* Fewer than three usable numbers leaves the rest at their defaults: there
     * is nothing better to pick, and it is what this code did before. */
    sig_probe_host();
}

/* Touch, from ordinary context, every __thread variable a signal handler can
 * reach. On Bionic the toolchain lowers __thread to emulated TLS, and the
 * FIRST access a thread makes to each such variable goes through
 * __emutls_get_address, which calls malloc for the thread's slot -- so a
 * handler must never be a thread's first toucher. It was: the first SIGCHLD a
 * guest shell's process ever captured could land inside fork(2), where
 * Bionic's atfork prepare holds the allocator lock, and host_catcher's ring
 * access then parked the thread on scudo's futex forever, every signal masked
 * and the children left as zombies (found by the Alpine sh tests on Termux;
 * the busybox pipeline hung on the spot). glibc's native TLS makes all of
 * these plain register-relative loads, so other hosts never see it -- and
 * this function is a few loads there. Called before the handlers are
 * installed (main) and by every new host thread before it runs guest code
 * (thread_entry); fork children inherit the forker's already-warmed slots. */
void sig_tls_prewarm(void) {
    (void)*(volatile sig_atomic_t *)&sigq_head;
    (void)*(volatile sig_atomic_t *)&sigq_tail;
    (void)*(volatile sig_atomic_t *)&sigq_grow_req;
    (void)*(volatile int *)&sigq_base[0].signo;
    (void)*(volatile u16 *)&sigq_cnt[0];
    if (!sigq) { sigq = sigq_base; sigq_cap = SIGQ_MIN; }   /* the queue itself */
    (void)*(volatile sig_atomic_t *)&g_sig_npend;
    (void)*(volatile sig_atomic_t *)&g_ptrace_kick;   /* sig_kick_net */
    (void)*(volatile sig_atomic_t *)&g_sig_in_syscall; /* the kick timer's */
    (void)*(volatile sig_atomic_t *)&g_kick_armed;
    (void)*(volatile int *)&g_kick_timer_ok;
    (void)*(volatile timer_t *)&g_kick_timer;
    (void)*(volatile s32 *)&g_tls.tid;                /* handlers read g_tls */
    bus_tls_prewarm();   /* mem.c: bus_catcher's g_bus_jb/g_bus_armed/g_bus_cpu */
}

static void host_catcher(int sig, siginfo_t *si, void *uctx);
static void sig_capture_push(PendSig *p, void *uctx);
static int sig_chld_emulating(void);

/* The capture handler, for the nets that own a number and forward what is a
 * signal rather than a fault (mem.c's SIGBUS net). */
void sig_host_catch(int sig, siginfo_t *si, void *uctx) { host_catcher(sig, si, uctx); }

/* A host siginfo as the guest's PendSig: the number translated back from a
 * carrier, the fields the frame writer wants. Async-signal-safe (plain
 * loads): host_catcher runs it, and so does a sigtimedwait that dequeued
 * from the kernel. */
static int rq_claim(int sig, const siginfo_t *si, PendSig *out);
static pid_t rq_pid;   /* (rq_tab's, below) */
static int rq_put(const PendSig *p);
static int rq_put_quick(const PendSig *p);
static void cw_taken(void);
static int cw_overtake(PendSig *p);
static void cw_resend(void);
static int cw_self(void);
static int rq_stale(const siginfo_t *si);

/* What the host can carry of a siginfo and do with SIGCHLD's flags, as
 * measured once at startup (sig_probe_host). 1 on every kernel; qemu-user,
 * the host of the ARM32 test tier, fails both. Plain ints: written before
 * the first handler and the first thread, read from handlers after. */
static int g_sig_sicode_ok = 1;   /* a private si_code, si_errno and si_value
                                   * go out and come back as they were */
static int g_sig_chld_delay;      /* ARM64EMU_SIGCHLD_DELAY, ms (sig_chld_verdict) */
static int g_sig_cw_delay;        /* ARM64EMU_SIGCHLD_WATCH_DELAY, the watcher's */
static int g_sig_nocld_ok = 1;    /* SA_NOCLDWAIT reaps and SA_NOCLDSTOP
                                   * spares the notices */
static int g_sig_poscut;          /* a queued siginfo with a code >= 0 arrives
                                   * with its pid and uid alone (sig_probe_poscut) */
static int g_sig_sfd16;           /* a signalfd hands si_code back as its low
                                   * sixteen bits (1), or is made to (2):
                                   * sig_probe_sfd16, sig_sfd_code */

/* rt_tgsigqueueinfo's mark on the host siginfo it sends (sys_sig.c). The
 * kernel queues such a signal on the one thread's own list, and a signal on
 * that list is that thread's alone -- it is not handed to a sibling when the
 * thread blocks it or exits (sig_retarget) -- but nothing in the siginfo the
 * capture handler is given says which list it came off. So the sender says
 * it, and says it in si_code: the one field, with the signal number, the
 * errno and the SI_QUEUE payload, that reaches the receiver whatever it is --
 * a 64-bit kernel rebuilds a 32-bit process's siginfo field by field, and
 * anything a layout does not name (a word past si_value, where the mark used
 * to ride) never arrives. A code from -1 down to -SIG_THR_SPAN is carried
 * SIG_THR_BIAS lower: still negative, which is what lets it be sent to
 * another thread at all, and neither SI_TIMER nor SI_SIGIO, whose layouts
 * differ. Every code a sender can use for a thread-directed queue that is
 * not its own falls in that span (SI_QUEUE, SI_MESGQ, SI_ASYNCIO, ...);
 * one that does not is carried as it is and taken for the process's. The
 * guest never sees the carried value: its siginfo is rebuilt from PendSig. */
#define SIG_THR_BIAS 0x7fffff00
#define SIG_THR_SPAN 127

/* Every code a mark or a carrier of ours sends is drawn from one band, at the
 * bottom of the negative range: the thread mark's and the origin mark's spans
 * (SIG_THR_BIAS, SIG_ORG_BIAS) and the job-control carriers' ranges
 * (SIG_JC_BIAS), all of -SIG_CODE_BAND and below. A guest may queue a code of
 * that band itself -- the kernel lets a process claim any negative one, and
 * an emulator running in the guest marks its own signals the same way -- and
 * sent on as written it would be read for one of ours: arm64emu's own
 * sig_probe_sicode, run in a guest, sent its kick with a code of the
 * SIGSTOP carrier's range, and the emulator underneath stopped. So a guest's
 * queued siginfo with such a code goes through the receiver's inbox
 * (sig_carry_send), which carries it exactly. */
#define SIG_CODE_BAND 0x7ffff000

int sig_thread_code(int code) {
    /* Not on a host that cannot carry the mark (sig_probe_host): there the
     * signal goes through the receiver's inbox, whose slot names the thread
     * (sig_carry_send) -- or, with no inbox, as the sender gave it, taken
     * for the process's. */
    if (!g_sig_sicode_ok) return code;
    return (code < 0 && code >= -SIG_THR_SPAN) ? code - SIG_THR_BIAS : code;
}

int sig_thread_uncode(int *code) {
    if (*code > -(SIG_THR_BIAS + 1) || *code < -(SIG_THR_BIAS + SIG_THR_SPAN))
        return 0;
    *code += SIG_THR_BIAS;
    return 1;
}

/* ...and the mark of the rest of a guest's queued siginfos -- rt_sigqueueinfo
 * and pidfd_send_signal's, aimed at the process -- in a span of its own: the
 * siginfo a guest queues is the guest's to fill, and goes to the receiver as
 * the sender wrote it, si_pid and si_uid included, where one a process outside
 * the guest queued has them in the host's terms (sig_ident). The thread mark
 * says it as well. Not on a host that cannot carry it, as above: there a
 * guest's queued siginfo goes through the receiver's inbox instead
 * (sig_carry_send, SIG_CARRY_QUEUED), which only a guest posts to, and one
 * that found no room there is told by whom it names (sig_ident). */
#define SIG_ORG_BIAS 0x7ffffe00

int sig_origin_code(int code) {
    if (!g_sig_sicode_ok) return code;
    return (code < 0 && code >= -SIG_THR_SPAN) ? code - SIG_ORG_BIAS : code;
}

int sig_queue_uncode(int *code, int *thr) {
    *thr = sig_thread_uncode(code);
    if (*thr) return 1;
    if (*code > -(SIG_ORG_BIAS + 1) || *code < -(SIG_ORG_BIAS + SIG_THR_SPAN))
        return 0;
    *code += SIG_ORG_BIAS;
    return 1;
}

/* ---- whose a signal is -----------------------------------------------------
 *
 * A kernel fills in si_pid and si_uid of the signals it sends (kill, tkill, a
 * child's notice, a message queue's) as the receiver sees the sender: its pid
 * in the receiver's pid namespace -- 0 for one outside it -- and its real uid
 * mapped into the receiver's user namespace (send_signal_locked). The host
 * filled them in as the host sees it: the pid of a process the guest cannot
 * see, and the uid the emulator runs as, never the fake one the sender had
 * under --fake-id, nor the one a setuid moved it to. So they are filled in
 * again here, from the registry (proctab_ident): a guest sender's pid as it
 * is, with its real uid; anyone else 0, with the host uid seen as the guest
 * sees file owners (remap_uid). A child's notice names our own child, which
 * is always the guest's, whatever the registry still knows of it. A siginfo
 * someone queued says what its sender wrote, and a guest's goes as written
 * (`own`: it bore the mark); one from outside the guest has a kernel's
 * treatment, its pid 0 and its uid mapped -- and where the mark could not be
 * carried, a queued siginfo naming a guest process is taken for a guest's.
 * The layouts with no pid or uid in them are left alone: a fault's, a
 * timer's, a poll's, SI_KERNEL's. Async-signal-safe: the capture handler and
 * a signalfd read both ask. */
static u32 sig_own_ruid(void) {
    return g_machine.fake_id ? __atomic_load_n(&g_machine.cred.ruid, __ATOMIC_RELAXED)
                             : (u32)getuid();
}

u32 sig_ruid_of(s32 pid) {
    u32 r;
    if (pid == (s32)getpid() || !proctab_ident(pid, &r)) return sig_own_ruid();
    return r;
}

void sig_ident(int sig, int code, int own, s32 *pid, u32 *uid) {
    int chld = sig == SIGCHLD && code >= CLD_EXITED && code <= CLD_CONTINUED;
    if (own || code == SI_KERNEL || code == SI_TIMER || code == SI_SIGIO ||
        (code > 0 && !chld))
        return;
    u32 r = 0;
    int guest = *pid == (s32)getpid() ? (r = sig_own_ruid(), 1)
                                       : proctab_ident(*pid, &r);
    if (!guest && chld) { guest = 1; r = sig_own_ruid(); }
    if (!guest) {
        *pid = 0;
        if (g_machine.fake_id) *uid = remap_uid(&g_machine, *uid);
        return;
    }
    if (g_machine.fake_id && (chld || code == SI_USER || code == SI_TKILL ||
                              code == SI_MESGQ))
        *uid = r;
}

/* ---- the siginfo carrier ------------------------------------------------
 *
 * What the known-layout host (sig_probe_host) cannot carry from one process
 * to another -- a private si_code, an si_errno, a payload wider than its own
 * sigval -- it can carry as an SI_QUEUE, whose pid, uid and 32-bit value
 * every host passes on intact. So the siginfo goes in the receiver's inbox,
 * its registry entry (proctab.c, proctab_carry_post), and the host signal is
 * an SI_QUEUE whose value names the slot: a tag byte, the slot and a nonce in
 * the low 32 bits, and SIG_CARRY_HI in the high half on an LP64 host. Every
 * receiver -- pendsig_from_host, the kick net, a signalfd read -- trades the
 * token back for the siginfo it stands for. Used only when the host would not
 * hand the siginfo on as it is; a receiver with no registry entry is sent
 * what the host can carry, as before. Three things come through that way on
 * that tier that did not: a thread-directed rt_tgsigqueueinfo (the slot names
 * the thread), the si_errno and code of every queued siginfo, and the payload
 * of a sigqueue'd job-control signal to a traced process. And one on every
 * ILP32 host, the known-layout one or not: a queued value wider than the
 * host's 4-byte sigval, whose high half no 32-bit kernel carries. */
#define SIG_CARRY_TAG 0xc5u        /* the token's top byte */
#define SIG_CARRY_HI  0x43415259u  /* "CARY": the high half of a 64-bit sigval */

static int sig_carry_untoken(const siginfo_t *si, u32 *slot, u32 *nonce) {
    if (si->si_code != SI_QUEUE) return 0;
    uintptr_t v = (uintptr_t)si->si_value.sival_ptr;
#if UINTPTR_MAX > 0xffffffffu
    if ((u32)((u64)v >> 32) != SIG_CARRY_HI) return 0;
#endif
    u32 t = (u32)v;
    if (t >> 24 != SIG_CARRY_TAG) return 0;
    *slot = t & (PROCTAB_CARRY - 1);
    *nonce = t >> 6 & 0x3ffffu;
    return 1;
}

/* A host siginfo that names a slot of our inbox, as the PendSig it carried:
 * the fields the host would have handed on, had it carried the guest's
 * siginfo whole -- si_addr the sender's pid and uid words, si_status the low
 * half of its value, as the guest's own 128 bytes overlay them. `jc` as for
 * proctab_carry_take. Async-signal-safe. */
static int sig_carry_claim(int hs, const siginfo_t *si, int jc, PendSig *p) {
    u32 slot, nonce;
    SigCarry c;
    if (!sig_carry_untoken(si, &slot, &nonce) ||
        !proctab_carry_take(slot, nonce, hs, jc, &c))
        return 0;
    p->signo = c.signo;
    p->code = c.code;
    p->err = c.err;
    p->pid = c.pid;
    p->uid = (int)c.uid;
    p->status = (int)c.value;
    p->utime = p->stime = 0;
    if (sig_cld_carried(c.signo, c.code)) {   /* a tracee's notice (sig_send_cld) */
        p->status = c.err;
        p->err = 0;
        p->utime = (s64)((u64)c.value >> 32);
        p->stime = (s64)(u32)c.value;
    }
    p->addr = (u64)(u32)c.pid | (u64)c.uid << 32;
    p->value = c.value;
    p->poll = c.code == SI_SIGIO;   /* a guest's queued _sigpoll, as it laid it */
    p->thr = c.tid != 0 || c.code == SI_TKILL;
    p->ptraced = 0;
    p->gen = 0;
    return 1;
}

/* Would a siginfo of this number and code read as a fault, to the nets that
 * own the fault numbers (sync_net, mem.c's bus_catcher)? A thread may queue
 * itself one -- a crash handler that has said its piece sends the signal on
 * with the siginfo it was given, code and address, which is how Bionic's ends
 * a program that crashed -- and the nets, which have the code alone to tell a
 * fault of the emulator's own by, dropped it and gave the number back its
 * default: the program lived on, and died of the next one it was sent. */
int sig_faultlike(int sig, int code) { return code > 0 && is_sync_sig(sig); }

/* Send guest signal `gsig`, on host number `hs`, to `tgid` -- through `pidfd`
 * if it is one (>= 0), or to its thread `tid` when nonzero -- with the siginfo
 * the other arguments say, through the receiver's inbox (`jc`: SIG_CARRY_JC,
 * as a job-control carrier, sig_send_jc). Only when the host would not carry
 * it as it is: on the known-layout tier, anything but a plain SI_QUEUE with
 * no si_errno and a value the host's sigval holds, to the process -- and a
 * guest's queued siginfo (SIG_CARRY_QUEUED) even then, since what the host
 * would hand on could not say a guest wrote it (sig_origin_code), whose pid
 * and uid are then not the host's to translate (sig_ident); on every tier, a
 * guest's queued siginfo whose code is of the band ours are drawn from
 * (SIG_CODE_BAND), one that is dressed as a fault (sig_faultlike), and a value
 * the host's sigval does not hold -- an ILP32 host's is 4 bytes, the guest's
 * 8, and a real 32-bit device, whose kernel carries everything else, would
 * hand on the low half alone. 1 when it went that way (*ret the send's 0 or
 * -errno), 0 when the caller is to send what the host can carry. */
int sig_carry_send(s32 tgid, s32 tid, int pidfd, int hs, int gsig, int jc,
                   int code, s32 err, s32 pid, u32 uid, u64 value, s64 *ret) {
    if (hs <= 0) return 0;   /* a null signal carries nothing */
    if ((u64)(uintptr_t)value == value &&
        !(jc == SIG_CARRY_QUEUED && code <= -SIG_CODE_BAND) &&
        !(jc == SIG_CARRY_QUEUED && sig_faultlike(gsig, code)) &&
        !(jc == SIG_CARRY_QUEUED && code >= 0 && value && g_sig_poscut) &&
        (g_sig_sicode_ok ||
         (jc == SIG_CARRY_PLAIN && !tid && code == SI_QUEUE && !err)))
        return 0;
    SigCarry c;
    memset(&c, 0, sizeof c);
    c.value = (s64)value;
    c.tid = tid;
    c.hsig = hs;
    c.signo = gsig;
    c.code = code;
    c.err = err;
    c.pid = pid;
    c.uid = uid;
    c.jc = jc == SIG_CARRY_JC;
    u32 slot, nonce;
    if (proctab_carry_post(tgid, &c, &slot, &nonce) < 0) return 0;
    u32 tok = SIG_CARRY_TAG << 24 | nonce << 6 | slot;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = hs;
    si.si_code = SI_QUEUE;
    si.si_pid = (pid_t)pid;   /* what a receiver that lost the slot shows */
    si.si_uid = (uid_t)uid;
#if UINTPTR_MAX > 0xffffffffu
    si.si_value.sival_ptr = (void *)(uintptr_t)(((u64)SIG_CARRY_HI << 32) | tok);
#else
    si.si_value.sival_int = (int)tok;
#endif
    long r = -1;
    errno = ENOSYS;
#ifdef SYS_pidfd_send_signal
    if (pidfd >= 0) {   /* through the pidfd, as the guest sent it: no reuse */
        sig_sigsys_expected(SYS_pidfd_send_signal);
        r = syscall(SYS_pidfd_send_signal, pidfd, hs, &si, 0);
    }
#endif
    if (r < 0 && errno == ENOSYS)
        r = tid ? syscall(SYS_rt_tgsigqueueinfo, (pid_t)tgid, (pid_t)tid, hs, &si)
                : syscall(SYS_rt_sigqueueinfo, (pid_t)tgid, hs, &si);
    if (r < 0) {
        int e = errno;
        proctab_carry_cancel(tgid, slot, nonce);
        *ret = -e;
    } else {
        *ret = 0;
    }
    return 1;
}

/* A guest's job-control signal for a traced process -- SIGSTOP, SIGTSTP,
 * SIGTTIN, SIGTTOU, SIGCONT -- rides the kick signal instead. SIGSTOP's own
 * would stop every thread where its tracer cannot reach it; and all five on
 * one number reach the capture in the order they were sent (a number's
 * instances queue first in, first out), which the kernel's send-time
 * flushing -- a SIGCONT takes back every stop signal sent before it, a stop
 * signal every SIGCONT (jc_stamp) -- depends on: sent on their own numbers, a
 * SIGSTOP and the SIGCONT sent right after it reached a parked tracee
 * together, and the host handed over the lower number first. The code is
 * carried in a range of its own per signal and kind (aimed at the process,
 * or at a thread), SIG_JC_BIAS and below -- ranges of codes nothing else
 * sends, below the thread mark's, still negative so any process may send
 * them -- with the sender's pid, uid, errno and payload as they are
 * (sig_send_jc); the kick net queues the signal it stands for. */
#define SIG_JC_BIAS  0x7ffff000
#define SIG_JC_SPAN  255
_Static_assert(SIG_JC_BIAS >= SIG_CODE_BAND && SIG_ORG_BIAS >= SIG_CODE_BAND &&
               SIG_THR_BIAS >= SIG_CODE_BAND, "a code of ours outside the band");
static const int sig_jc_nr[5] = { SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU, SIGCONT };

static int sig_jc_uncode(int *code, int *sig, int *thr) {
    int c = *code;
    if (c > -SIG_JC_BIAS || c < -(SIG_JC_BIAS + 10 * 0x100 - 1)) return 0;
    int off = -c - SIG_JC_BIAS;            /* range * 0x100 + |code| */
    int range = off >> 8, mag = off & 0xff;
    *sig = sig_jc_nr[range >> 1];
    *thr = range & 1;
    *code = -mag;
    return 1;
}

/* ...and on a host that cannot carry a private si_code (sig_probe_host),
 * the same as SI_QUEUE -- the one kind every host passes along -- with what
 * the code carried packed into si_value instead: a tag, the signal, the kind
 * and the sender's code. The descriptor leaves no room for a sigqueue'd
 * one's payload, nor for the si_errno that host zeroes, so such a one goes
 * through the receiver's inbox instead (sig_carry_send); the descriptor is
 * for the rest, and for a receiver with no inbox. Only a process on such a host sends one, and
 * only there is one looked for: anywhere else, a guest's own SI_QUEUE of the
 * kick's number with such a value is its own. */
#define SIG_JC_TAG 0x4a43u   /* 'JC' */
static u32 sig_jc_desc(int idx, int thr, int code) {
    return SIG_JC_TAG << 16 | (u32)idx << 12 | (u32)thr << 8 | ((u32)-code & 0xff);
}

static int sig_jc_undesc(const siginfo_t *si, int *code, int *sig, int *thr) {
    if (g_sig_sicode_ok || si->si_code != SI_QUEUE) return 0;
    uintptr_t v = (uintptr_t)si->si_value.sival_ptr;
    if (v > 0xffffffffu) return 0;
    u32 d = (u32)v;
    int idx = (int)(d >> 12 & 0xf);
    if (d >> 16 != SIG_JC_TAG || idx > 4 || (d & 0xe00)) return 0;
    *sig = sig_jc_nr[idx];
    *thr = (int)(d >> 8 & 1);
    *code = -(int)(d & 0xff);
    return 1;
}

s64 sig_send_jc(s32 tgid, s32 tid, int pidfd, int sig, int code, s32 pid, u32 uid,
                s32 err, u64 value) {
    int idx = -1;
    for (int i = 0; i < 5; i++) if (sig_jc_nr[i] == sig) idx = i;
    if (idx < 0) return -EINVAL;
    if (code > 0) code = 0;
    s64 cr;
    if ((err || value || code < -SIG_JC_SPAN) &&
        sig_carry_send(tgid, tid, pidfd, PTRACE_KICKSIG, sig, SIG_CARRY_JC, code, err, pid, uid,
                       value, &cr))
        return cr;
    if (code < -SIG_JC_SPAN) code = -SIG_JC_SPAN;   /* no sender uses one */
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = PTRACE_KICKSIG;
    si.si_errno = err;
    si.si_code = code - (SIG_JC_BIAS + (idx * 2 + (tid != 0)) * 0x100);
    si.si_pid = (pid_t)pid;
    si.si_uid = (uid_t)uid;
    si.si_value.sival_ptr = (void *)(uintptr_t)value;
    if (!g_sig_sicode_ok) {
        si.si_code = SI_QUEUE;
        si.si_value.sival_ptr = (void *)(uintptr_t)sig_jc_desc(idx, tid != 0, code);
    }
    long r = -1;
    errno = ENOSYS;
#ifdef SYS_pidfd_send_signal
    if (pidfd >= 0) {   /* through the pidfd, as the guest sent it: no reuse */
        sig_sigsys_expected(SYS_pidfd_send_signal);
        r = syscall(SYS_pidfd_send_signal, pidfd, PTRACE_KICKSIG, &si, 0);
    }
#endif
    if (r < 0 && errno == ENOSYS)
        r = tid ? syscall(SYS_rt_tgsigqueueinfo, (pid_t)tgid, (pid_t)tid, PTRACE_KICKSIG, &si)
                : syscall(SYS_rt_sigqueueinfo, (pid_t)tgid, PTRACE_KICKSIG, &si);
    return r < 0 ? -errno : 0;
}

/* ---- a child's notice that no host sends ---------------------------------
 *
 * The stops a tracer's tracee makes -- every ptrace stop, a group stop's trap
 * -- and the group stops and continues of a traced process are the
 * emulator's, never the host's, and so are the notices they send
 * (do_notify_parent_cldstop): CLD_TRAPPED or CLD_STOPPED to the tracer,
 * CLD_STOPPED or CLD_CONTINUED to the real parent; and the death of a tracee
 * whose tracer is not its parent (do_notify_parent's CLD_EXITED, KILLED,
 * DUMPED to the tracer). A siginfo with a code above zero is refused to any
 * process but the sender's own, so the notice travels as SIGCHLD with a code
 * of its own, SIG_CLD_BIAS + why below zero, si_errno the status and si_value
 * the child's user and system time in clock ticks (each half of it); and
 * where the host cannot carry that -- a private code on the known-layout tier,
 * the 8-byte value on an ILP32 host -- through the receiver's inbox
 * (sig_carry_send). Every receiver -- pendsig_from_host, a signalfd read --
 * makes it the kernel's notice again. A standard signal, it coalesces with
 * any SIGCHLD already pending, as a kernel's notice does. */
#define SIG_CLD_BIAS 0x7ffffd00

int sig_cld_carried(int sig, int code) {
    return sig == SIGCHLD && code >= CLD_EXITED && code <= CLD_CONTINUED;
}

static int sig_cld_uncode(int sig, int code) {
    if (sig != SIGCHLD || code > -(SIG_CLD_BIAS + CLD_EXITED) ||
        code < -(SIG_CLD_BIAS + CLD_CONTINUED))
        return 0;
    return -code - SIG_CLD_BIAS;
}

/* Clock ticks (USER_HZ, 100) of a timeval, as nsec_to_clock_t rounds. */
static u32 tv_ticks(const struct timeval *tv) {
    u64 t = (u64)tv->tv_sec * 100 + (u64)tv->tv_usec / 10000;
    return t > 0xffffffffu ? 0xffffffffu : (u32)t;
}

/* The CPU time a notice carries: this thread's (task_cputime of the thread
 * that stopped), or, `group`, the whole process's (a death's: the thread's
 * own and its dead siblings'). */
u64 sig_cld_times(int group) {
    struct rusage ru;
    if (getrusage(group ? RUSAGE_SELF : RUSAGE_THREAD, &ru) != 0) return 0;
    return (u64)tv_ticks(&ru.ru_utime) << 32 | tv_ticks(&ru.ru_stime);
}

s64 sig_send_cld(s32 tgid, int why, int status, s32 pid, u32 uid, u64 times) {
    s64 cr;
    /* Through the inbox on the kick signal, not on SIGCHLD: a host that
     * cannot carry the private code is one that may lay a siginfo out by its
     * signal's number -- qemu-user takes any SIGCHLD's for a child's notice
     * and translates the low bits of its status as a signal number, which
     * is where the token is. The kick's capture hands the carried notice on
     * as the SIGCHLD it stands for (sig_kick_net, host_catcher). */
    if (sig_carry_send(tgid, 0, -1, PTRACE_KICKSIG, SIGCHLD, SIG_CARRY_PLAIN, why, status,
                       pid, uid, times, &cr))
        return cr;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = SIGCHLD;
    si.si_errno = status;
    si.si_code = -(SIG_CLD_BIAS + why);
    si.si_pid = (pid_t)pid;
    si.si_uid = (uid_t)uid;
    si.si_value.sival_ptr = (void *)(uintptr_t)times;
    return syscall(SYS_rt_sigqueueinfo, (pid_t)tgid, SIGCHLD, &si) < 0 ? -errno : 0;
}

/* A signalfd record of one (sigfd_fill): the kernel's, as signalfd_copyinfo
 * fills a child's notice. 1 = rewritten. */
int sig_sfd_cld(GSignalfdSiginfo *r) {
    int why = sig_cld_uncode((int)r->ssi_signo, r->ssi_code);
    if (!why) return 0;
    r->ssi_code = why;
    r->ssi_status = r->ssi_errno;
    r->ssi_errno = 0;
    r->ssi_utime = r->ssi_ptr >> 32;
    r->ssi_stime = (u32)r->ssi_ptr;
    r->ssi_int = 0;
    r->ssi_ptr = 0;
    return 1;
}

/* What a child's notice to us may be: 1 SIGCHLD is ignored, 2 SA_NOCLDSTOP
 * -- the two that spare a parent, or a tracer, a stop or continue notice
 * (do_notify_parent_cldstop). Published in our registry entry for whoever is
 * to send one (proctab_chldact). */
u8 sig_chldact_bits(void) {
    u64 h = __atomic_load_n(&g_machine.sigact[SIGCHLD].handler, __ATOMIC_RELAXED);
    u64 f = __atomic_load_n(&g_machine.sigact[SIGCHLD].flags, __ATOMIC_RELAXED);
    return (u8)((h == GSIG_IGN ? 1 : 0) | ((f & G_SA_NOCLDSTOP) ? 2 : 0));
}

/* ---- what the host carries: the siginfo tier -----------------------------
 *
 * The emulator's own signals between its processes say more than a kernel's
 * ever need to: a job-control signal for a traced process rides the kick with
 * the signal, its kind and its sender's code packed into si_code
 * (sig_send_jc), and rt_tgsigqueueinfo marks a thread-directed signal in its
 * code (sig_thread_code). Every kernel carries a private negative si_code,
 * with si_errno and si_value, from sender to receiver as it is. qemu-user --
 * the host of the ARM32 test tier -- does not: sending, it builds the host
 * siginfo on its own stack with only the named fields filled, so a code of a
 * layout the kernel does not know fails at random with E2BIG (the kernel
 * wants the rest zero); receiving, it keeps si_code's low sixteen bits and
 * zeroes si_errno. Every job-control signal to a traced process failed there,
 * and with it the ptrace tests that stop a tracee.
 *
 * So the host is asked, once: a signal queued to ourselves with such a code,
 * an si_errno and a payload, taken straight back with sigtimedwait. One that
 * does not come back as it went -- refused, or changed -- puts the process on
 * the known-layout tier: a queued siginfo the host would not hand on whole --
 * thread-directed, with an si_errno or a code of its own, a job-control
 * carrier with a payload -- goes through the receiver's inbox
 * (sig_carry_send), and the rest of the job-control carriers as SI_QUEUE
 * with a descriptor in si_value (sig_jc_desc). A host that refuses the probe's calls
 * outright (a seccomp filter's ENOSYS) cannot be told apart and keeps the
 * full encoding, which such a host could not carry any other way either.
 * ARM64EMU_SICODE_FORCE_KNOWN selects the tier anywhere.
 *
 * And the same host does not pass the guest's SIGCHLD flags on: it installs a
 * handler of its own with flags of its own, so SA_NOCLDWAIT reaps nothing and
 * SA_NOCLDSTOP spares no notice. A child forked with SA_NOCLDWAIT set and
 * waited for says which: a kernel answers ECHILD once it has reaped it. Where
 * the host does not, the emulator does both itself, as it does whenever a
 * clone child bars the host from it (sig_chld_reap_emulated, host_catcher).
 * ARM64EMU_NOCLDWAIT_FORCE_EMULATE selects that anywhere. Both are asked before
 * the first handler, thread and fork, and every process of the session
 * inherits the answers. */
static int sig_probe_sicode(void) {
    if (getenv("ARM64EMU_SICODE_FORCE_KNOWN")) return 0;
    int sig = g_sig_kicksig;
    struct sigaction ign, old;
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;   /* nothing left over can ever act */
    if (sigaction(sig, &ign, &old) != 0) return 1;
    sigset_t one, prev;
    sigemptyset(&one);
    sigaddset(&one, sig);
    sigprocmask(SIG_BLOCK, &one, &prev);   /* blocked: queued, ignored or not */

    siginfo_t si, got;
    memset(&si, 0, sizeof si);
    si.si_signo = sig;
    si.si_errno = 0x5a5a;
    si.si_code = -(SIG_JC_BIAS + 0x123);   /* a carrier's, past sixteen bits */
    si.si_pid = getpid();
    si.si_uid = getuid();
    si.si_value.sival_int = 0x1234567;
    int ok = 1;
    if (syscall(SYS_rt_sigqueueinfo, (pid_t)getpid(), sig, &si) != 0) {
        ok = errno == ENOSYS || errno == EPERM;   /* refused: cannot tell */
    } else {
        struct timespec zero = { 0, 0 };
        memset(&got, 0, sizeof got);
        long r = syscall(SYS_rt_sigtimedwait, &one, &got, &zero, (size_t)8);
        if (r < 0) ok = errno == ENOSYS || errno == EPERM;
        else
            ok = r == sig && got.si_code == si.si_code &&
                 got.si_errno == si.si_errno &&
                 got.si_value.sival_int == si.si_value.sival_int;
    }
    sigprocmask(SIG_SETMASK, &prev, NULL);   /* anything left is discarded */
    sigaction(sig, &old, NULL);
    return ok;
}

/* ...and what a signalfd hands back of such a code. A kernel before 4.16
 * stores (short)si_code in ssi_code (signalfd_copyinfo, gone with the
 * internal __SI_ class bits), so a mark -- which lies past sixteen bits --
 * reached a guest's signalfd read as its low half, a positive number no
 * kernel sends: a guest's queued SI_QUEUE read as 511 and its SI_SIGIO as
 * 507 on a Galaxy S7's 3.18 (a handler and sigwaitinfo get the whole code
 * there, which the probe above asks). The rest of the record is what it
 * would be for the full code: that kernel lays a negative code out as an
 * SI_QUEUE's, pid, uid and value, which are what the mark's siginfo carries.
 * So the code is asked back through a signalfd, once, beside the probe
 * above, and a record read on such a host has its code made whole again
 * (sig_sfd_code). 2 under ARM64EMU_SIGNALFD_FORCE_CODE16, which cuts the
 * code as such a kernel does on any host. Only where the mark is sent. */
static int sig_probe_sfd16(void) {
    if (getenv("ARM64EMU_SIGNALFD_FORCE_CODE16")) return 2;
    int sig = g_sig_kicksig;
    struct sigaction ign, old;
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;   /* nothing left over can ever act */
    if (sigaction(sig, &ign, &old) != 0) return 0;
    sigset_t one, prev;
    sigemptyset(&one);
    sigaddset(&one, sig);
    sigprocmask(SIG_BLOCK, &one, &prev);   /* blocked: queued, ignored or not */

    u64 mask = 1ull << (sig - 1);
    int cut = 0;
    int fd = (int)syscall(SYS_signalfd4, -1, &mask, (size_t)8, O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        siginfo_t si;
        memset(&si, 0, sizeof si);
        si.si_signo = sig;
        si.si_code = sig_origin_code(SI_QUEUE);
        si.si_pid = getpid();
        si.si_uid = getuid();
        GSignalfdSiginfo r;
        if (syscall(SYS_rt_sigqueueinfo, (pid_t)getpid(), sig, &si) == 0 &&
            read(fd, &r, sizeof r) == (ssize_t)sizeof r)
            cut = r.ssi_code != si.si_code && r.ssi_code == (s32)(s16)si.si_code;
        close(fd);
    }
    struct timespec zero = { 0, 0 };
    siginfo_t got;
    while (syscall(SYS_rt_sigtimedwait, &one, &got, &zero, (size_t)8) > 0) ;
    sigprocmask(SIG_SETMASK, &prev, NULL);
    sigaction(sig, &old, NULL);
    return cut;
}

static int sig_probe_nocld(void) {
    if (getenv("ARM64EMU_NOCLDWAIT_FORCE_EMULATE")) return 0;
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_DFL;
    sa.sa_flags = SA_NOCLDWAIT;
    if (sigaction(SIGCHLD, &sa, &old) != 0) return 1;
    int ok = 1;
    pid_t k = fork();
    if (k == 0) _exit(0);
    if (k > 0) {
        int st;
        pid_t w;
        struct rusage ru;
        do w = wait4(k, &st, 0, &ru); while (w < 0 && errno == EINTR);
        ok = w < 0 && errno == ECHILD;   /* reaped at its death */
        /* Reaped here instead, its usage went into RUSAGE_CHILDREN, which
         * is the guest's to read -- taken back out, as for the broker's
         * middle child (proctab.c). A kernel's own reaping folds nothing. */
        if (w == k) proctab_helper_charge(&ru);
    }
    sigaction(SIGCHLD, &old, NULL);
    return ok;
}

/* Where /proc's pending sets put a signal, on that tier: the inbox's stale
 * reclaim (proctab.c, carry_pending) reads another process's SigPnd/ShdPnd
 * to tell an undelivered post from a pending one. qemu-user shows there the
 * host kernel's own numbers, and hands its real-time signals out shifted
 * past the ones it keeps for itself -- the process under it queues 34 and
 * /proc shows 37 -- so a real-time signal would read as never pending, and
 * its slot be taken back while it waits. Asked once, beside the probe above:
 * one standard and one real-time signal queued to ourselves, blocked, and
 * /proc asked where it sees them. A range it does not show at its own bit
 * is never reclaimed from (only a slot whose receiver is gone is). Bit 0:
 * the standard numbers, bit 1: the real-time ones. */
static int g_sig_pnd_trust = 3;
static u64 host_shared_pending(void);

int sig_procpnd_trusted(int hs) {
    return hs < 32 ? (g_sig_pnd_trust & 1) : (g_sig_pnd_trust & 2) != 0;
}

static int sig_probe_procpnd(void) {
    int nr[2] = { SIGUSR2, g_sig_kicksig };
    struct sigaction ign, old[2];
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;   /* nothing left over can ever act */
    if (sigaction(nr[0], &ign, &old[0]) != 0) return 0;
    if (sigaction(nr[1], &ign, &old[1]) != 0) {
        sigaction(nr[0], &old[0], NULL);
        return 0;
    }
    sigset_t both, prev;
    sigemptyset(&both);
    sigaddset(&both, nr[0]);
    sigaddset(&both, nr[1]);
    sigprocmask(SIG_BLOCK, &both, &prev);   /* blocked: queued, ignored or not */
    int queued = 0;
    for (int i = 0; i < 2; i++) {
        siginfo_t si;
        memset(&si, 0, sizeof si);
        si.si_signo = nr[i];
        si.si_code = SI_QUEUE;
        si.si_pid = getpid();
        si.si_uid = getuid();
        if (syscall(SYS_rt_sigqueueinfo, (pid_t)getpid(), nr[i], &si) == 0)
            queued |= 1 << i;
    }
    u64 set = host_shared_pending();
    int trust = 0;
    for (int i = 0; i < 2; i++)
        if ((queued >> i & 1) && (set >> (nr[i] - 1) & 1)) trust |= 1 << i;
    struct timespec zero = { 0, 0 };
    siginfo_t got;
    while (syscall(SYS_rt_sigtimedwait, &both, &got, &zero, (size_t)8) > 0) ;
    sigprocmask(SIG_SETMASK, &prev, NULL);
    sigaction(nr[1], &old[1], NULL);
    sigaction(nr[0], &old[0], NULL);
    return trust;
}

/* ...and what it hands on of a code of its own that is not negative, which
 * a process may queue itself (rt_sigqueueinfo's rule): a SIGSYS dressed as a
 * seccomp trap, si_code 1, with the syscall and the arch past the pid. A
 * kernel before 4.16 copied a siginfo out by the class of its code
 * (copy_siginfo_to_user, __SI_MASK), and a code a process wrote has none --
 * __SI_KILL, the pid and the uid -- so everything after them never arrived:
 * the guest's handler read si_syscall 0 on a Galaxy S7's 3.18. A later kernel
 * copies the whole siginfo whatever the code. So it is asked, once, as the
 * probes above are; where the payload does not come back, a queued siginfo
 * with such a code and a payload goes through the receiver's inbox
 * (sig_carry_send), which carries it whole. ARM64EMU_SIGQUEUE_FORCE_INBOX
 * sends them that way on any host. */
static int sig_probe_poscut(void) {
    if (getenv("ARM64EMU_SIGQUEUE_FORCE_INBOX")) return 1;
    int sig = g_sig_kicksig;
    struct sigaction ign, old;
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;   /* nothing left over can ever act */
    if (sigaction(sig, &ign, &old) != 0) return 0;
    sigset_t one, prev;
    sigemptyset(&one);
    sigaddset(&one, sig);
    sigprocmask(SIG_BLOCK, &one, &prev);   /* blocked: queued, ignored or not */
    siginfo_t si, got;
    memset(&si, 0, sizeof si);
    si.si_signo = sig;
    si.si_code = 1;                        /* ours to claim: to ourselves */
    si.si_pid = getpid();
    si.si_uid = getuid();
    si.si_value.sival_int = 0x1234567;
    int cut = 0;
    if (syscall(SYS_rt_sigqueueinfo, (pid_t)getpid(), sig, &si) == 0) {
        struct timespec zero = { 0, 0 };
        memset(&got, 0, sizeof got);
        if (syscall(SYS_rt_sigtimedwait, &one, &got, &zero, (size_t)8) == sig)
            cut = got.si_value.sival_int != si.si_value.sival_int;
    }
    sigprocmask(SIG_SETMASK, &prev, NULL);   /* anything left is discarded */
    sigaction(sig, &old, NULL);
    return cut;
}

/* A delay knob's value in milliseconds: 0 (none) up to ten seconds. */
int delay_env(const char *name) {
    const char *d = getenv(name);
    int ms = d ? atoi(d) : 0;
    return ms < 0 ? 0 : ms > 10000 ? 10000 : ms;
}

static void sig_probe_host(void) {
    g_sig_sicode_ok = sig_probe_sicode();
    if (g_sig_sicode_ok) g_sig_sfd16 = sig_probe_sfd16();
    if (g_sig_sicode_ok) g_sig_poscut = sig_probe_poscut();
    g_sig_nocld_ok = sig_probe_nocld();
    if (!g_sig_sicode_ok) g_sig_pnd_trust = sig_probe_procpnd();
    g_sig_chld_delay = delay_env("ARM64EMU_SIGCHLD_DELAY");
    g_sig_cw_delay = delay_env("ARM64EMU_SIGCHLD_WATCH_DELAY");
}

/* ---- group stop ----------------------------------------------------------
 *
 * The kernel's send-time rules for the job-control signals (prepare_signal):
 * a stop signal flushes every pending SIGCONT, and a SIGCONT every pending
 * stop signal, and ends a group stop -- waking the threads stopped in it and
 * telling each SEIZEd tracee with a trap_notify. The host keeps all of this
 * for an untraced process by itself; for one a tracer holds threads of, the
 * signals come through the capture handler (sig_host_update catches them all
 * then), and so the rules are kept here, as each one is caught: the two
 * generations stamp what is queued (a flushed one is dropped when it comes to
 * be taken, sig_jc_flushed), and SIGCONT's effects happen on the spot. */
static int sig_is_stop(int sig);

/* ---- the real parent's view ----------------------------------------------
 *
 * A group stop the emulator runs -- a process a tracer holds threads of stops
 * with its traced threads trapped and the rest parked -- is no host stop: the
 * real parent's host wait never sees it, and the host sends it no notice.
 * What the kernel does for the parent, this does for a guest one, through the
 * registry (proctab.c, ProcEnt.jc):
 *
 *   - when the last thread takes its part (task_participate_group_stop) the
 *     stop is complete: SIGNAL_STOP_STOPPED, with the stop signal as the
 *     group_exit_code a WUNTRACED wait reports once, and a CLD_STOPPED notice
 *     -- unless the thread that completed it is traced by the parent itself,
 *     which tells it as its tracer (ptrace_stop's ptrace_reparented);
 *   - a SIGCONT ends it: SIGNAL_STOP_CONTINUED, which a WCONTINUED wait
 *     reports once, at once; the CLD_CONTINUED notice waits for the next
 *     thread to take a signal (get_signal's SIGNAL_CLD_MASK), and goes to the
 *     leader's tracer too where that is not the parent. A SIGCONT before the
 *     stop was complete leaves a CLD_STOPPED notice, status 0, instead.
 *
 * The parent's waits look in the registry (sys_proc.c, jc_wait_model), woken
 * to look by the wake kick. A host parent -- the shell the first guest process
 * was started from -- is told nothing: none of this can reach a host wait.
 *
 * And what the host does report of such a process to a guest parent is the
 * emulator's own doing, not a kernel's: the host stop an outside SIGSTOP
 * makes of a traced process and the host continue that wakes it, the host
 * continue that wakes a stopped process a tracer attached to, the host stop
 * the group stop is handed over as when the last tracer goes
 * (sig_jc_untraced). The parent is not shown those (sys_proc.c,
 * jc_host_artefact; host_catcher). */
static int jc_rp_guest(s32 parent) {
    u32 r;
    return parent > 0 && proctab_ident(parent, &r);
}

static void jc_complete(u32 g) {
    struct Machine *m = &g_machine;
    u32 done = __atomic_load_n(&m->jc_done, __ATOMIC_ACQUIRE);
    do {
        if (done == g) return;   /* told already, or ended before it was */
    } while (!__atomic_compare_exchange_n(&m->jc_done, &done, g, false,
                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    s32 parent = (s32)getppid();
    if (!jc_rp_guest(parent)) return;
    int sig = (int)__atomic_load_n(&m->jc_sig, __ATOMIC_ACQUIRE);
    proctab_jc_set(JCW_STOPPED | JCW_MODEL | ((u32)sig & JCW_CODE), parent);
    if (ptrace_self_tracer() != parent && !(proctab_chldact(parent) & 3))
        sig_send_cld(parent, CLD_STOPPED, sig, (s32)getpid(), sig_own_ruid(),
                     sig_cld_times(1));
    ptrace_wake_waiter(parent);
}

void sig_jc_took_part(void) {
    u32 g = __atomic_load_n(&g_machine.jc_gseq, __ATOMIC_ACQUIRE);
    if (thr_jc_part((s32)g_tls.tid, g)) jc_complete(g);
}

void sig_jc_left(void) {
    if (!__atomic_load_n(&g_machine.jc_active, __ATOMIC_ACQUIRE)) return;
    u32 g = __atomic_load_n(&g_machine.jc_gseq, __ATOMIC_ACQUIRE);
    if (thr_jc_part(0, g)) jc_complete(g);
}

void sig_jc_adopted(u32 g, int code) {
    __atomic_store_n(&g_machine.jc_done, g, __ATOMIC_RELEASE);
    proctab_jc_live_set(1);
    s32 parent = (s32)getppid();
    if (jc_rp_guest(parent))
        proctab_jc_set(JCW_STOPPED | JCW_MODEL | ((u32)code & JCW_CODE), parent);
}

/* A SIGCONT ended a group stop of the emulator's (sig_jc_continue, in the
 * capture handler): the parent's wait may report it at once, and the notice
 * is the next signal-taking thread's to send. */
static void jc_rp_continue(void) {
    struct Machine *m = &g_machine;
    s32 parent = (s32)getppid();
    if (!jc_rp_guest(parent)) return;
    u32 g = __atomic_load_n(&m->jc_gseq, __ATOMIC_ACQUIRE);
    if (proctab_jc_continued(parent)) {
        __atomic_store_n(&m->jc_rp_notify, CLD_CONTINUED, __ATOMIC_RELEASE);
        ptrace_wake_waiter(parent);
    } else if (__atomic_load_n(&m->jc_done, __ATOMIC_ACQUIRE) != g) {
        __atomic_store_n(&m->jc_done, g, __ATOMIC_RELEASE);   /* never complete now */
        __atomic_store_n(&m->jc_rp_notify, CLD_STOPPED, __ATOMIC_RELEASE);
    } else {
        return;
    }
    sig_npend_raise();   /* this thread takes signals next */
}

/* The notice a SIGCONT left (get_signal's SIGNAL_CLD_MASK): to the parent,
 * and to the leader's tracer where that is another process, unless SIGCHLD
 * spares them a stop or continue notice. */
static void jc_rp_notify(void) {
    int why = (int)__atomic_exchange_n(&g_machine.jc_rp_notify, 0, __ATOMIC_ACQ_REL);
    if (!why) return;
    int status = why == CLD_CONTINUED ? SIGCONT : 0;   /* the SIGCONT cleared the code */
    s32 parent = (s32)getppid();
    u64 t = sig_cld_times(1);
    if (jc_rp_guest(parent) && !(proctab_chldact(parent) & 3))
        sig_send_cld(parent, why, status, (s32)getpid(), sig_own_ruid(), t);
    s32 tr = ptrace_leader_tracer();
    if (tr > 0 && tr != parent && !(proctab_chldact(tr) & 3))
        sig_send_cld(tr, why, status, (s32)getpid(), sig_own_ruid(), t);
}

void sig_jc_notify_due(void) {
    if (UNLIKELY(__atomic_load_n(&g_machine.jc_rp_notify, __ATOMIC_RELAXED))) jc_rp_notify();
}

static void sig_jc_continue(void) {
    struct Machine *m = &g_machine;
    __atomic_add_fetch(&m->jc_contgen, 1, __ATOMIC_SEQ_CST);
    int was = (int)__atomic_exchange_n(&m->jc_active, 0, __ATOMIC_ACQ_REL);
    if (was) proctab_jc_live_set(0);
    syscall(SYS_futex, &m->jc_contgen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    ptrace_jc_notify((s32)getpid(), 1);
    if (was) jc_rp_continue();
}

static void jc_stamp(PendSig *p) {
    struct Machine *m = &g_machine;
    if (sig_is_stop(p->signo)) {
        p->gen = __atomic_load_n(&m->jc_contgen, __ATOMIC_ACQUIRE);
        __atomic_add_fetch(&m->jc_stopgen, 1, __ATOMIC_SEQ_CST);
    } else if (p->signo == SIGCONT) {
        p->gen = __atomic_load_n(&m->jc_stopgen, __ATOMIC_ACQUIRE);
        sig_jc_continue();
    }
}

/* Flushed as it was sent: a stop signal a SIGCONT sent after it, a SIGCONT a
 * stop signal sent after it. Never pending, as far as the kernel is
 * concerned -- taken off the queue unseen. What a ptrace stop hands on is in
 * hand, not pending. */
static int sig_jc_flushed(const PendSig *p) {
    if (p->ptraced) return 0;
    if (sig_is_stop(p->signo))
        return p->gen != __atomic_load_n(&g_machine.jc_contgen, __ATOMIC_ACQUIRE);
    if (p->signo == SIGCONT)
        return p->gen != __atomic_load_n(&g_machine.jc_stopgen, __ATOMIC_ACQUIRE);
    return 0;
}

/* do_signal_stop, for a process a tracer holds threads of: a stop signal's
 * default action begins a group stop -- unless this thread has one still to
 * take part in, which this is then its part of -- and calls every other
 * thread out to take part: a traced one traps (a SEIZEd one told with a
 * trap_notify, which also wakes a listening one), the others park. Then this
 * thread's own part, the same way (ptrace_jobctl_service). */
static void sig_jc_stop(CPU *c, int sig) {
    struct Machine *m = c->m;
    if (!__atomic_load_n(&m->jc_active, __ATOMIC_ACQUIRE) ||
        g_tls.jc_seen == __atomic_load_n(&m->jc_gseq, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&m->jc_sig, (u32)sig, __ATOMIC_RELEASE);
        __atomic_add_fetch(&m->jc_gseq, 1, __ATOMIC_SEQ_CST);
        __atomic_store_n(&m->jc_active, 1, __ATOMIC_RELEASE);
        proctab_jc_live_set(1);
        ptrace_jc_notify((s32)getpid(), 0);
        thr_kick_all((s32)g_tls.tid);
    }
    ptrace_jobctl_service(c);
}

/* An untraced thread's part in a group stop: the kernel's TASK_STOPPED, which
 * a SIGCONT ends (sig_jc_continue bumps the generation this waits on and wakes
 * it) -- or a SIGKILL, which is the host's. Left early for a kick, which may
 * be a tracer's attach (the thread then traps into the stop, as an attach
 * turns a stopped task into a traced one), with the thread's part to take
 * again; and for execve's de_thread. */
void sig_jc_park(CPU *c) {
    struct Machine *m = c->m;
    u32 g = __atomic_load_n(&m->jc_contgen, __ATOMIC_ACQUIRE);
    while (__atomic_load_n(&m->jc_active, __ATOMIC_ACQUIRE) &&
           __atomic_load_n(&m->jc_contgen, __ATOMIC_ACQUIRE) == g) {
        /* Untimed: any signal of ours -- a SIGCONT's capture, a kick --
         * interrupts it, and the capture of SIGCONT wakes it besides. */
        syscall(SYS_futex, &m->jc_contgen, FUTEX_WAIT_PRIVATE, g, NULL, NULL, 0);
        pidfd_relay_serve();   /* a pidfd_getfd asked of us, stopped */
        if (g_ptrace_kick) {
            g_tls.jc_seen = __atomic_load_n(&m->jc_gseq, __ATOMIC_ACQUIRE) - 1;
            return;
        }
        if (guest_stop_pending(m)) return;
        fork_gate_pass(m);   /* a sibling's fork: held here, still stopped */
    }
    /* Running again: a SIGCONT's notice may be ours to send. */
    if (__atomic_load_n(&m->jc_rp_notify, __ATOMIC_ACQUIRE)) sig_npend_raise();
}

/* The last traced thread of the process is gone -- detached, or its tracer
 * died -- with a group stop in force: the stop is the host's now, as the
 * kernel's is after __ptrace_unlink re-arms it. That stops every thread,
 * tells the real parent (CLD_STOPPED), and ends with any SIGCONT, from
 * anyone; the threads parked in the emulator's are released into it.
 *
 * Handed over (jc_handover) from before the emulator's stop is ended until
 * the host's is: a thread detached just before this one that comes to take
 * its part again finds the emulator's stop gone, and waits for the host's
 * (sig_jc_handover_wait) instead of running on through it. */
static void jc_handover_end(struct Machine *m) {
    __atomic_store_n(&m->jc_handover, 0, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &m->jc_handover, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

void sig_jc_untraced(struct Machine *m) {
    if (!__atomic_load_n(&m->jc_active, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&m->jc_handover, 1, __ATOMIC_SEQ_CST);
    if (!__atomic_exchange_n(&m->jc_active, 0, __ATOMIC_SEQ_CST)) {
        jc_handover_end(m);   /* a SIGCONT ended it first */
        return;
    }
    proctab_jc_live_set(0);   /* the host's stop from here: its own 'T' */
    /* A guest parent was told of the stop as it completed, and a kernel tells
     * it nothing more as the stop goes on untraced; nor does its wait report
     * the stop again, but as the registry has it -- the host's own reports of
     * the stop it is handed over as are the emulator's (JCA_*), until the
     * stop is over. */
    int model = (proctab_jc_word((s32)getpid()) & JCW_MODEL) != 0;
    if (model) proctab_jc_art_set(JCA_STOP_CHLD | JCA_STOP_WAIT);
    /* This thread's to take, before it runs anything more: a stop signal
     * sent to the process is taken by the thread the host picks to wake
     * (complete_signal: the leader, maybe, parked in the emulator's stop),
     * and this one ran on until that one had stopped the group -- back into
     * the guest, out of the trap it was detached in. Sent to the thread, it
     * stops the group all the same (do_signal_stop), this thread first. */
    syscall(SYS_tgkill, (pid_t)getpid(), (pid_t)g_tls.tid, SIGSTOP);
    if (model) {
        proctab_jc_art_set(0);
        proctab_jc_set(0, (s32)getppid());   /* continued: the host told it so */
    }
    jc_handover_end(m);
    __atomic_add_fetch(&m->jc_contgen, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &m->jc_contgen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

/* A thread detached with a group stop in force takes its part again untraced
 * (pt_self_detach), as __ptrace_unlink re-arms it -- unless the stop is gone
 * by then: ended by a SIGCONT, or handed over to the host by the last traced
 * thread (sig_jc_untraced), whose stop is not made yet. Then it waits for the
 * host's stop, and for its end, and never runs on meanwhile. */
int sig_jc_handover_wait(void) {
    struct Machine *m = &g_machine;
    if (!__atomic_load_n(&m->jc_handover, __ATOMIC_ACQUIRE)) return 0;
    while (__atomic_load_n(&m->jc_handover, __ATOMIC_ACQUIRE)) {
        fork_gate_pass(m);   /* a sibling's fork: held here meanwhile */
        syscall(SYS_futex, &m->jc_handover, FUTEX_WAIT_PRIVATE, 1, NULL, NULL, 0);
    }
    return 1;
}

/* Is a siginfo of guest signal `sig` with code `code` the kernel's _sigpoll
 * layout (siginfo_layout's SIL_POLL) -- si_band, a long, and si_fd? SI_SIGIO
 * is, for any signal; and a code from 1 to NSIGPOLL is, for SIGPOLL within its
 * codes and for any signal past the codes it has of its own (an F_SETSIG'd
 * real-time signal's POLL_IN, say). A PendSig of one keeps si_band in `addr`
 * and si_fd in `status`. An LP64 host's layout has them where a child's
 * notice has pid and uid, and status -- an ILP32 host's does not: its long
 * is 4 bytes. */
int sig_poll_layout(int sig, int code) {
    if (code == SI_SIGIO) return 1;
    if (code <= 0 || code > 6 /* NSIGPOLL */) return 0;
    int limit;
    switch (sig) {
    case SIGILL:  limit = 11; break;
    case SIGFPE:  limit = 15; break;
    case SIGSEGV: limit = 10; break;
    case SIGBUS:  limit = 5;  break;
    case SIGTRAP: limit = 6;  break;
    case SIGCHLD: limit = 6;  break;
    case SIGPOLL: return 1;
    case SIGSYS:  limit = 2;  break;
    default:      return 1;
    }
    return code > limit;
}

static void pendsig_from_host(PendSig *p, int sig, const siginfo_t *si) {
    if (rq_claim(sig, si, p)) {   /* one this process handed back */
        p->ptraced = 0;           /* ...arriving anew: no stop is behind it */
        return;
    }
    if (sig_carry_claim(sig, si, -1, p)) {   /* one our inbox holds the siginfo of */
        jc_stamp(p);
        return;
    }
    p->ptraced = 0;   /* nor behind one that just arrived (host_catcher's
                       * PendSig is not zeroed: every field is set here) */
    p->gen = 0;
    int why = sig_cld_uncode(sig, si->si_code);
    if (why) {   /* a notice the emulator sent (sig_send_cld): the kernel's */
        u64 t = (u64)(uintptr_t)si->si_value.sival_ptr;
        p->signo = SIGCHLD;
        p->code = why;
        p->err = 0;
        p->pid = (int)si->si_pid;
        p->uid = (int)si->si_uid;
        p->status = si->si_errno;
        p->utime = (s64)(t >> 32);
        p->stime = (s64)(u32)t;
        p->addr = 0;
        p->value = 0;
        p->thr = 0;
        p->poll = 0;
        return;
    }
    p->signo = sig_remap_to_guest(sig);
    p->code = si->si_code;
    int thr, own = sig_queue_uncode(&p->code, &thr);
    p->err = si->si_errno;
    s32 spid = (s32)si->si_pid;
    u32 suid = (u32)si->si_uid;
    sig_ident(p->signo, p->code, own, &spid, &suid);
    p->pid = (int)spid;
    p->uid = (int)suid;
    p->status = si->si_status;
    /* A child's CPU time, where the layout has it: every kernel-raised
     * siginfo that is neither a fault's nor a seccomp trap's (siginfo_to_guest
     * below). Zero where the kernel put nothing there. */
    p->utime = p->stime = 0;
    if (p->code > 0 && !is_sync_sig(sig) && !(sig == SIGSYS && p->code == SIG_SECCOMP_CODE)) {
        p->utime = (s64)si->si_utime;
        p->stime = (s64)si->si_stime;
    }
    p->addr = (u64)(uintptr_t)si->si_addr;
    p->value = (s64)(uintptr_t)si->si_value.sival_ptr;   /* full width on LP64 */
    /* Aimed at this thread alone: the one kind a siginfo names outright
     * (tgkill's SI_TKILL), or one the guest's rt_tgsigqueueinfo sent, which
     * says so in its code (sig_thread_code). The kernel's own per-thread
     * signals -- a write's SIGPIPE, a fault -- are taken at the boundary
     * right after the call that raised them. */
    p->thr = si->si_code == SI_TKILL || thr;
    if (si->si_code == SI_TIMER) {
        /* A POSIX-timer signal: the host sigval carries only the emulator's
         * timer-slot index (the guest's 8-byte sigval cannot ride a 32-bit
         * host kernel's 4-byte sigval); swap in the slot's stored guest value
         * and make si_timerid the guest timer id. Every SI_TIMER in this
         * process is one of ours, and the slot says whose it is. */
        u64 gv;
        int thr;
        if (ptimer_siginfo(si->si_value.sival_int, &gv, &thr)) {
            p->value = (s64)gv;
            p->pid = si->si_value.sival_int;   /* si_timerid slot */
            p->thr = thr;
        }
    }
    /* _sigpoll -- si_band, a long, and si_fd -- as the host's own layout has
     * them, laid where the guest's has them: the band over pid and uid, the
     * fd over the word after (status, and value's low half). An LP64 host's
     * layout is the guest's, and that is what the fields above already hold;
     * an ILP32 host's long is 4 bytes, and its fd sits where the band ends.
     * Judged by the HOST's number and code: a clone child's death the host
     * reports as a SIGCHLD keeps its notice whatever signal it becomes. A
     * guest's queued SI_SIGIO (own) rode as an SI_QUEUE's pid, uid and value,
     * which are the guest's bytes as it laid them. */
    p->poll = 0;
    if (sig_poll_layout(sig, p->code)) {
        p->poll = 1;
        if (!own) {
            u64 band = (u64)(s64)si->si_band;
            p->pid = (int)(u32)band;
            p->uid = (int)(u32)(band >> 32);
            p->value = (s64)(u32)si->si_fd;
        }
        p->status = (int)p->value;
        p->utime = p->stime = 0;
    }
    jc_stamp(p);   /* as it is sent, as far as the guest can tell */
}

/* The notice of a zombie's death, as do_notify_parent makes it: read off what
 * a waitid that takes nothing says of it. */
static void chld_from_zombie(PendSig *p, const siginfo_t *x, const KRusage *kru) {
    u64 ut = (u64)kru->utime_sec * 100 + (u64)kru->utime_usec / 10000;
    u64 st = (u64)kru->stime_sec * 100 + (u64)kru->stime_usec / 10000;
    memset(p, 0, sizeof *p);   /* a signal of its own, no stop behind it */
    p->signo = SIGCHLD;
    p->code = x->si_code;
    p->pid = (int)x->si_pid;
    p->uid = (int)sig_ruid_of((s32)x->si_pid);
    p->status = x->si_status;
    p->utime = (s64)(ut > 0xffffffffu ? 0xffffffffu : ut);
    p->stime = (s64)(st > 0xffffffffu ? 0xffffffffu : st);
}

/* An ordinary child the kernel would have reaped at its death
 * (sig_chld_host): reaped now, and never waited for. Raw, and WNOHANG: a
 * signal handler, and a wait may have beaten us. The kernel's own reaping
 * folds nothing into RUSAGE_CHILDREN, where this reap folded the child in
 * whole: charged back out, as the emulator's own children are (proctab.c). */
static void chld_reap_for_kernel(s32 kid) {
    siginfo_t x;
    KRusage kru;
    memset(&x, 0, sizeof x);
    if (syscall(SYS_waitid, P_PID, (id_t)kid, &x, WEXITED | WNOHANG, &kru) == 0 &&
        x.si_pid == kid) {
        proctab_helper_charge_k(&kru);
        proctab_reaped(kid);
    }
}

/* ---- what the host's SIGCHLD is to the guest ----------------------------
 *
 * The host sends SIGCHLD for every child of a guest process, and to the
 * guest it is not always that: the death of a clone child is reported with
 * the signal the child was cloned with, or with none (sys_proc.c, "clone
 * children"), a stop or continue the emulator ran is never reported at all,
 * and a parent that ignores SIGCHLD or set SA_NOCLDSTOP is spared notices the
 * host may send it all the same. Every place a host SIGCHLD reaches the
 * emulator asks here what it is: the capture handler, the SIGCHLD watcher
 * below, rt_sigtimedwait, a signalfd read, and a thread handing its signals
 * on. `p` is the host siginfo `si` as pendsig_from_host made it; 1 when it is
 * a signal for the guest -- `p` itself, which may now be another signal than
 * SIGCHLD -- 2 when it is, but `p` is now another SIGCHLD's, one the watcher
 * took before `si` came, which `si` coalesces into (cw_overtake), or one that
 * the host dropped behind `si`, which was none (chld_behind), and 0 when
 * it is none. What only a notice the host kernel made can
 * be is asked only of one (si_code > 0): the emulator's own, the notices it
 * sends and the signals handed back through rq_tab, were asked as they were
 * made. Whatever `si` was, a hand-back of the watcher's that the kernel
 * dropped behind it goes again (cw_resend): sig_chld_verdict judges, and
 * every taker of a SIGCHLD asks through sig_chld_notice. Async-signal-safe
 * (the capture's). */
/* The release of child `kid`'s death, held back from us until its tracer
 * collected it (ptracetab.c, "a traced child's death"): the notice the
 * kernel sends then, do_notify_parent's own -- read off the zombie, which a
 * look that takes nothing finds with its status and accounting -- or, for a
 * parent that has its children reaped at their death, that reaping. 0 when
 * there is nothing to tell: the child is not ours, or not there any more. */
static int chld_released(PendSig *p, s32 kid) {
    siginfo_t x;
    KRusage kru;
    memset(&x, 0, sizeof x);
    memset(&kru, 0, sizeof kru);
    if (syscall(SYS_waitid, P_PID, (id_t)kid, &x, WEXITED | WNOHANG | WNOWAIT, &kru) != 0 ||
        x.si_pid != kid)
        return 0;
    chld_from_zombie(p, &x, &kru);
    int es = clonekid_exit_signal(kid);   /* a traced clone child: its own */
    if (es >= 0) {
        if (es == 0 || es > 64 || !clonekid_tell(kid)) {
            /* Nothing to send, or sent already: done with all the same, and
             * the tracer waits for no more (pt_release_collected). */
            proctab_jc_art_mark(kid, JCA_DEATH_TOLD);
            return 0;
        }
        p->signo = es;
        return 1;
    }
    /* A parent that has its children reaped at their death has this one
     * reaped now, at its release (do_notify_parent's autoreap): the host
     * cannot have, the zombie having been kept for the tracer. */
    if (sig_chld_reaps(&g_machine)) chld_reap_for_kernel(kid);
    return 1;
}

int sig_chld_watched(void) { return __atomic_load_n(&cw_on, __ATOMIC_SEQ_CST) != 0; }

/* The guest is getting a SIGCHLD, or is past having one: every child dead by
 * now whose own is not on its way still is accounted for by that, the kernel's
 * having coalesced into it. (One whose own is on its way has it judged as it
 * comes, like any.) Kept while the watcher runs, and from its start
 * (sig_chld_watch): only then can a SIGCHLD be none of the guest's.
 * Async-signal-safe. */
static void chld_accounted(void) {
    siginfo_t x;
    KRusage kru;
    if (!sig_chld_watched()) return;
    for (int i = 0; (i = clonekid_chld_next(i, 0, &x, &kru)) != 0; )
        if (sig_chld_emulating()) chld_reap_for_kernel((s32)x.si_pid);
}

static int sig_chld_verdict(PendSig *p, const siginfo_t *si) {
    if (p->signo != SIGCHLD) return 1;
    /* ARM64EMU_SIGCHLD_DELAY: a thread of the guest's held as it starts on a
     * notice the host kernel made, as a loaded host holds one it preempts
     * there -- long enough for the watcher, which is never held, to do what
     * it does every 100 ms meanwhile: a dead tracer's held children released
     * and that release taken by it, while this thread has the tracer's own
     * notice still to tell (cw_overtake).
     *
     * ARM64EMU_SIGCHLD_WATCH_DELAY: the watcher held instead, as it starts on
     * a SIGCHLD it took -- long enough for the next one to be sent and wait in
     * its place, behind which the kernel drops what the watcher hands back. */
    if ((g_sig_chld_delay | g_sig_cw_delay) && si->si_signo == SIGCHLD) {
        int ms = cw_self() ? g_sig_cw_delay : si->si_code > 0 ? g_sig_chld_delay : 0;
        struct timespec d = { ms / 1000, (long)(ms % 1000) * 1000000L };
        while (ms && nanosleep(&d, &d) != 0 && errno == EINTR) ;
    }
    /* A traced child's death released to us (chld_released). Its tracer may
     * have collected it as the child published it, before the child was a
     * zombie: then the host's own notice, which comes once it is, is the one
     * to tell (below). Either way once (JCA_DEATH_TOLD). */
    if (si->si_signo == SIGCHLD && si->si_code == SI_QUEUE && p->code == SI_QUEUE &&
        (u32)si->si_uid == PT_RELEASE_MAGIC) {
        s32 kid = (s32)si->si_pid;
        if ((proctab_jc_art(kid) & JCA_DEATH_TOLD) || !chld_released(p, kid) ||
            (proctab_jc_art_or(kid, JCA_DEATH_TOLD) & JCA_DEATH_TOLD))
            return 0;
        if (p->signo != SIGCHLD) return 1;   /* a clone child's own signal */
    }
    /* One of ours handed back whose slot is gone (rq_claim found nothing):
     * the watcher's, given up because another SIGCHLD took its turn
     * (cw_taken). */
    if (si->si_signo == SIGCHLD && p->code == SI_QUEUE && rq_stale(si)) return 0;
    int raw = si->si_signo == SIGCHLD && si->si_code > 0;
    /* The host's own notice of a guest child's stop or continue that the
     * emulator made, which a kernel never sends (the real parent's view,
     * above): of a process a tracer holds threads of, or of the stop a group
     * stop is handed over as. */
    if (raw && (si->si_code == CLD_STOPPED || si->si_code == CLD_CONTINUED)) {
        s32 kid = (s32)si->si_pid;
        u32 art = proctab_jc_art(kid);
        int ours;
        if (si->si_code == CLD_CONTINUED) {
            ours = ptrace_tgid_traced(kid) || (art & JCA_CONT_CHLD);
            if (ours && (art & JCA_CONT_CHLD)) proctab_jc_art_clear(kid, JCA_CONT_CHLD);
        } else {
            ours = ptrace_tgid_traced(kid) || (art & JCA_STOP_CHLD);
            if (!ours && (art & (JCA_CONT_CHLD | JCA_CONT_WAIT)))
                proctab_jc_art_clear(kid, JCA_CONT_CHLD | JCA_CONT_WAIT);
        }
        if (ours) return 0;
    }
    /* The death of a clone child -- one forked with an exit signal other than
     * SIGCHLD (sys_proc.c) -- is reported with that signal, or with none; the
     * host, whose child it is an ordinary fork of, said SIGCHLD. Once: the
     * watcher may have sent it already, its host SIGCHLD having gone behind
     * another, or a wait that reaped the child first (clonekid_tell). */
    if (raw && (p->code == CLD_EXITED || p->code == CLD_KILLED || p->code == CLD_DUMPED)) {
        /* A traced child's death, its tracer's to collect first: none of
         * ours yet, and its notice comes with the release (chld_released) --
         * marked, for a notice taken after the tracer has let go of it. */
        if (ptrace_death_held(p->pid, 0)) {
            proctab_jc_art_mark(p->pid, JCA_DEATH_HELD);
            return 0;
        }
        u32 art = proctab_jc_art(p->pid);
        if (art & JCA_DEATH_HELD) {
            /* Released already, before it was a zombie to tell of: this is
             * the notice (above). Not yet -- its tracer gone outright and
             * nobody has said so -- the release brings it. */
            PendSig q;
            if (!(art & JCA_DEATH_FREE) || !chld_released(&q, p->pid) ||
                (proctab_jc_art_or(p->pid, JCA_DEATH_TOLD) & JCA_DEATH_TOLD))
                return 0;
            *p = q;
            if (p->signo != SIGCHLD) return 1;
            goto notice;
        }
        /* ...and the death of the tracer of such a child of ours, which
         * releases its death to us first (ptrace_tracer_died): that child's
         * notice is the one we are sent, its SIGCHLD taking this one's
         * place as a second instance would -- unless it is a clone child's
         * own signal, which goes to the process beside this. Released and
         * told already, by the watcher, whose hand-back has not reached the
         * guest yet: told in this one's place all the same (cw_overtake). */
        s32 kid = ptrace_tracer_died(p->pid);
        PendSig q;
        if (kid && chld_released(&q, kid) &&
            !(proctab_jc_art_or(kid, JCA_DEATH_TOLD) & JCA_DEATH_TOLD)) {
            if (q.signo == SIGCHLD) {
                *p = q;
                goto notice;
            }
            rq_put_quick(&q);
        }
        int es = clonekid_exit_signal(p->pid);
        if (es >= 0) {
            if (es == 0 || es > 64) return 0;   /* dies with no signal at all */
            if (!clonekid_tell(p->pid)) return 0;
            p->signo = es;
            return 1;
        }
        /* An ordinary child's, which the guest was sent a SIGCHLD for when it
         * was not known to be on its way (chld_behind): once is enough. */
        if (!clonekid_chld_claim(p->pid)) return 0;
        if (sig_chld_emulating()) chld_reap_for_kernel(p->pid);
    }
notice:
    /* A stop or continue notice is never sent to a parent that set
     * SA_NOCLDSTOP (do_notify_parent_cldstop): a host that ignores the flag
     * sends it all the same, and it goes no further. */
    if ((p->code == CLD_STOPPED || p->code == CLD_CONTINUED) && !g_sig_nocld_ok &&
        (*(volatile u64 *)&g_machine.sigact[SIGCHLD].flags & G_SA_NOCLDSTOP))
        return 0;
    /* A child's notice (do_notify_parent and _cldstop) is never sent to a
     * parent that ignores SIGCHLD: caught all the same when the host may not
     * reap for it, it goes no further. A SIGCHLD someone sent is another
     * matter -- delivered, and discarded there, as the kernel's would be. */
    if (p->code >= CLD_EXITED && p->code <= CLD_CONTINUED &&
        *(volatile u64 *)&g_machine.sigact[SIGCHLD].handler == GSIG_IGN)
        return 0;
    /* A SIGCHLD the guest takes: the watcher's turn with it -- and the one
     * the watcher took before it, if it holds one, to tell instead. What it
     * accounts for is said first: that may be waited for, and the watcher be
     * looking for what is owed meanwhile (chld_behind). */
    chld_accounted();
    return cw_overtake(p) ? 2 : 1;
}

/* How many host SIGCHLDs were taken that were no SIGCHLD of the guest's:
 * while one is pending the host's signalfds are readable for it, so a wait
 * that said so, with one of these counted since it began, may have said it of
 * nothing (sys_sig.c, "a signalfd in a wait"). */
static u32 chld_none;
u32 sig_chld_none(void) { return __atomic_load_n(&chld_none, __ATOMIC_SEQ_CST); }

/* A SIGCHLD was taken that is none of the guest's: the children whose own
 * went behind it, one for all of them, as the kernel would have it
 * pending. 2 with `p` that one, or the one the watcher took before it
 * (cw_overtake), 0 when there is none, or none for this parent. */
static int chld_behind(PendSig *p) {
    siginfo_t x;
    KRusage kru;
    int n = 0;
    if (!sig_chld_watched()) return 0;
    for (int i = 0; (i = clonekid_chld_next(i, 1, &x, &kru)) != 0; ) {
        if (!n++) chld_from_zombie(p, &x, &kru);
        if (sig_chld_emulating()) chld_reap_for_kernel((s32)x.si_pid);
    }
    if (!n || *(volatile u64 *)&g_machine.sigact[SIGCHLD].handler == GSIG_IGN) return 0;
    cw_overtake(p);
    return 2;
}

/* A host SIGCHLD has been judged, `k` and `p` as sig_chld_notice answers: what
 * the host dropped behind it. A standard signal pending is one instance
 * however many are sent, so the children that died between this one's sending
 * and its taking sent a SIGCHLD each that went nowhere. That is as it should be
 * of an ordinary child's behind another SIGCHLD of the guest's, and of nothing
 * else:
 *
 *   - with a clone child's went the signal of its own that the kernel sent
 *     there and then. Nobody says so again before a wait reaps the child, and
 *     a parent that waits for the signal first waited forever. They are looked
 *     for, and told now; this one's own signal, if that is what it is, first,
 *     and through the process like the rest, its death having come before
 *     theirs (clonekids_tell_dead);
 *   - an ordinary child's behind one that is none of the guest's -- a clone
 *     child that died a moment earlier -- is the guest's first, not its
 *     second, and was lost all the same: a parent asleep on a signalfd for it
 *     slept on. It is told in this one's place (chld_behind).
 *
 * And the watcher's hand-back, dropped behind one that was none, goes again. A
 * stop or a continue dropped so is not looked for: a wait finds it.
 * tests/arm64emu/chroot/fixtures/clonebirth.c. */
static int chld_judged(PendSig *p, int k) {
    int e = errno;
    if (clonekids_dead_untold()) {
        if (k && p->signo != SIGCHLD && rq_put_quick(p) == 0) k = 0;
        clonekids_tell_dead(1);
    }
    if (!k || p->signo != SIGCHLD) {
        PendSig q;
        int b = chld_behind(&q);
        if (b && (!k || rq_put_quick(p) == 0)) {
            *p = q;
            k = b;
        } else if (b) {
            rq_put_quick(&q);
        }
    }
    if (!k || p->signo != SIGCHLD) {
        __atomic_add_fetch(&chld_none, 1, __ATOMIC_SEQ_CST);
        cw_resend();
    }
    errno = e;
    return k;
}

static int sig_chld_notice(PendSig *p, const siginfo_t *si) {
    int k = sig_chld_verdict(p, si);
    return si->si_signo == SIGCHLD ? chld_judged(p, k) : k;
}

static void host_catcher(int sig, siginfo_t *si, void *uctx) {
    /* The host SIGCONT a tracer's attach woke a host-stopped tracee with
     * (ptrace_wake_stopped): the host's continue was the whole point, and a
     * kernel's attach sends no SIGCONT. */
    if (sig == SIGCONT && si->si_code == SI_QUEUE &&
        si->si_value.sival_int == PT_STOPWAKE_MAGIC) {
        sig_selfintr();
        return;
    }
    /* ...and the one it woke a tracee with that a SIGSTOP from outside the
     * guest had stopped (ptrace_watch_tracees): that SIGSTOP, taken as a
     * signal of the tracee's, a signal-delivery-stop to report. From outside:
     * nobody the guest can see, and the host user as the guest sees it. */
    if (sig == SIGCONT && si->si_code == SI_QUEUE &&
        si->si_value.sival_int == PT_FOREIGN_MAGIC) {
        PendSig s;
        memset(&s, 0, sizeof s);
        s.signo = SIGSTOP;
        s.code = SI_USER;
        s.uid = (int)(g_machine.fake_id ? remap_uid(&g_machine, g_machine.host_uid)
                                        : g_machine.host_uid);
        jc_stamp(&s);
        sig_capture_push(&s, uctx);
        return;
    }
    PendSig ps, *p = &ps;
    pendsig_from_host(p, sig, si);
    if (sig == SIGCHLD && !sig_chld_notice(p, si)) {
        sig_selfintr();   /* never sent: it interrupted nothing */
        return;
    }
    /* A clone child's notice by a signal of its own that this thread blocks:
     * the process's, as the kernel sends it -- routed to a thread that has
     * it unblocked, or kept in the process's pending set, where a signalfd
     * and a sigwait find it -- not this thread's ring. */
    if (p->signo != SIGCHLD && sig == SIGCHLD &&
        (g_tls.sigmask & (1ULL << (p->signo - 1))) && rq_put_quick(p) == 0) {
        sig_selfintr();
        return;
    }
    sig_capture_push(p, uctx);
}

/* The capture's last step, for a signal the guest is to have. */
static void sig_capture_push(PendSig *p, void *uctx) {
    /* A signal the guest has BLOCKED, caught all the same because its number
     * is held out of the mirrored mask (a sent SIGSEGV, a kill(SIGSYS) --
     * sig_set_to_host): it waits in the ring until the unblock, and the
     * EINTR it just inflicted on a host syscall is one a kernel would not
     * have -- ours to undo, like the kick's (syscall_restart_internal). */
    if (g_tls.sigmask & (1ULL << (p->signo - 1))) sig_selfintr();
    if (!sigq_push(p, uctx)) return;
    jit_signal_interrupt();   /* make generated code exit at its next entry */
    if (g_sig_in_syscall) sig_kick_timer_arm();   /* see the kick timer above */
}

/* A guest signal set as the host numbers that stand for it: what the kernel
 * can be asked to wait for or hold, which is the set sig_host_blockmask
 * mirrors. The numbers the emulator's own nets own are left out (a sent
 * instance of those reaches the ring instead), and the three reserved host
 * numbers stand for nothing of the guest's here: the kick is never blocked,
 * and each carrier's bit follows guest 32/33 -- ARMED OR NOT. Arming is lazy
 * and per-process while a mask is per-thread: a thread whose mask was
 * mirrored before a sibling armed a carrier would otherwise be holding that
 * carrier because it blocks the guest number the carrier's host number
 * spells (a sigfillset does), with guest 32 itself unblocked -- and the
 * pthread_cancel aimed at it, or the timer signal its sigwait was entered
 * for, would wait in the kernel until its next mask change. A guest 62/63/64
 * of its own (the numbers the host uses for those three, when nothing is
 * armed) is caught unblocked and held in the ring instead, as every signal
 * used to be. */
static u64 sig_set_to_host(u64 gset) {
    u64 hs = gset & ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) |
                      (1ULL << (SIGSEGV - 1)) | (1ULL << (SIGBUS - 1)) |
                      (1ULL << (SIGILL - 1)) | (1ULL << (SIGFPE - 1)) |
                      (1ULL << (SIGTRAP - 1)) | (1ULL << (SIGSYS - 1)) |
                      (1ULL << 31) | (1ULL << 32));
    hs &= ~((1ULL << (g_sig_kicksig - 1)) | (1ULL << (SIG_REMAP32_HOST - 1)) |
            (1ULL << (SIG_REMAP33_HOST - 1)));
    if (gset & (1ULL << 31)) hs |= 1ULL << (SIG_REMAP32_HOST - 1);
    if (gset & (1ULL << 32)) hs |= 1ULL << (SIG_REMAP33_HOST - 1);
    return hs;
}
u64 sig_guest_set_to_host(u64 gset) { return sig_set_to_host(gset); }
/* The host mask a wait sleeps under for a guest blocked set `gset`: the set's
 * host numbers plus whatever the gate is holding (sigq_gate), which no
 * temporary mask may let go -- the pwait trio's sigmask argument (sys_file.c)
 * and rt_sigsuspend's. */
u64 sig_host_wait_mask(u64 gset) {
    return sig_set_to_host(gset) | __atomic_load_n(&sigq_gated, __ATOMIC_RELAXED);
}

/* Arm the carrier for guest signal 32 or 33 and return the host signal number
 * to raise in its place (sys_time.c timer_create). Installs the capture
 * handler on the carrier; sig_host_update leaves an armed carrier alone. */
int sig_arm_rt_remap(int guest_sig) {
    int idx = (guest_sig == 33);
    int host = idx ? SIG_REMAP33_HOST : SIG_REMAP32_HOST;
    if (!__atomic_exchange_n(&g_sig_remap_armed[idx], 1, __ATOMIC_ACQ_REL)) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = host_catcher;
        sa.sa_flags = SA_SIGINFO;             /* deliberately no SA_RESTART */
        sigfillset(&sa.sa_mask);
        sigaction(host, &sa, NULL);
    }
    return host;
}

/* The kernel's pending set for this thread -- the thread's own and the
 * process's shared one, which is what sigpending(2) reports -- in guest
 * numbering. That is where a blocked signal waits now that the guest's mask
 * is the host's; the ring adds what was caught while deliverable and has not
 * reached a boundary yet, or was blocked between capture and delivery. */
static u64 sig_host_pending(void) {
    u64 hp = 0;
#ifdef SYS_rt_sigpending
    if (syscall(SYS_rt_sigpending, &hp, (size_t)8) != 0) hp = 0;
#else
    sigset_t s;
    if (sigpending(&s) == 0)
        for (int i = 1; i <= 64; i++) if (sigismember(&s, i)) hp |= 1ULL << (i - 1);
#endif
    u64 m = 0;
    for (int i = 1; i <= 64; i++)
        if (hp & (1ULL << (i - 1))) {
            if (i == g_sig_kicksig || i == 32 || i == 33) continue;   /* the host's own */
            m |= 1ULL << (sig_remap_to_guest(i) - 1);
        }
    return m;
}

/* The signals pending for the guest: the kernel's set and the ring's -- once
 * every SIGCHLD in the former has been judged (sig_chld_sync), where the
 * thread blocks it: it may be none of the guest's, or a clone child's own
 * signal. */
u64 sig_pending_set(void) {
    if (g_tls.sigmask & (1ULL << (SIGCHLD - 1))) sig_chld_sync();
    sigq_sync();
    u64 m = sig_host_pending();
    for (int sig = 1; sig <= 64; sig++)
        if (sigq_pend(sig)) m |= 1ULL << (sig - 1);
    return m;
}

/* The host signal number to raise on the guest's behalf. Guest 32/33 are its
 * libc's own SIGCANCEL/SIGSETXID -- pthread_cancel sends one, and glibc's
 * setuid() broadcasts the other to every thread -- but those numbers are the
 * *host* libc's internals and cannot be raised as themselves: a glibc host
 * takes the stray signal in its own setxid handler and dereferences a NULL
 * command block, and a musl host has no handler at all and dies of the default
 * action. Either way the emulator is killed instead of the guest receiving its
 * signal. Route them onto the reserved carrier, which the capture handler maps
 * back to 32/33 (sig_remap_to_guest) before the guest ever sees it. */
int sig_send_host_nr(int guest_sig) {
    return (guest_sig == 32 || guest_sig == 33) ? sig_arm_rt_remap(guest_sig)
                                                : guest_sig;
}

/* PTRACE_ATTACH's SIGSTOP (ptrace_attach's send_sig_info(SEND_SIG_PRIV)): a
 * signal on the thread's own queue, SI_KERNEL from nobody, which the thread
 * takes in the kernel's order with the rest (sigq_pick) -- after a
 * thread-directed signal of a lower number already pending, before anything
 * sent to the process. It used to be a stop taken on the spot, ahead of
 * everything. Its stop interrupts the call the attach cut short, as a
 * signal's would: the kick's own interruption, which would be invisible,
 * becomes the stop's. */
void sig_raise_attach_stop(void) {
    sigq_sync();
    PendSig p;
    memset(&p, 0, sizeof p);
    p.signo = SIGSTOP;
    p.code = 0x80;   /* SI_KERNEL */
    p.thr = 1;
    p.gen = __atomic_load_n(&g_machine.jc_contgen, __ATOMIC_ACQUIRE);
    g_sig_selfintr = 0;
    if (!sigq_push_local(&p)) return;
    jit_signal_interrupt();
}

/* The signal a ptrace signal-delivery stop hands on, where its call site does
 * not take it itself (ptracetab.c's pt_signal_stop): the one the tracer resumed
 * the thread with, or the stop's own when the tracer died without collecting
 * the stop, with the siginfo the stop left it (the guest's layout: a tracer's
 * SETSIGINFO, or ptrace_signal's SI_USER for a substitute). The kernel's
 * ptrace_signal delivers it there and then, with no second stop, so it is
 * queued as past its stop -- unless the thread blocks it, when the kernel
 * requeues it as a fresh signal, one that stops again once it is
 * unblocked. */
static void pendsig_from_guest(PendSig *p, int sig, const u8 *si);

void sig_inject_local(int sig, const u8 *si, u32 gen) {
    sigq_sync();   /* ordinary context: this one can grow the queue itself */
    PendSig p;
    pendsig_from_guest(&p, sig, si);
    p.gen = gen;   /* a stop signal's: no SIGCONT since, or no stop (below) */
    p.thr = 1;
    p.ptraced = !(g_tls.sigmask & (1ULL << (sig - 1)));
    if (!sigq_push_local(&p)) return;
    jit_signal_interrupt();
}

/* Is `sp` inside the guest's alternate signal stack? The kernel keeps no "am I
 * on the altstack" flag -- it asks this of the current stack pointer every time
 * (on_sig_stack), and the bounds are exactly its own: open at the low end,
 * closed at the high end.
 *
 * A flag set at delivery and cleared at sigreturn gets stuck set whenever a
 * handler leaves without returning. siglongjmp out of a handler is the normal
 * way to recover from a stack-overflow SIGSEGV, and it was enough to disable
 * the alternate stack for the rest of the thread's life -- every later
 * SA_ONSTACK signal was then delivered onto the stack that had just
 * overflowed, where the frame write faults again. */
int sig_on_altstack(u64 sp) {
    return g_tls.sig_altstack_size && sp > g_tls.sig_altstack_sp &&
           sp - g_tls.sig_altstack_sp <= g_tls.sig_altstack_size;
}

/* Signals delivered synchronously from the interpreter (never host-caught). */
static int is_sync_sig(int sig) {
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE ||
           sig == SIGTRAP;
}

/* Does `sig`'s default action terminate the process? Excludes the default-ignore
 * (SIGCHLD/SIGURG/SIGWINCH), default-continue (SIGCONT) and default-stop signals,
 * plus the uncatchable SIGKILL. Everything else defaults to terminate (with or
 * without a core dump). Used to decide which SIG_DFL signals a tracee must catch
 * (to report the death) and which reaching the delivery path must kill+report. */
static int sig_default_terminates(int sig) {
    switch (sig) {
    case SIGCHLD: case SIGURG: case SIGWINCH:                /* ignore */
    case SIGCONT:                                            /* continue */
    case SIGSTOP: case SIGTSTP: case SIGTTIN: case SIGTTOU:  /* stop */
    case SIGKILL:                                            /* uncatchable */
        return 0;
    default:
        return 1;
    }
}

/* Is `sig`'s default action to stop the process (a job-control stop)? */
static int sig_is_stop(int sig) {
    return sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU;
}

/* State, parent, process group and session of host process `pid`, from its
 * /proc stat; 0 if that cannot be read. */
static int proc_stat_ids(int pid, char *state, int *ppid, int *pgrp, int *sid) {
    char path[48], buf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');   /* comm may hold spaces and parens */
    return rp && sscanf(rp + 1, " %c %d %d %d", state, ppid, pgrp, sid) == 4;
}

/* Is this process's group orphaned -- the kernel's is_current_pgrp_orphaned:
 * no member, zombies and init's children aside, has a parent in another group
 * of the same session? get_signal discards a SIGTSTP, SIGTTIN or SIGTTOU in
 * one rather than stop it, which a host stop decides for itself and the
 * emulator's group stop, for a process a tracer holds threads of (sig_jc_stop),
 * has to be told. Guest processes are host processes, so the host's /proc
 * knows; one it will not show counts as a parent that keeps the group
 * attached, erring towards the stop. Rare: only a thread of a traced process
 * taking such a signal's default action asks. */
static int pgrp_orphaned(void) {
    int pg = (int)getpgrp(), sid = (int)getsid(0), orphaned = 1;
    fdwin_enter();   /* descriptors of our own, briefly (machine.h) */
    DIR *d = opendir("/proc");
    if (!d) { fdwin_leave(); return 0; }
    struct dirent *de;
    while (orphaned && (de = readdir(d))) {
        char *end, st, pst;
        long pid = strtol(de->d_name, &end, 10);
        int pp, pgr, se, ppp, ppg, psid;
        if (*end || pid <= 0) continue;
        if (!proc_stat_ids((int)pid, &st, &pp, &pgr, &se) || pgr != pg) continue;
        if (st == 'Z' || st == 'X' || pp == 1) continue;
        if (!proc_stat_ids(pp, &pst, &ppp, &ppg, &psid) || (ppg != pg && psid == sid))
            orphaned = 0;
    }
    closedir(d);
    fdwin_leave();
    return orphaned;
}

/* The session of process group `pg`, or -1 if no process of it can be found.
 * getsid(pg) answers while the group's leader is there -- as a zombie too --
 * but a group outlives its leader, and then one of its members' /proc stat
 * says (a member the host's /proc will not show cannot be found). */
int sig_pgrp_session(int pg) {
    if (pg <= 0) return -1;
    pid_t s = getsid((pid_t)pg);
    if (s >= 0) return (int)s;
    if (errno != ESRCH) return -1;
    int found = -1;
    fdwin_enter();   /* descriptors of our own, briefly (machine.h) */
    DIR *d = opendir("/proc");
    if (!d) { fdwin_leave(); return -1; }
    struct dirent *de;
    while (found < 0 && (de = readdir(d))) {
        char *end, st;
        long pid = strtol(de->d_name, &end, 10);
        int pp, pgr, se;
        if (*end || pid <= 0) continue;
        if (proc_stat_ids((int)pid, &st, &pp, &pgr, &se) && pgr == pg && st != 'X')
            found = se;
    }
    closedir(d);
    fdwin_leave();
    return found;
}

/* ---- SIGSYS safety net ----
 *
 * Android 8+ filters every app process with a seccomp whitelist whose action
 * is SECCOMP_RET_TRAP: a non-whitelisted host syscall is *not executed* and
 * SIGSYS is raised instead of returning ENOSYS. Convert that back into a
 * plain -ENOSYS: patch the mcontext return register and return, which
 * resumes right after the trapped svc/syscall instruction inside the host
 * libc wrapper — it then sets errno normally and the emulator handler above
 * it takes its ordinary ENOSYS fallback path. Any other SIGSYS (a guest
 * kill(), or a trap a guest queued itself) goes through the normal capture
 * queue.
 *
 * The net owns the host SIGSYS disposition for the process lifetime:
 * sig_host_update skips SIGSYS so a guest sigaction can never replace it,
 * and it is never blocked host-side (sig_set_to_host holds it out of the
 * mirrored mask) — a seccomp SIGSYS delivered while blocked force-kills
 * regardless, so the net must stay armed. */
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

/* Host syscall numbers the SIGSYS net has already told the user about -- or
 * need never tell them about (sig_sigsys_expected). */
static char sigsys_warned[1024];

void sig_sigsys_expected(int host_nr) {
    if (host_nr >= 0 && host_nr < (int)sizeof sigsys_warned)
        __atomic_store_n(&sigsys_warned[host_nr], 1, __ATOMIC_RELAXED);
}

/* Is this SIGSYS a seccomp trap of one of our own host syscalls? SYS_SECCOMP
 * alone does not say so: rt_tgsigqueueinfo lets a task queue itself any
 * si_code, and a guest that queues itself a SIGSYS dressed as a trap (a
 * seccomp monitor running as the guest tests its handler that way) is sending
 * a signal to its own disposition, as on the kernel. The kernel's trap names
 * the trapping call's address in si_call_addr -- KSTK_EIP, the pc after the
 * syscall instruction, which is exactly where the frame resumes -- and a
 * queued one names whatever its sender wrote. */
static int sigsys_is_host_trap(const siginfo_t *si, const void *uctx) {
    if (si->si_code != SYS_SECCOMP) return 0;
    const ucontext_t *uc = uctx;
#if defined(__aarch64__)
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.pc;
#elif defined(__arm__)
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.arm_pc;
#elif defined(__x86_64__)
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#elif defined(__i386__)
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.gregs[REG_EIP];
#else
#error "no SIGSYS pc accessor for this host arch"
#endif
    return (uintptr_t)si->si_call_addr == pc;
}

static void sigsys_net(int sig, siginfo_t *si, void *uctx) {
    if (!sigsys_is_host_trap(si, uctx)) {   /* guest-directed kill(SIGSYS) etc. */
        host_catcher(sig, si, uctx);
        return;
    }
    /* One-shot notice per host syscall number so gaps surface instead of
     * hiding -- on the session's stderr, while the guest's fd 2 is still it
     * (machine.h, "the emulator's own notices"). Async-signal-safe: composed
     * by hand, write(2) only. */
    int nr = si->si_syscall;
    char *warned = sigsys_warned;
    if (nr >= 0 && nr < (int)sizeof sigsys_warned && !warned[nr] &&
        emu_notice_on()) {
        warned[nr] = 1;
        static const char pre[] = "arm64emu: host syscall ";
        static const char post[] = " blocked by seccomp filter, returning ENOSYS\n";
        char msg[sizeof pre + sizeof post + 12];
        size_t p = sizeof pre - 1;
        memcpy(msg, pre, p);
        char dig[12];
        int nd = 0, v = nr;
        do { dig[nd++] = (char)('0' + v % 10); v /= 10; } while (v);
        while (nd) msg[p++] = dig[--nd];
        memcpy(msg + p, post, sizeof post - 1);
        p += sizeof post - 1;
        emu_notice(msg, p);
    }
    ucontext_t *uc = uctx;
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = (u64)(s64)-ENOSYS;   /* glibc and Bionic */
#elif defined(__arm__)
    uc->uc_mcontext.arm_r0 = -ENOSYS;
#elif defined(__x86_64__)
    uc->uc_mcontext.gregs[REG_RAX] = -ENOSYS;
#elif defined(__i386__)
    uc->uc_mcontext.gregs[REG_EAX] = -ENOSYS;
#else
#error "no SIGSYS return-register accessor for this host arch"
#endif
}

void sig_install_sigsys_net(void) {
    /* Calls issued knowing a sandbox may refuse them, each with a fallback the
     * refusal merely selects: no news -- and, openat2 being past Oreo's
     * filter, a notice on every session an Android 8 device ran. The one-call
     * pin walk (path.c; the loop tier), host_statx (sys_file.c; the classic
     * stat calls) and a 32-bit libc's own stat family, and what glibc tries
     * before an older call or goes without: faccessat2 and fchmodat2 in
     * faccessat and fchmodat, clone3 in pthread_create, close_range in
     * closefrom, rseq at a thread's start. And the uid and gid setters, which
     * a refusal leaves to the rules (sys_proc.c, host_setid) -- a 32-bit libc
     * has the family under numbers of its own. */
    static const int quiet[] = {
#ifdef SYS_openat2
        SYS_openat2,
#endif
#ifdef SYS_statx
        SYS_statx,
#endif
#ifdef SYS_faccessat2
        SYS_faccessat2,
#endif
#ifdef SYS_fchmodat2
        SYS_fchmodat2,
#endif
#ifdef SYS_clone3
        SYS_clone3,
#endif
#ifdef SYS_close_range
        SYS_close_range,
#endif
#ifdef SYS_rseq
        SYS_rseq,
#endif
        SYS_setuid, SYS_setgid, SYS_setreuid, SYS_setregid,
        SYS_setresuid, SYS_setresgid, SYS_setfsuid, SYS_setfsgid,
#ifdef SYS_setuid32
        SYS_setuid32, SYS_setgid32, SYS_setreuid32, SYS_setregid32,
        SYS_setresuid32, SYS_setresgid32, SYS_setfsuid32, SYS_setfsgid32,
#endif
        -1,   /* none of the above: still an array */
    };
    for (size_t i = 0; i < sizeof quiet / sizeof quiet[0]; i++)
        sig_sigsys_expected(quiet[i]);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = sigsys_net;
    sa.sa_flags = SA_SIGINFO;
    sigfillset(&sa.sa_mask);
    sigaction(SIGSYS, &sa, NULL);
}

/* ---- ptrace attach stop-kick net ----
 * A tracer that PTRACE_ATTACH/SEIZE/INTERRUPTs a running, untraced tracee has no
 * host ptrace to stop it with. It instead sigqueue()s PTRACE_KICKSIG carrying
 * PT_KICK_MAGIC; this handler (no SA_RESTART) interrupts any blocked host syscall
 * and flags g_ptrace_kick, which ptrace_service_kick drains at the run-loop
 * boundary to adopt the attach / enter the stop. g_sig_npend is reused as the
 * fast-path exit lever so no per-instruction check is added. A guest-directed
 * signal of the same number (any other si_code/value) is forwarded to the normal
 * capture queue, so the guest keeps full use of the signal. The net owns
 * PTRACE_KICKSIG for the process lifetime (sig_host_update skips it). */
static void sig_kick_net(int sig, siginfo_t *si, void *uctx) {
    /* Each of the emulator's own uses below exists to get this thread out of
     * a host wait, and each can land where a capture can -- inside the
     * dispatcher, after the run loop's SVC check and before the host syscall
     * is entered -- where it interrupts nothing and the thread then sleeps
     * in that syscall with the call-out unseen: a tracer's INTERRUPT, sent
     * as a tracee blocked in read(2) was rewinding the SVC its SEIZE had cut
     * short, left the tracer waiting for a stop that never came. So each
     * arms the kick timer there, as a capture does ("the capture kick"). */
    if (si->si_code == SI_QUEUE && si->si_value.sival_int == PT_KICK_MAGIC) {
        g_ptrace_kick = 1;
        sig_selfintr();         /* ours: the guest must not see this EINTR */
        sig_npend_raise();            /* make the run loop exit its fast path */
        jit_signal_interrupt();
        if (g_sig_in_syscall) sig_kick_timer_arm();
        return;
    }
    if (si->si_code == SI_QUEUE && si->si_value.sival_int == PT_WAKE_MAGIC) {
        sig_selfintr();
        if (g_sig_in_syscall) sig_kick_timer_arm();
        return;   /* tracee->tracer wake: the EINTR on a blocked host
                     wait4/waitid is the whole effect; no other flags, and
                     invisible to the guest -- including the EINTR, which
                     restarts whatever else of ours it landed on */
    }
    if (si->si_code == SI_TIMER && si->si_value.sival_int == SIGQ_KICK_MAGIC) {
        /* The capture kick timer (above): nothing to record, the queued
         * signal is already there -- this only has to bring the thread to
         * the loop boundary, out of whatever host syscall it entered after
         * the capture, and invisibly. One the host had already queued when
         * the boundary disarmed the timer is late for all of that, and
         * interrupts nothing of ours. */
        if (!g_kick_armed) return;
        sig_selfintr();
        sig_npend_raise();
        jit_signal_interrupt();
        return;
    }
    if (si->si_code == SI_QUEUE && si->si_value.sival_int == PT_PEEKSTOP_MAGIC) {
        /* An attach to a child of ours the host has stopped asks by which
         * signal (ptracetab.c, pt_peek_stop): our wait's answer, without
         * taking the report. Nothing else, and invisible. */
        s32 kid = (s32)si->si_pid;
        u32 *w = proctab_jc_peek_word(kid);
        if (w) {
            siginfo_t x;
            memset(&x, 0, sizeof x);
            u32 ans = 0x100;
            if (syscall(SYS_waitid, P_PID, (id_t)kid, &x, WSTOPPED | WNOHANG | WNOWAIT,
                        NULL) == 0 && x.si_pid == kid && x.si_code == CLD_STOPPED)
                ans |= (u32)x.si_status & 0xff;
            __atomic_store_n(w, ans, __ATOMIC_RELEASE);
            syscall(SYS_futex, w, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
        }
        sig_selfintr();
        if (g_sig_in_syscall) sig_kick_timer_arm();
        return;
    }
    if (si->si_code == SI_QUEUE && si->si_value.sival_int == PT_GETFD_MAGIC) {
        /* Another guest process's pidfd_getfd of one of our descriptors, on
         * a host without the call (sys_proc.c): noted, and served where a
         * kick is -- out of guest code and out of a blocked host syscall,
         * restarted unseen, as an attach's kick is. */
        pidfd_relay_note((s32)si->si_pid, (int)si->si_uid);
        g_ptrace_kick = 1;
        sig_selfintr();
        sig_npend_raise();
        jit_signal_interrupt();
        if (g_sig_in_syscall) sig_kick_timer_arm();
        return;
    }
    if (si->si_code == SI_QUEUE && si->si_value.sival_int == FORKGATE_MAGIC) {
        /* A sibling's fork holding the thread group (sys_proc.c,
         * fork_quiesce): out of guest code to the run loop's boundary, and
         * out of a blocked host syscall, restarted unseen once the copy is
         * made. No kick timer: the forking thread kicks again a thread that
         * has not parked, and one held in an emulator wait goes back to
         * that wait afterwards, where the timer would wake it every
         * millisecond until it came out. */
        sig_selfintr();
        sig_npend_raise();
        jit_signal_interrupt();
        return;
    }
    if (si->si_code == SI_QUEUE && si->si_value.sival_int == DETHREAD_MAGIC) {
        /* execve's de_thread call-out. Nothing else to record: the run loop's
         * stop_gen check already knows what to do, and the EINTR this inflicts
         * on a blocked host syscall is the whole point -- it is what gets a
         * parked thread back to the loop to see it. The lever below is only
         * how a thread running guest code leaves the interpreter/JIT fast
         * path, which never returns for the counter's sake alone. */
        sig_selfintr();
        sig_npend_raise();
        jit_signal_interrupt();
        if (g_sig_in_syscall) sig_kick_timer_arm();
        return;
    }
    PendSig cp;
    if (sig_carry_claim(sig, si, 1, &cp)) {
        /* A guest's job-control signal whose siginfo our inbox holds
         * (sig_send_jc, sig_carry_send): as below, all of it. */
        jc_stamp(&cp);
        sig_capture_push(&cp, uctx);
        return;
    }
    int code = si->si_code, jsig, thr;
    int desc = sig_jc_undesc(si, &code, &jsig, &thr);
    if (desc || sig_jc_uncode(&code, &jsig, &thr)) {
        /* A guest's job-control signal (sig_send_jc): the one it stands for,
         * sent as the sender's siginfo says. It interrupts what it lands on
         * as that signal would. */
        PendSig p;
        memset(&p, 0, sizeof p);
        p.signo = jsig;
        p.code = code;
        p.err = si->si_errno;
        p.pid = (int)si->si_pid;
        p.uid = (int)si->si_uid;
        p.value = desc ? 0 : (s64)(uintptr_t)si->si_value.sival_ptr;
        p.thr = thr;
        jc_stamp(&p);
        sig_capture_push(&p, uctx);
        return;
    }
    host_catcher(sig, si, uctx);    /* a guest-directed signal of this number */
}

/* ---- the synchronous-fault numbers ----
 *
 * SIGSEGV, SIGILL, SIGFPE and SIGTRAP reach the guest from the interpreter
 * (pend_exc), never through a host signal -- a fault the host raises with one
 * of these numbers is the emulator's own, a bug, and must kill it as it
 * always did. But the numbers are also ordinary signals a process can be SENT
 * (kill -SEGV, abort()'s siblings, a test raising one), and those used to go
 * to the host's default disposition: a guest with a SIGSEGV handler died of a
 * kill(SIGSEGV) instead of running it, and a guest without one died on the
 * spot, with none of what its death owes -- the robust futexes it held marked,
 * its registry slot and SEM_UNDO adjustments given back -- since no emulator
 * code ran. si_code tells the two apart: a sent signal carries SI_USER,
 * SI_TKILL or SI_QUEUE (all <= 0), a fault a positive reason -- and one a
 * guest queues itself with such a reason comes as an SI_QUEUE that names its
 * siginfo (sig_faultlike). The nets own
 * these four numbers for the process lifetime (sig_host_update skips them),
 * as the SIGSYS and kick nets own theirs; SIGBUS is the bus-error net's
 * (mem.c), which forwards its sent instances the same way. */
static void sync_net(int sig, siginfo_t *si, void *uctx) {
    if (si->si_code <= 0) {   /* a signal, not a fault: the guest's business */
        host_catcher(sig, si, uctx);
        return;
    }
    /* A fault of our own. Restore the default and return: the instruction
     * re-executes, faults again and kills us, exactly as before. */
    struct sigaction dfl;
    memset(&dfl, 0, sizeof dfl);
    dfl.sa_handler = SIG_DFL;
    sigaction(sig, &dfl, NULL);
}

void sig_install_sync_nets(void) {
    static const int sigs[] = { SIGSEGV, SIGILL, SIGFPE, SIGTRAP };
    for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = sync_net;
        sa.sa_flags = SA_SIGINFO;                 /* deliberately no SA_RESTART */
        sigfillset(&sa.sa_mask);
        sigaction(sigs[i], &sa, NULL);
    }
}

void sig_install_kick_net(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = sig_kick_net;
    sa.sa_flags = SA_SIGINFO;                     /* deliberately no SA_RESTART */
    sigfillset(&sa.sa_mask);
    sigaction(PTRACE_KICKSIG, &sa, NULL);
}

/* ---- handing a captured signal back to the process -------------------------
 *
 * A signal in a thread's capture ring has left the kernel's pending set: the
 * host delivered it to this thread, and the ring holds it until the run loop
 * frames it. For a signal sent to the process that is a private queue
 * standing in for the process's shared one, and a kernel does something with
 * a shared signal that a private queue cannot: when the thread it was going
 * to (complete_signal's pick) blocks it, or exits, the signal stays with the
 * process, and a thread that has it unblocked takes it instead
 * (retarget_shared_pending, from __set_task_blocked and from exit_signals).
 * Here it stayed in the ring -- blocked until this thread unblocked it, gone
 * when the thread exited: a SIGCHLD or a kill(2) that a worker caught an
 * instant before a handler's sa_mask or its own exit(2) never reached the
 * thread sigwait()ing for it.
 *
 * So such a signal goes back to the kernel, process-directed (rt_sigqueueinfo
 * to our own tgid), and the kernel does the rest as it would for any process:
 * routes it to a thread that has it unblocked, or keeps it pending where
 * sigpending, sigtimedwait and a signalfd find it. The kernel lets a process
 * queue itself any siginfo only from its main thread; from any other one an
 * si_code >= 0 (SI_USER, a child's CLD_*, a timer's SI_KERNEL ...) is EPERM.
 * So what goes back is an SI_QUEUE carrying a token -- our pid, a slot of
 * rq_tab and that slot's nonce -- and every place the emulator reads a host
 * siginfo (the capture handler, the sigtimedwait and hand-over dequeues,
 * pendsig_from_host all three; a signalfd read, sig_sfd_requeued) trades the
 * token for the siginfo the slot kept.
 *
 * What is thread-directed stays where it is (PendSig.thr): the kernel keeps
 * it on the thread's own queue, blocked, and it dies with the thread. So do
 * the numbers the host mask cannot hold (sig_set_to_host leaves out the fault
 * numbers, SIGSYS and the kick) while the thread lives: handed back, the host
 * would deliver them straight to it again. An exiting thread hands those back
 * too, having blocked everything first. */
#define RQ_SLOTS    4096               /* the token's low 12 bits */
#define RQ_IDX_BITS 12
#define RQ_HI       0x52515451u        /* "RQTQ": the high half of a 64-bit sigval */
typedef struct {
    int state;                         /* 0 free, 1 being filled, 2 queued (atomic) */
    u32 nonce;                         /* 20 bits, never 0 */
    PendSig p;
} RqSlot;
static RqSlot *rq_tab;                 /* made on first use, per process */
static pid_t rq_pid;                   /* ...whose pid the tokens carry */
static u32 rq_seed, rq_ctr, rq_hint;

/* Is the host siginfo a handed-back signal of ours? If so, take its slot and
 * put what it kept into *out. Async-signal-safe (the capture handler): atomics
 * and plain loads. The one holder of a token is the one host instance that
 * carries it, so a slot is claimed once. */
static int rq_claim(int sig, const siginfo_t *si, PendSig *out) {
    if (si->si_code != SI_QUEUE) return 0;
    RqSlot *tab = __atomic_load_n(&rq_tab, __ATOMIC_ACQUIRE);
    if (!tab || si->si_pid != rq_pid) return 0;
    u32 tok;
    if (sig == SIGCHLD) {
        tok = (u32)si->si_uid;   /* its value may not have come through (rq_queue) */
    } else {
        uintptr_t v = (uintptr_t)si->si_value.sival_ptr;
#if UINTPTR_MAX > 0xffffffffu
        if ((u32)((u64)v >> 32) != RQ_HI) return 0;
#endif
        tok = (u32)v;
    }
    RqSlot *slot = &tab[tok & (RQ_SLOTS - 1)];
    if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != 2 ||
        slot->nonce != tok >> RQ_IDX_BITS || slot->p.signo != sig_remap_to_guest(sig))
        return 0;
    PendSig p = slot->p;
    int queued = 2;
    if (!__atomic_compare_exchange_n(&slot->state, &queued, 0, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 0;
    *out = p;
    if (sig == SIGCHLD) cw_taken();   /* maybe the watcher's: it may take again */
    return 1;
}

/* ...or one of ours whose slot was given up since: a SIGCHLD's token (si_uid,
 * rq_queue) naming a slot that last held that very nonce, and holds nothing
 * now. A guest's own queued SIGCHLD -- its mark lost on a host that cannot
 * carry it (sig_origin_code) -- names one only by a 1-in-2^20 accident: its
 * uid's high bits would have to be the nonce, and a nonce is never 0.
 * Async-signal-safe. */
static int rq_stale(const siginfo_t *si) {
    RqSlot *tab = __atomic_load_n(&rq_tab, __ATOMIC_ACQUIRE);
    if (!tab || si->si_code != SI_QUEUE || si->si_pid != rq_pid) return 0;
    u32 tok = (u32)si->si_uid, nonce = tok >> RQ_IDX_BITS;
    RqSlot *slot = &tab[tok & (RQ_SLOTS - 1)];
    return nonce && nonce <= 0xfffffu && slot->nonce == nonce &&
           __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != 2;
}

/* The host's pending set for the process as a whole: /proc's ShdPnd, the one
 * place it is told apart from a thread's own -- and the same in every
 * thread's file, so the process's, which a kernel older than thread-self
 * (3.17) has as well. 0 where it cannot be read. */
static u64 host_shared_pending(void) {
    u64 v = 0;
    char line[128];
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    FILE *f = fopen("/proc/self/status", "re");
    if (f) {
        while (fgets(line, sizeof line, f))
            if (!strncmp(line, "ShdPnd:", 7)) { v = strtoull(line + 7, NULL, 16); break; }
        fclose(f);
    }
    fdwin_leave();
    return v;
}

/* The table, made on first use: ordinary context (rq_put, and whoever is
 * about to need rq_put_quick). */
static RqSlot *rq_ensure(void) {
    RqSlot *tab = __atomic_load_n(&rq_tab, __ATOMIC_ACQUIRE);
    if (tab) return tab;
    RqSlot *fresh = calloc(RQ_SLOTS, sizeof *fresh);
    if (!fresh) return NULL;
    u32 seed = 0;
    if (syscall(SYS_getrandom, &seed, sizeof seed, 0) != (long)sizeof seed)
        seed = (u32)time(NULL) ^ ((u32)getpid() << 12);
    rq_seed = seed;
    rq_pid = getpid();
    RqSlot *expect = NULL;
    if (__atomic_compare_exchange_n(&rq_tab, &expect, fresh, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return fresh;
    free(fresh);   /* a sibling made it first */
    return expect;
}

/* The host signal `hs` that carries token `tok`, sent to the process. Said
 * again, it is the same hand-back: the slot is claimed once, however many
 * instances name it. Async-signal-safe. */
static int rq_send(int hs, u32 tok) {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = hs;
    si.si_code = SI_QUEUE;
    si.si_pid = rq_pid;
    si.si_uid = hs == SIGCHLD ? (uid_t)tok : getuid();
#if UINTPTR_MAX > 0xffffffffu
    si.si_value.sival_ptr = (void *)(uintptr_t)(((u64)RQ_HI << 32) | tok);
#else
    si.si_value.sival_int = (int)tok;
#endif
    return syscall(SYS_rt_sigqueueinfo, rq_pid, hs, &si) != 0 ? -errno : 0;
}

/* What a hand-back takes for "one of that standard signal is pending for the
 * process already": the process's set as /proc has it (RQ_SHARED), nothing
 * (RQ_ANY: the caller knows there is none), or -- in a signal handler, where
 * /proc cannot be read -- the thread's own view of it, its own pending set
 * and the process's (RQ_QUICK), which also never makes the table. */
enum { RQ_SHARED, RQ_ANY, RQ_QUICK };

/* Hand one signal back to the process as host signal `hs`, under a token for
 * its slot: in si_value, and for a SIGCHLD in si_uid too -- a host that lays
 * a siginfo out by its signal's number (qemu-user) takes a SIGCHLD's value
 * for a child's status and translates its low bits as a signal number, and
 * passes pid and uid through. `*tok_out`, when given, gets the token (0 for
 * one sent without). 0 when the kernel has it -- or already had one: a
 * standard signal pending for the process is one instance however many are
 * sent, so a second goes nowhere -- or -errno when it could not be queued (a
 * full table, the kernel's RLIMIT_SIGPENDING). */
static int rq_queue(const PendSig *p, int hs, int how, u32 *tok_out) {
    if (tok_out) __atomic_store_n(tok_out, 0, __ATOMIC_RELEASE);
    if (p->signo < 32 && how != RQ_ANY) {
        u64 pend = 0;
        if (how == RQ_QUICK) {
#ifdef SYS_rt_sigpending
            if (syscall(SYS_rt_sigpending, &pend, (size_t)8) != 0) pend = 0;
#endif
        } else {
            pend = host_shared_pending();
        }
        if (pend & (1ULL << (hs - 1))) return 0;
    }
    RqSlot *tab = how == RQ_QUICK ? __atomic_load_n(&rq_tab, __ATOMIC_ACQUIRE) : rq_ensure();
    if (!tab) return how == RQ_QUICK ? -EAGAIN : -ENOMEM;
    u32 start = __atomic_fetch_add(&rq_hint, 1, __ATOMIC_RELAXED), idx = 0;
    RqSlot *slot = NULL;
    for (u32 i = 0; i < RQ_SLOTS && !slot; i++) {
        idx = (start + i) & (RQ_SLOTS - 1);
        int free_ = 0;
        if (__atomic_compare_exchange_n(&tab[idx].state, &free_, 1, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            slot = &tab[idx];
    }
    if (!slot) {
        /* A full table. A negative si_code any thread may queue as it is,
         * payload and all (a timer's through its slot, as the timer itself
         * sends it; one the host would not carry whole, through our own
         * inbox); anything else has no way back. */
        if (how == RQ_QUICK || p->code >= 0 || p->code == SI_TKILL) return -EAGAIN;
        s64 cr;
        int poll = p->poll;
        if (p->code != SI_TIMER && !poll &&
            sig_carry_send(rq_pid, 0, -1, hs, p->signo, SIG_CARRY_PLAIN, p->code, p->err, p->pid,
                           (u32)p->uid, (u64)p->value, &cr))
            return (int)cr;
        siginfo_t si;
        memset(&si, 0, sizeof si);
        si.si_signo = hs;
        si.si_errno = p->err;
        si.si_code = p->code;
        if (poll) {   /* SI_SIGIO: the host's own _sigpoll, its long and all */
            si.si_band = (long)((u64)(u32)p->pid | (u64)(u32)p->uid << 32);
            si.si_fd = p->status;
        } else {
            si.si_pid = (pid_t)p->pid;
            si.si_uid = (uid_t)p->uid;
            if (p->code == SI_TIMER) si.si_value.sival_int = p->pid;
            else si.si_value.sival_ptr = (void *)(uintptr_t)p->value;
        }
        return syscall(SYS_rt_sigqueueinfo, rq_pid, hs, &si) != 0 ? -errno : 0;
    }
    u32 nonce, tok;
    do {   /* never 0, and never a value one of the nets reads as its own */
        nonce = ((__atomic_fetch_add(&rq_ctr, 0x9e3779b1u, __ATOMIC_RELAXED) ^ rq_seed)
                 >> RQ_IDX_BITS) & 0xfffffu;
        tok = (nonce << RQ_IDX_BITS) | idx;
    } while (!nonce || tok == PT_KICK_MAGIC || tok == PT_WAKE_MAGIC ||
             tok == DETHREAD_MAGIC || tok == FORKGATE_MAGIC ||
             tok == PT_STOPWAKE_MAGIC ||
             tok == PT_FOREIGN_MAGIC || tok == PT_PEEKSTOP_MAGIC ||
             tok == PT_GETFD_MAGIC ||
             tok >> 16 == SIG_JC_TAG ||   /* a job-control descriptor's shape */
             tok >> 24 == SIG_CARRY_TAG);   /* ...or a carrier token's */
    slot->nonce = nonce;
    slot->p = *p;
    __atomic_store_n(&slot->state, 2, __ATOMIC_RELEASE);
    /* Before it is sent: a thread can take it the moment it is. */
    if (tok_out) __atomic_store_n(tok_out, tok, __ATOMIC_RELEASE);
    int r = rq_send(hs, tok);
    if (r < 0) {
        __atomic_store_n(&slot->state, 0, __ATOMIC_RELEASE);
        if (tok_out) __atomic_store_n(tok_out, 0, __ATOMIC_RELEASE);
    }
    return r;
}

/* Hand one captured signal back to the process. Ordinary context, with the
 * calling thread's host signals blocked (a sibling may be doing the same). */
static int rq_put(const PendSig *p) {
    return rq_queue(p, sig_send_host_nr(p->signo), RQ_SHARED, NULL);
}

/* ...from a signal handler: only once the table has been made (rq_ensure,
 * which whoever expects one makes in ordinary context), and -EAGAIN when it
 * has not, or is full -- the caller then keeps the signal in its ring. */
static int rq_put_quick(const PendSig *p) {
    return rq_queue(p, sig_send_host_nr(p->signo), RQ_QUICK, NULL);
}

/* Wait up to `ms` for futex word `w` to move off `val` (this process's). A
 * 32-bit host's plain SYS_futex takes its timeout as a pair of 32-bit words,
 * which a timespec with a 64-bit tv_sec (-D_TIME_BITS=64) is not. */
static void host_futex_wait(u32 *w, u32 val, int ms) {
#if defined(SYS_futex_time64) && __SIZEOF_LONG__ == 4
    struct { s64 tv_sec, tv_nsec; } ts = { ms / 1000, (s64)(ms % 1000) * 1000000 };
    if (syscall(SYS_futex_time64, w, FUTEX_WAIT_PRIVATE, val, &ts, NULL, 0) < 0 &&
        errno == ENOSYS) {
        struct { s32 tv_sec, tv_nsec; } t32 = { ms / 1000, (ms % 1000) * 1000000 };
        syscall(SYS_futex, w, FUTEX_WAIT_PRIVATE, val, &t32, NULL, 0);
    }
#else
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    syscall(SYS_futex, w, FUTEX_WAIT_PRIVATE, val, &ts, NULL, 0);
#endif
}

/* ---- the emulator's own threads, and fork -------------------------------
 *
 * The emulator runs host threads of its own (the tracer watchdog, the
 * SIGCHLD watcher). Every lock they take is one the atfork triple takes
 * (main.c), so a fork never hands a child a lock one of them held. But a
 * fork is not safe against every host's own bookkeeping of a thread that is
 * starting, ending or at work. qemu-user -- the ARM32 tier's host -- takes a
 * lock of its own (clone_lock) as a thread starts and as one exits, and
 * forks without it: a process that forks as one of its threads is ending
 * hands the child that lock held, and the child's first thread waits for it
 * forever. A helper that ended when it was no longer needed did so just as
 * a process was likely to fork again -- its clone child reaped, and the next
 * one made -- and such a child never got past its first pthread_create
 * (tests/fixtures/helperfork.c; every native host, never).
 *
 * So a helper, once started, never ends: when it is not needed it goes
 * dormant, asleep on a futex until it is wanted again (helper_dormant),
 * and the one who wants it wakes it rather than make another. And a fork's
 * prepare asks each to park -- asleep on a futex, between two pieces of
 * work -- and waits for them to say so (300 ms at most: one that cannot
 * answer is not held up for), a dormant one counting as parked; one just
 * made is parked only once it runs our code, which it reaches with its
 * start done. The parent lets them go; the child has none. A helper sleeps
 * on the request word itself (helper_nap), or is woken from what it sleeps
 * in otherwise. */
static u32 hp_req;       /* a fork is coming: park (a futex) */
static u32 hp_parked;    /* helpers parked (a futex) */
static u32 hp_running;   /* helpers alive */
static s32 cw_tid;       /* the SIGCHLD watcher's tid once made (it never
                          * ends), -1 while it is being made */

void helper_enter(void) { __atomic_add_fetch(&hp_running, 1, __ATOMIC_ACQ_REL); }

void helper_leave(void) {   /* a helper that could not be started */
    __atomic_sub_fetch(&hp_running, 1, __ATOMIC_ACQ_REL);
    syscall(SYS_futex, &hp_parked, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

void helper_park_point(void) {
    if (!__atomic_load_n(&hp_req, __ATOMIC_ACQUIRE)) return;
    __atomic_add_fetch(&hp_parked, 1, __ATOMIC_ACQ_REL);
    syscall(SYS_futex, &hp_parked, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    while (__atomic_load_n(&hp_req, __ATOMIC_ACQUIRE)) host_futex_wait(&hp_req, 1, 100);
    __atomic_sub_fetch(&hp_parked, 1, __ATOMIC_ACQ_REL);
}

void helper_nap(int ms) {
    host_futex_wait(&hp_req, 0, ms);
    helper_park_point();
}

void helper_dormant(u32 *word) {
    __atomic_add_fetch(&hp_parked, 1, __ATOMIC_ACQ_REL);   /* as good as parked */
    syscall(SYS_futex, &hp_parked, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    while (!__atomic_load_n(word, __ATOMIC_ACQUIRE)) host_futex_wait(word, 0, 1000);
    __atomic_sub_fetch(&hp_parked, 1, __ATOMIC_ACQ_REL);
    helper_park_point();   /* woken as a fork asks */
}

/* Call the watcher out of rt_sigtimedwait: a SIGCHLD to the thread itself,
 * which nobody else sends it -- no guest can name it. One that finds it at
 * something else stays in its own pending set until its next wait, where
 * cw_check must not take it for the process's: said once it is sent. */
static void cw_poke(s32 w) {
    syscall(SYS_tgkill, (pid_t)getpid(), (pid_t)w, SIGCHLD);
    __atomic_store_n(&cw_poked, 1, __ATOMIC_SEQ_CST);
}

void sig_helpers_park(void) {
    if (!__atomic_load_n(&hp_running, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&hp_req, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &hp_req, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    s32 w = __atomic_load_n(&cw_tid, __ATOMIC_ACQUIRE);
    if (w > 0) {   /* in rt_sigtimedwait, or on cw_tok */
        cw_poke(w);
        syscall(SYS_futex, &cw_tok, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    }
    for (int i = 0; i < 30; i++) {
        u32 p = __atomic_load_n(&hp_parked, __ATOMIC_ACQUIRE);
        if (p >= __atomic_load_n(&hp_running, __ATOMIC_ACQUIRE)) break;
        host_futex_wait(&hp_parked, p, 10);
    }
}

void sig_helpers_release(void) {
    if (!__atomic_exchange_n(&hp_req, 0, __ATOMIC_ACQ_REL)) return;
    syscall(SYS_futex, &hp_req, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

void sig_helpers_fork_child(void) {
    __atomic_store_n(&hp_req, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&hp_parked, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&hp_running, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cw_tid, 0, __ATOMIC_RELAXED);
}

/* ---- the SIGCHLD watcher ------------------------------------------------
 *
 * sig_chld_notice decides what a host SIGCHLD is to the guest, but only
 * where it is taken, and a guest that blocks SIGCHLD takes none: the host
 * holds it pending. That is right for a SIGCHLD that is the guest's, and wrong
 * for one that is not -- a clone child's death, whose notice is its own
 * signal or nothing (sys_proc.c, "clone children"). It sat in the pending set
 * as SIGCHLD, where sigpending showed it and a sigwait or a signalfd for
 * SIGCHLD took it, while the signal it stood for never came: a parent waiting
 * for a clone child's SIGUSR2 with SIGCHLD blocked waited forever. And a
 * standard signal pending is one instance however many are sent: every
 * SIGCHLD after it -- an ordinary child's death included -- was lost behind
 * one that was never the guest's to have.
 *
 * So while this process has a clone child (clonekids_any: forked and not yet
 * reaped), or a child traced by another process, whose death is held back
 * from us until its tracer has it (ptrace_held_kids; ptracetab.c, "a traced
 * child's death"), one host thread of the emulator's own takes the host's
 * SIGCHLDs
 * that no thread of the guest's does: blocking every signal, it waits for
 * SIGCHLD in rt_sigtimedwait, which the kernel hands one to whenever no thread
 * with it unblocked is there to take it (the forking thread is asked first,
 * complete_signal). What it takes it asks sig_chld_notice about, and hands
 * on through rq_tab: a clone child's own signal to the process, which the
 * kernel then routes or holds pending as it does any signal, and a SIGCHLD
 * that is the guest's -- under its own token in si_uid, see rq_queue -- back
 * to the process's pending set, where sigpending, a sigwait, a signalfd and
 * the next thread to unblock it find it, exactly as the kernel had kept it.
 *
 * While that SIGCHLD is pending it may not take again -- it would only take
 * its own one back -- so it waits for it to be taken (cw_tok, cw_taken), and
 * what the host's SIGCHLDs say meanwhile goes behind it, as the kernel's
 * coalescing has it go: the watcher looks at the clone children itself, every
 * 10 ms, and sends the notice of each one found dead (clonekids_tell_dead).
 * A SIGCHLD of the host's that came between its take and its hand-back takes
 * the hand-back's place in the pending set -- the kernel drops the second of
 * a standard signal -- and whatever takes that one for the guest is told of
 * the hand-back's instead, the first of the two, which is the one a kernel
 * that never let it go would have kept (cw_overtake). One that was not the
 * guest's, or was a clone child's own signal, leaves the hand-back nowhere,
 * and whoever took it sends the hand-back again before going on (cw_resend).
 * It used to be left to the watcher, which finds the process's set empty at
 * its next look, 10 ms later: a traced parent resumed after its child's death
 * took the release of that death from behind which its notice had been
 * dropped, was told nothing, and was past its next execve when the notice
 * came. The watcher's look stays, for one that nobody's take stood for.
 *
 * The thread blocks every signal, takes no emulator lock but thr_lock to join
 * the foreign-task set (it is no guest thread, and shown as none), holds no
 * descriptor but /proc's for a moment, and goes dormant once no such child is
 * left and nothing it handed back is waiting -- giving SIGCHLD back the host
 * disposition the guest's alone makes it -- to be woken when one is made
 * again ("the emulator's own threads, and fork"). Every 100 ms it also
 * releases the held deaths whose tracer is gone (ptrace_held_kids(1)). */
static int host_take_pending(u64 set, siginfo_t *si);
static long host_sigtimedwait(u64 set, siginfo_t *si, s64 ns);
static u64 host_private_pending(void);
static u32 cw_on;    /* the watcher runs: 0 -> 1 by whoever starts it */
static u32 cw_tok;   /* the token of the SIGCHLD it handed back, while that is
                      * waiting to be taken: 0 none; a futex */
static u32 cw_hold;  /* 1 while it holds a SIGCHLD it took -- from the take (or
                      * cw_check's taking it back) until it is handed back or
                      * found none of the guest's; a futex */
static u32 cw_turn;  /* odd while it asks the host for one: it may have taken a
                      * SIGCHLD and not have said so yet (cw_hold); a futex */
static u32 cw_poked; /* its own pending set may hold a call-out (cw_poke) */
static u32 cw_takes; /* how many it has taken from the host (sig_chld_stolen) */

/* A SIGCHLD reached the guest: the one the watcher handed back, or one that
 * took its place and could not be told of it (cw_overtake). Either way the
 * watcher's is pending no longer, or it is a second instance a kernel would
 * never have queued: its slot is given up (a later take of the token finds
 * it stale, sig_chld_notice) and the watcher may take again.
 * Async-signal-safe. */
static void cw_taken(void) {
    u32 tok = __atomic_exchange_n(&cw_tok, 0, __ATOMIC_ACQ_REL);
    if (!tok) return;
    RqSlot *tab = __atomic_load_n(&rq_tab, __ATOMIC_ACQUIRE);
    if (tab) {
        RqSlot *sl = &tab[tok & (RQ_SLOTS - 1)];
        int queued = 2;
        if (sl->nonce == tok >> RQ_IDX_BITS)
            __atomic_compare_exchange_n(&sl->state, &queued, 0, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
    syscall(SYS_futex, &cw_tok, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

/* A SIGCHLD reaches the guest -- `p`, past every question sig_chld_notice
 * asks -- while the watcher holds one it took before: handed back and not yet
 * taken (cw_tok), or still being asked about (cw_hold). The host had that one
 * first: two cannot be pending at once, so this one was sent after the
 * watcher's take. A kernel that never let the first go would have kept it
 * pending, its siginfo and not this one's, and dropped this one as a second
 * instance -- so the guest is told of the first instead, and its hand-back,
 * whenever it comes, finds its slot taken (rq_stale). It is the order a
 * tracer's death has to keep: the deaths it held back from us are released
 * before its own notice is sent (ptrace_tracer_died), and the watcher's sweep
 * can release them as the tracer dies (ptrace_held_kids) and take that
 * release itself while a thread of ours is still at the tracer's own notice
 * -- whose siginfo the guest was given in place of the child's. A take still
 * being asked about is waited for, briefly: the watcher takes no lock while
 * it holds one, so only a stalled host keeps it past the wait, and this one
 * then goes as it is. (One taken in the instant between the watcher's take
 * and its hold goes first all the same.) 1 with *p replaced; otherwise the
 * watcher's turn is given up (cw_taken). Async-signal-safe. */
static int cw_overtake(PendSig *p) {
    if (!__atomic_load_n(&cw_hold, __ATOMIC_SEQ_CST) &&
        !__atomic_load_n(&cw_tok, __ATOMIC_SEQ_CST))
        return 0;
    if (cw_self()) return 0;   /* the watcher's own question about what it took */
    for (int i = 0; i < 40; i++) {
        u32 tok = __atomic_load_n(&cw_tok, __ATOMIC_SEQ_CST);
        if (tok) {
            RqSlot *sl = &rq_tab[tok & (RQ_SLOTS - 1)];
            int queued = 2;
            if (sl->nonce == tok >> RQ_IDX_BITS &&
                __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) == 2) {
                PendSig q = sl->p;
                if (__atomic_compare_exchange_n(&sl->state, &queued, 0, false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    __atomic_compare_exchange_n(&cw_tok, &tok, 0, false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                    syscall(SYS_futex, &cw_tok, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
                    *p = q;
                    return 1;
                }
                continue;
            }
            /* Taken -- the guest was told of it first -- unless cw_check has
             * it back to send again, and holds it meanwhile. */
            if (!__atomic_load_n(&cw_hold, __ATOMIC_SEQ_CST)) break;
        } else if (!__atomic_load_n(&cw_hold, __ATOMIC_SEQ_CST)) {
            return 0;   /* none of the guest's after all */
        }
        host_futex_wait(&cw_hold, 1, 1);
    }
    cw_taken();
    return 0;
}

/* A SIGCHLD was taken from the host that the guest is not told of as one:
 * nothing of the guest's, or a clone child's own signal. The watcher's
 * hand-back may have been sent while that one was pending, and dropped behind
 * it, so it is sent again, under its own token -- at once, for whoever took
 * the other to find next, as the kernel's pending set would have it. No
 * question whether it was dropped: where it was not, this one is, or its slot
 * is claimed by the first of the two and the second finds it stale
 * (rq_stale). One the watcher has not sent yet comes after this take, and
 * nothing is in its way -- but it may come after the caller's next look, too,
 * which does not wait: the watcher's own look (cw_check) has the hand-back
 * back in its hands to send it again, having found the set empty just as the
 * other one was taken, and a signalfd read or a sigtimedwait then found
 * nothing. So what it holds is waited for, briefly, as in cw_overtake.
 * Async-signal-safe. */
static void cw_resend(void) {
    if (cw_self()) return;   /* the watcher's own question: nothing is sent */
    for (int i = 0; i < 40 && __atomic_load_n(&cw_hold, __ATOMIC_SEQ_CST); i++)
        host_futex_wait(&cw_hold, 1, 1);
    u32 tok = __atomic_load_n(&cw_tok, __ATOMIC_SEQ_CST);
    if (!tok) return;
    RqSlot *sl = &rq_tab[tok & (RQ_SLOTS - 1)];
    if (sl->nonce == tok >> RQ_IDX_BITS && __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) == 2)
        rq_send(SIGCHLD, tok);
}

/* Wait for the watcher to be done with the SIGCHLD it holds, if it holds one:
 * handed back, or found none of the guest's. Its work on one is a few system
 * calls, which only a loaded host stretches -- a time slice of every thread
 * in line for its CPU -- so the bound is far past that. Ordinary context. */
static void cw_wait_done(void) {
    for (int i = 0; i < 1000 && __atomic_load_n(&cw_hold, __ATOMIC_SEQ_CST); i++)
        host_futex_wait(&cw_hold, 1, 1);
}

/* The caller asks what is pending -- a sigpending, a poll of a signalfd, a
 * read of one or a sigtimedwait -- or has just unblocked a signal that may be,
 * and the kernel would answer for every signal sent before now. Here the
 * host's SIGCHLDs may not have been judged yet: one still pending in the
 * host's set is not known to be the guest's, one the watcher has in hand is in
 * no set at all, and a clone child's own signal is not sent before its
 * SIGCHLD has been judged. So all of them are waited for: those the host sent
 * before the call are handed back, sent on as what they are, or found nothing.
 *
 * What the host still holds is looked at first, and the watcher asked after
 * it: a SIGCHLD sent before the look is in the set, and then there is another
 * round, or was taken before it, and then the watcher says so. That takes a
 * call-out. The host gives it a SIGCHLD inside its rt_sigtimedwait, and it
 * says so (cw_hold) only once it is back from there, with the return to user
 * mode between, where a loaded host is the likeliest to put another thread in
 * its place: whether it sleeps with nothing or has one in hand cannot be told
 * from here. So while it is in there (cw_turn odd) it is called out and its
 * next step waited for: with nothing in hand it goes back in, and with one it
 * holds it by then. In every round: the SIGCHLD seen pending may have been
 * judged since, and this be a turn that nothing else would end. A turn that
 * has not begun (a watcher woken for a new child, or let go by a fork) is
 * waited for.
 *
 * It ends with a SIGCHLD of the guest's standing (cw_tok): what the host sends
 * behind it goes nowhere, but for the clone children's own signals, sent here
 * rather than at the watcher's next look, 10 ms later. Or with none pending;
 * or with this thread's own alone, which no other thread can take. The bound
 * is far past what a loaded host needs, for one that never answers.
 *
 * It costs the watcher's wake and its answer, a few microseconds, and only a
 * process with a child the host's SIGCHLD misreports ever pays it. Ordinary
 * context. 1 when the watcher is on, and the caller's own look, made before
 * this, may have missed one. */
int sig_chld_sync(void) {
    const u64 chld = 1ULL << (SIGCHLD - 1);
    int ms = 1000;   /* left of the bound */
    for (int round = 0; ms > 0; round++) {
        if (!__atomic_load_n(&cw_on, __ATOMIC_SEQ_CST)) return round != 0;
        u64 pend = 0;
#ifdef SYS_rt_sigpending
        if (syscall(SYS_rt_sigpending, &pend, (size_t)8) != 0) pend = 0;
#endif
        pend &= chld;
        if (pend && round == 1 && (host_private_pending() & chld)) break;
        u32 turn = __atomic_load_n(&cw_turn, __ATOMIC_SEQ_CST);
        s32 w = __atomic_load_n(&cw_tid, __ATOMIC_ACQUIRE);
        if ((turn & 1) && w > 0) {
            cw_poke(w);
            for (; ms > 0 && __atomic_load_n(&cw_turn, __ATOMIC_SEQ_CST) == turn; ms--)
                host_futex_wait(&cw_turn, turn, 1);
        }
        cw_wait_done();
        if (__atomic_load_n(&cw_tok, __ATOMIC_SEQ_CST)) {
            clonekids_tell_dead(0);
            break;
        }
        if (!pend) break;
        if (!(turn & 1)) {
            host_futex_wait(&cw_turn, turn, 1);
            ms--;
        }
    }
    return 1;
}

/* A call came back EINTR and no handler of ours has said why. The host wakes
 * a thread that has SIGCHLD unblocked for one, but whoever asks first has it:
 * the watcher, back in its rt_sigtimedwait at that moment (a fork had parked
 * it, or a thread called it out), takes it before the thread woken is there.
 * The host restarts most calls then by itself, having found nothing to
 * deliver, but not an epoll_wait, nor any other that answers a plain EINTR:
 * the guest had one with no signal, or ahead of the handler the watcher's
 * hand-back was yet to run. With no watcher no kernel ends the call so, and
 * the interruption is ours to undo (syscall_restart_internal): a hand-back
 * that is the guest's finds the call again. `takes` is what sig_chld_takes
 * said as the call began; what the watcher has taken since and not said is
 * waited for. A thread that had SIGCHLD blocked all along was not woken for
 * it, and its EINTR stands: a stop of the host's makes one, too. */
u32 sig_chld_takes(void) { return __atomic_load_n(&cw_takes, __ATOMIC_RELAXED); }
void sig_chld_stolen(u32 takes) {
    if (!g_tls.sc_chld_open && (g_tls.sigmask & (1ULL << (SIGCHLD - 1)))) return;
    if (__atomic_load_n(&cw_takes, __ATOMIC_SEQ_CST) == takes) sig_chld_sync();
    if (__atomic_load_n(&cw_takes, __ATOMIC_SEQ_CST) != takes) g_sig_selfintr = 1;
}

/* A tracee leaves a stop: a SIGCHLD that came while it was parked is the
 * process's since then, and the kernel has it taken before the tracee runs
 * on. One the watcher took is on its way back to the process instead, so it
 * is waited for -- the watcher to be done with it, then this thread's capture
 * to have it, if it is this thread's to take. Nothing to wait for is two
 * loads; a hand-back another thread or a block holds is not waited out. (A
 * thread that blocks SIGCHLD here has it as it unblocks it, by the same wait:
 * sig_sync_host_mask.) */
void sig_chld_settle(void) {
    cw_wait_done();
    for (int i = 0; i < 40; i++) {
        u32 tok = __atomic_load_n(&cw_tok, __ATOMIC_SEQ_CST);
        if (!tok || (g_tls.sigmask & (1ULL << (SIGCHLD - 1)))) return;
        host_futex_wait(&cw_tok, tok, 1);
    }
}

/* Is the calling thread the watcher? Async-signal-safe. */
static int cw_self(void) {
    s32 w = __atomic_load_n(&cw_tid, __ATOMIC_ACQUIRE);
    return w > 0 && (s32)syscall(SYS_gettid) == w;
}

static void cw_unhold(void) {
    __atomic_store_n(&cw_hold, 0, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &cw_hold, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

static int cw_due(void) { return clonekids_any() || ptrace_held_kids(1); }

/* One signal for the guest, as the watcher hands it on: a SIGCHLD with its
 * token in cw_tok from before it is sent (rq_queue). */
static void cw_deliver(PendSig *p) {
    if (p->signo != SIGCHLD) {
        rq_put(p);
        return;
    }
    rq_queue(p, SIGCHLD, RQ_ANY, &cw_tok);
}

/* The hand-back is still waiting to be taken -- or was taken (by a thread
 * quicker than cw_tok, even), or, its slot unclaimed and the process's
 * pending set without a SIGCHLD, was dropped as it was sent behind one of
 * the host's, whose taker has not sent it again (cw_resend) or never came --
 * a disposition set to ignore empties the set: sent again. */
static void cw_check(void) {
    u32 tok = __atomic_load_n(&cw_tok, __ATOMIC_ACQUIRE);
    if (!tok) return;
    RqSlot *sl = &rq_tab[tok & (RQ_SLOTS - 1)];
    int queued = 2;
    /* The watcher's own pending set is the process's: nothing else is ever
     * sent to the thread itself... */
    u64 pend = 0;
#ifdef SYS_rt_sigpending
    if (syscall(SYS_rt_sigpending, &pend, (size_t)8) != 0)
#endif
        pend = 1ULL << (SIGCHLD - 1);   /* cannot tell: taken for still waiting */
    /* ...but for a call-out it has not come to yet (cw_poke). */
    if ((pend & (1ULL << (SIGCHLD - 1))) && __atomic_load_n(&cw_poked, __ATOMIC_SEQ_CST)) {
        if (host_private_pending() & (1ULL << (SIGCHLD - 1))) pend = host_shared_pending();
        else __atomic_store_n(&cw_poked, 0, __ATOMIC_SEQ_CST);
    }
    /* Held from before it may be ours again until it is sent again: a thread
     * of the guest's that takes a SIGCHLD meanwhile waits to be told of it
     * (cw_overtake). */
    __atomic_store_n(&cw_hold, 1, __ATOMIC_SEQ_CST);
    if (sl->nonce != tok >> RQ_IDX_BITS ||
        __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != 2 ||
        (!(pend & (1ULL << (SIGCHLD - 1))) &&
         !__atomic_compare_exchange_n(&sl->state, &queued, 1, false,
                                      __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))) {
        __atomic_compare_exchange_n(&cw_tok, &tok, 0, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        cw_unhold();
        return;   /* taken */
    }
    if (__atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) == 2) {   /* waiting */
        cw_unhold();
        return;
    }
    PendSig p = sl->p;   /* ours again (state 1): lost as it was sent */
    __atomic_store_n(&sl->state, 0, __ATOMIC_RELEASE);
    if (__atomic_compare_exchange_n(&cw_tok, &tok, 0, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        cw_deliver(&p);
    /* ...or a SIGCHLD reached the guest meanwhile, past the wait: this one
     * went with it. */
    cw_unhold();
}

/* The watcher asks the host for a SIGCHLD: `ns` of waiting for one, or 0 for
 * what is pending now. 1 when it has one, held (cw_hold) before the turn ends
 * (cw_turn), so that whoever sees the turn over sees the hold; 0 for none, and
 * for a call-out (cw_poke), a fork's to park or a thread's that asks what is
 * in hand (sig_chld_sync). */
static int cw_fetch(siginfo_t *si, s64 ns) {
    memset(si, 0, sizeof *si);
    __atomic_add_fetch(&cw_turn, 1, __ATOMIC_SEQ_CST);
    int got = host_sigtimedwait(1ULL << (SIGCHLD - 1), si, ns) == SIGCHLD &&
              !(si->si_code == SI_TKILL && si->si_pid == getpid());
    if (got) {
        __atomic_store_n(&cw_hold, 1, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&cw_takes, 1, __ATOMIC_SEQ_CST);
    }
    __atomic_add_fetch(&cw_turn, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &cw_turn, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    return got;
}

/* A SIGCHLD the watcher took from the host (cw_fetch): asked about, and
 * handed on. */
static void cw_take(const siginfo_t *si) {
    PendSig p;
    /* A child killed as it was born, maybe, whom the fork's own thread is
     * about to enter (sys_proc.c, "clone children"): the fork has let us go
     * already. One still to be made (hp_req) is not it. */
    if (si->si_code > 0)
        for (int i = 0; i < 1000 && clonekid_unknown((s32)si->si_pid) &&
                        !__atomic_load_n(&hp_req, __ATOMIC_ACQUIRE); i++) {
            struct timespec ts = { 0, i < 50 ? 20000 : 1000000 };
            nanosleep(&ts, NULL);
        }
    pendsig_from_host(&p, SIGCHLD, si);
    if (sig_chld_notice(&p, si)) cw_deliver(&p);
    cw_unhold();
}

static void *sig_chld_watcher(void *arg) {
    (void)arg;
    s32 self = (s32)syscall(SYS_gettid);
    proc_foreign_add(self);
    __atomic_store_n(&cw_tid, self, __ATOMIC_RELEASE);
    for (;;) {
        helper_park_point();   /* a fork is coming: asleep for it */
        u32 tok = __atomic_load_n(&cw_tok, __ATOMIC_ACQUIRE);
        if (tok) {
            host_futex_wait(&cw_tok, tok, 10);
            clonekids_tell_dead(0);
            cw_check();
            continue;
        }
        if (!cw_due()) {
            /* What the host still holds is looked at first: nothing may be
             * left pending behind us that is not the guest's. */
            siginfo_t si;
            if (cw_fetch(&si, 0)) {
                cw_take(&si);
                continue;
            }
            if (si.si_signo == SIGCHLD) continue;   /* a call-out: the rest */
            __atomic_store_n(&cw_on, 0, __ATOMIC_SEQ_CST);
            /* A clone child forked meanwhile, and its forker saw us still
             * on (sig_chld_watch): carry on. */
            u32 z = 0;
            if (cw_due() && __atomic_compare_exchange_n(&cw_on, &z, 1, false,
                                                        __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
                continue;
            /* No child about that the host's notices misreport: SIGCHLD back
             * to what the guest's disposition alone makes it (sig_chld_host),
             * and asleep until wanted again. */
            sig_host_update(&g_machine, SIGCHLD);
            helper_dormant(&cw_on);
            continue;
        }
        siginfo_t si;
        if (cw_fetch(&si, 100 * 1000000LL)) cw_take(&si);
    }
    return NULL;
}

void sig_chld_watch(void) {
    if (!rq_ensure()) return;   /* nothing to hand back with: as before */
    u32 z = 0;
    if (!__atomic_compare_exchange_n(&cw_on, &z, 1, false,
                                     __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
        return;
    chld_accounted();   /* the dead so far: every SIGCHLD was the guest's */
    if (__atomic_load_n(&cw_tid, __ATOMIC_ACQUIRE) > 0) {   /* dormant: woken */
        syscall(SYS_futex, &cw_on, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        return;
    }
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    /* Created with every signal blocked, which it keeps -- it takes SIGCHLD
     * only by asking for it, and no other signal is ever its to take -- but
     * the host libc's own (sig_helper_mask). */
    u64 all = sig_helper_mask(), prev = 0;
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, &all, &prev, (size_t)8);
    pthread_t th;
    helper_enter();
    __atomic_store_n(&cw_tid, -1, __ATOMIC_RELEASE);   /* being made */
    if (pthread_create(&th, &a, sig_chld_watcher, NULL) != 0) {
        helper_leave();
        __atomic_store_n(&cw_tid, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&cw_on, 0, __ATOMIC_SEQ_CST);
        static char warned;
        if (emu_notice_on() && !__atomic_test_and_set(&warned, __ATOMIC_RELAXED))
            emu_noticef("arm64emu: no thread to watch SIGCHLD with: a clone "
                        "child's death goes unreported while the guest blocks "
                        "SIGCHLD\n");
    }
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &prev, NULL, (size_t)8);
    pthread_attr_destroy(&a);
}

/* A clone child's notice, from whoever learned of the death outside a host
 * SIGCHLD -- the watcher's look, a wait that reaped the child first. */
int sig_send_clone_notice(int es, int code, int status, s32 pid, u64 times, int quick) {
    PendSig p;
    memset(&p, 0, sizeof p);
    p.signo = es;
    p.code = code;
    p.pid = (int)pid;
    p.uid = (int)sig_ruid_of(pid);
    p.status = status;
    p.utime = (s64)(times >> 32);
    p.stime = (s64)(u32)times;
    if (quick) return rq_put_quick(&p);
    u64 prev = host_block_all();
    int r = rq_put(&p);
    host_set_mask(prev);
    return r;
}

/* One pending already is looked for in every set, for this one goes nowhere
 * behind it: the guest's, and that is as it should be, or one still to be
 * judged, which is waited for. A parent that ignores SIGCHLD is sent none, and
 * one that leaves it at its default, unblocked, has it discarded as it is
 * sent. */
void sig_send_chld_late(int code, int status, s32 pid, u64 times) {
    const u64 chld = 1ULL << (SIGCHLD - 1);
    u64 h = *(volatile u64 *)&g_machine.sigact[SIGCHLD].handler;
    if (h == GSIG_IGN || (h == GSIG_DFL && !(g_tls.sigmask & chld))) return;
    for (int i = 0; i < 8; i++) {
        if (__atomic_load_n(&cw_tok, __ATOMIC_SEQ_CST)) return;
        if (!(host_shared_pending() & chld)) break;
        sig_chld_sync();
    }
    sig_send_clone_notice(SIGCHLD, code, status, pid, times, 0);
}

u64 sig_cld_times_tv(const struct timeval *ut, const struct timeval *st) {
    return (u64)tv_ticks(ut) << 32 | tv_ticks(st);
}

/* A mark's code as a signalfd on a host that keeps sixteen bits of it hands it
 * back (sig_probe_sfd16): the low half of -(bias + k), k from 1 up to
 * SIG_THR_SPAN, as a short -- 0x10000 - (bias & 0xffff) - k, positive -- and
 * the full code again, or 0 for a value no mark of `bias` leaves. */
static s32 sfd_code_whole(s32 cut, u32 bias) {
    s32 k = (s32)(0x10000u - (bias & 0xffffu)) - cut;
    return k >= 1 && k <= SIG_THR_SPAN ? -(s32)(bias + (u32)k) : 0;
}

/* The first thing a signalfd record read from the host has done to it: on a
 * host whose signalfd cuts ssi_code to sixteen bits, a code a thread mark or
 * an origin mark left is made whole, so the rest of the translation reads it
 * as the mark it is. The values it takes back -- 129 to 255, 385 to 511 --
 * are none a kernel sends; a guest that queues one of them to itself, with
 * a code of its own choosing, reads it back as a mark's there, the one code a
 * guest could tell. */
void sig_sfd_code(GSignalfdSiginfo *r) {
    if (!g_sig_sfd16) return;
    s32 c = r->ssi_code;
    if (g_sig_sfd16 == 2) c = (s32)(s16)c;   /* ARM64EMU_SIGNALFD_FORCE_CODE16 */
    s32 w = sfd_code_whole(c, SIG_THR_BIAS);
    if (!w) w = sfd_code_whole(c, SIG_ORG_BIAS);
    r->ssi_code = w ? w : c;
}

/* A signalfd record of a handed-back signal, or of one whose siginfo came
 * through our inbox (sig_carry_send), as the signal it stands for:
 * the fields signalfd_copyinfo fills for that kind of siginfo. Called with
 * the record's host signal number still in ssi_signo. 1 = rewritten. */
int sig_sfd_requeued(GSignalfdSiginfo *r) {
    if (r->ssi_code != SI_QUEUE) return 0;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_code = SI_QUEUE;
    si.si_pid = (pid_t)r->ssi_pid;
    si.si_uid = (uid_t)r->ssi_uid;   /* a SIGCHLD's token (rq_queue) */
    si.si_value.sival_ptr = (void *)(uintptr_t)r->ssi_ptr;
    PendSig p;
    if (!rq_claim((int)r->ssi_signo, &si, &p) &&
        !sig_carry_claim((int)r->ssi_signo, &si, 0, &p))   /* our inbox's */
        return 0;
    if (p.signo == SIGCHLD) chld_accounted();
    GSignalfdSiginfo n;
    memset(&n, 0, sizeof n);
    n.ssi_signo = (u32)p.signo;
    n.ssi_errno = p.err;
    n.ssi_code = p.code;
    if (p.poll) {
        n.ssi_band = (u32)p.pid;   /* the band's low half: ssi_band is 32-bit */
        n.ssi_fd = p.status;
    } else if (p.code > 0 && p.signo == SIGCHLD) {
        n.ssi_pid = (u32)p.pid;
        n.ssi_uid = (u32)p.uid;
        n.ssi_status = p.status;
        n.ssi_utime = (u64)p.utime;
        n.ssi_stime = (u64)p.stime;
    } else if (p.code > 0 && !is_sync_sig(p.signo) && sig_poll_layout(p.signo, p.code)) {
        /* A clone child's notice by a signal of its own: its siginfo is a
         * child's, but signalfd_copyinfo lays the record out by the signal
         * and the code, and for any signal but SIGCHLD a code of 1..6 is
         * _sigpoll's -- the band over the pid and uid (the low half, ssi_band
         * being 32 bits), the fd over the status. */
        n.ssi_band = (u32)p.pid;
        n.ssi_fd = p.status;
    } else if (p.code > 0 && is_sync_sig(p.signo)) {
        n.ssi_addr = p.addr;
    } else if (p.code == SI_TIMER) {
        n.ssi_tid = (u32)p.pid;      /* the guest timer id */
        n.ssi_int = (s32)p.value;
        n.ssi_ptr = (u64)p.value;
    } else {
        n.ssi_pid = (u32)p.pid;
        n.ssi_uid = (u32)p.uid;
        n.ssi_int = (s32)p.value;
        n.ssi_ptr = (u64)p.value;
    }
    *r = n;
    return 1;
}

int sig_sfd_chld(GSignalfdSiginfo *r) {
    if (r->ssi_signo != SIGCHLD) return 1;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = SIGCHLD;
    si.si_code = r->ssi_code;
    si.si_pid = (pid_t)r->ssi_pid;
    si.si_uid = (uid_t)r->ssi_uid;
    PendSig p;
    int k;
    if (r->ssi_code <= 0 && !(r->ssi_code == SI_QUEUE && r->ssi_uid == PT_RELEASE_MAGIC)) {
        /* An SI_QUEUE of our own that sig_sfd_requeued did not claim: the
         * watcher's hand-back, given up (sig_chld_verdict). */
        if (rq_stale(&si)) {
            k = chld_judged(&p, 0);
            if (!k) return 0;
        } else {
            /* One somebody sent, the guest's as it is -- unless the watcher
             * holds an earlier one, which it coalesces into (cw_overtake). */
            chld_accounted();
            if (!cw_overtake(&p)) return 1;
            k = 2;
        }
    } else {
        /* A child's notice, or a traced child's death released to us, which
         * is that death's record. */
        si.si_status = r->ssi_status;
        si.si_utime = (clock_t)r->ssi_utime;
        si.si_stime = (clock_t)r->ssi_stime;
        pendsig_from_host(&p, SIGCHLD, &si);
        k = sig_chld_notice(&p, &si);
        if (!k) return 0;
    }
    if (p.signo != SIGCHLD) {
        u64 prev = host_block_all();
        rq_put(&p);
        host_set_mask(prev);
        return 0;
    }
    if (r->ssi_code == SI_QUEUE || k == 2) {   /* ...or another one's (sig_chld_notice) */
        GSignalfdSiginfo n;
        memset(&n, 0, sizeof n);
        n.ssi_signo = SIGCHLD;
        n.ssi_code = p.code;
        n.ssi_pid = (u32)p.pid;
        n.ssi_uid = (u32)p.uid;
        n.ssi_status = p.status;
        n.ssi_utime = (u64)p.utime;
        n.ssi_stime = (u64)p.stime;
        *r = n;
    }
    return 1;
}

/* retarget_shared_pending, for what this thread's ring holds. While the
 * thread lives (exiting == 0): what it now blocks, unless thread-directed or
 * a number the host mask cannot hold -- called right after the host mask
 * took the new block set, so nothing that is handed back can land here again
 * before the thread unblocks it -- and only when the process has another
 * thread to take it: alone, the thread keeps it pending where it is, in the
 * order it came, which is all a kernel's shared queue would do with it. When
 * it exits (exiting == 1, everything blocked, the gate forgotten): all of it,
 * the thread-directed entries dropped as the kernel drops a dead thread's own
 * queue. An entry the kernel would not take back stays for a live thread and
 * is dropped by an exiting one, which is what became of every one of them
 * before.
 *
 * The ring holds the OLDEST of what was sent: the host dequeued them into it,
 * and anything of the same number the host still holds for the process came
 * later. Queued back as they are, they would go behind it -- a real-time
 * signal's instances out of the order they were sent in, a standard signal's
 * later siginfo kept where a kernel keeps the first. So what the host holds of
 * each number handed back is taken out first and queued again behind the
 * ring's (a standard signal's dropped: it coalesces into the ring's) -- unless
 * the thread has one of its own pending too, which the host would hand out
 * first and which is not the process's to move. */
static void sig_retarget(int exiting) {
    if (!sigq || sigq_tail == sigq_head) return;
    if (!exiting && __atomic_load_n(&g_machine.as.nthreads, __ATOMIC_ACQUIRE) <= 1)
        return;
    u64 prev = host_block_all();   /* the ring's producer */
    u64 go = 0;
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t)) {
        u64 bit = 1ULL << (sigq[t].signo - 1);
        if (sigq[t].thr) continue;
        if (!exiting && (!(g_tls.sigmask & bit) || !sig_set_to_host(bit))) continue;
        go |= bit;
    }
    u64 shd = go ? host_shared_pending() : 0, priv = go ? host_private_pending() : 0;
    for (int sig = 1; sig <= 64 && go; sig++) {
        u64 bit = 1ULL << (sig - 1);
        if (!(go & bit)) continue;
        go &= ~bit;
        int hs = sig_send_host_nr(sig);
        u64 hbit = 1ULL << (hs - 1);
        PendSig *after = NULL;
        int nafter = 0, cap = 0;
        if ((shd & hbit) && !(priv & hbit)) {
            siginfo_t si;
            while (host_take_pending(hbit, &si) > 0) {
                if (sig == SIGCHLD) {
                    /* ...unless the host's SIGCHLD was no guest's to coalesce
                     * (sig_chld_notice): a clone child's own signal goes on
                     * as that. */
                    PendSig q;
                    pendsig_from_host(&q, hs, &si);
                    if (sig_chld_notice(&q, &si) && q.signo != SIGCHLD) rq_put(&q);
                    continue;
                }
                if (sig < 32) continue;   /* coalesced into the ring's */
                if (nafter == cap) {
                    int nc = cap ? cap * 2 : 16;
                    PendSig *na = realloc(after, (size_t)nc * sizeof *na);
                    if (!na) break;   /* the rest stay where they are */
                    after = na;
                    cap = nc;
                }
                pendsig_from_host(&after[nafter++], hs, &si);
            }
        }
        for (int t = sigq_tail; t != sigq_head; t = sigq_next(t)) {
            if (sigq[t].signo != sig || sigq[t].thr) continue;
            PendSig p = sigq[t];
            if (rq_put(&p) < 0 && !exiting) continue;
            sigq_take(t);   /* moves the older entries up: t is next to visit */
        }
        for (int i = 0; i < nafter; i++) rq_put(&after[i]);
        free(after);
    }
    if (exiting)   /* what is left was the thread's own */
        while (sigq_tail != sigq_head) sigq_take(sigq_tail);
    host_set_mask(prev);
}

void sig_thread_exit(void) {
    (void)host_block_all();
    /* What the gate holds back is still in the kernel's queue, which is
     * where the kernel would keep it: another thread's, or gone with this
     * one. Opening it now would only pull it in here to be dropped. */
    sig_gate_forget();
    sig_retarget(1);
}

/* fork(2): the child's pending set is empty, and so is what it handed back. */
static void rq_fork_child(void) {
    free(rq_tab);
    rq_tab = NULL;
    rq_pid = 0;
}

/* ---- the guest's blocked set IS the host thread's ---------------------------
 *
 * A signal the guest has blocked is not deliverable, and a kernel acts on
 * that in three ways that the capture ring cannot: the syscall the thread is
 * in is not interrupted (a read completes where it was returning EINTR here,
 * with no handler to show for it); a process-directed signal is routed to a
 * thread that has it UNBLOCKED (complete_signal picks by mask -- here the
 * host chose among threads whose host masks were all open, so the signal
 * landed in the ring of a thread whose guest mask blocked it and sat there,
 * while the sibling in sigwait() for it never heard: "one thread sigwaits,
 * the rest block", the JVM's and every signal-handling thread's design,
 * could not work); and the blocked signal waits in the KERNEL's pending set,
 * where sigpending, sigtimedwait and a signalfd find it.
 *
 * So the guest's mask is the host thread's mask, kept in step at every place
 * the guest's changes: rt_sigprocmask, the temporary masks of rt_sigsuspend
 * and the pwait trio, a handler's entry (sa_mask and the signal itself) and
 * its sigreturn, thread start, the de_thread hand-over. The kernel then
 * holds, routes and reports as it does for any process, and the ring is left
 * with what is deliverable NOW. A few host numbers are held out of the
 * mirror, because blocking them on the host would be fatal rather than
 * faithful: the synchronous fault numbers (a blocked host fault is a forced
 * kill; a guest that blocks SIGSEGV still has a sent one queued for it by the
 * sync net, and the ring holds it until the unblock, as before), SIGSYS (a
 * seccomp trap arriving blocked kills the process), the control-channel kick,
 * and host 32/33, the host libc's own. Guest 32/33 block the carriers that
 * stand in for them, whether armed yet or not, and the carriers' host numbers
 * stand for nothing else in a mask (sig_set_to_host has the race that
 * decides it). The gate (sigq_gate) may add bits of its own on top and takes
 * them away again itself.
 *
 * Every acquisition goes out as one SIG_SETMASK of the kernel's 64-bit set,
 * by the raw syscall: a libc sigset_t may be narrower (Bionic's 32-bit one),
 * and the RT signals are exactly what has to be expressible. */
static u64 sig_host_blockmask(void) { return sig_set_to_host(g_tls.sigmask); }

static void host_set_mask(u64 mask) {
#ifdef SYS_rt_sigprocmask
    u64 k = mask;
    if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, &k, (void *)0, (size_t)8) == 0)
        return;
#endif
    sigset_t s;
    sigemptyset(&s);
    for (int i = 1; i <= 64; i++)
        if (mask & (1ULL << (i - 1))) sigaddset(&s, i);
    pthread_sigmask(SIG_SETMASK, &s, NULL);
}

void sig_sync_host_mask(struct Machine *m) {
    (void)m;
    host_set_mask(sig_host_wait_mask(g_tls.sigmask));
    sig_retarget(0);   /* what the thread now blocks, back to the process */
    /* ...and what it unblocks it has before it goes on, as the kernel
     * delivers a pending signal before the call that unblocked it returns:
     * the host did, but for a SIGCHLD the watcher has just taken, or a clone
     * child's own signal, whose SIGCHLD nobody has judged yet
     * (sig_chld_sync). Sent by then, and taken on the way out of a system
     * call. */
    u64 was = g_tls.host_blocked;
    g_tls.host_blocked = g_tls.sigmask;
    if ((was & (1ULL << (SIGCHLD - 1))) && (was & ~g_tls.sigmask) && sig_chld_sync())
        syscall(SYS_getpid);
}

/* rt_sigsuspend's sleep: the host's, under the mask the guest asked for
 * (already mirrored), so nothing can slip between the swap and the sleep.
 * Returns once a handler of ours has run. */
void sig_host_suspend(void) {
    u64 k = sig_host_wait_mask(g_tls.sigmask);
#ifdef SYS_rt_sigsuspend
    syscall(SYS_rt_sigsuspend, &k, (size_t)8);
#else
    sigset_t s;
    sigemptyset(&s);
    for (int i = 1; i <= 64; i++)
        if (k & (1ULL << (i - 1))) sigaddset(&s, i);
    sigsuspend(&s);
#endif
}

/* The host's own mask at startup, as the guest's initial one: execve keeps
 * the caller's blocked set, so a guest launched from a shell that blocks
 * SIGINT starts with it blocked -- and so that the two are in step from the
 * first instruction. */
void sig_inherit_host_mask(struct Machine *m) {
    u64 k = 0;
#ifdef SYS_rt_sigprocmask
    if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, (void *)0, &k, (size_t)8) != 0) k = 0;
#else
    sigset_t s;
    if (sigprocmask(SIG_BLOCK, NULL, &s) == 0)
        for (int i = 1; i <= 64; i++) if (sigismember(&s, i)) k |= 1ULL << (i - 1);
#endif
    k &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) | (1ULL << 31) | (1ULL << 32));
    k &= ~((1ULL << (g_sig_kicksig - 1)) | (1ULL << (SIG_REMAP32_HOST - 1)) |
           (1ULL << (SIG_REMAP33_HOST - 1)));   /* the host's numbers, not the guest's */
    guest_sigmask_set(k);
    sig_sync_host_mask(m);
}

/* ---- the disposition lock ------------------------------------------------
 *
 * m->sigact[] is shared by every thread of the process, and a disposition is
 * four words that have to move as one: rt_sigaction used to write handler,
 * flags, restorer and mask straight into the shared array while a sibling was
 * reading the same entry to deliver a signal, so the sibling could run a new
 * handler under the old mask -- or, on a 32-bit host, jump to a handler address
 * assembled out of both halves of neither. This is the kernel's
 * sighand->siglock: do_sigaction takes it to swap the entry, and get_signal
 * takes it to read one.
 *
 * Rank EMU_LK_SIGACT sits under sfd_lock (a leftover of the signalfd table
 * once re-mirroring dispositions under it; the order is kept) and above
 * as_lock, which every guest-memory touch takes -- so the critical sections
 * here stay short and no reader holds it across a copy_to_guest. */
static pthread_mutex_t sigact_lock = PTHREAD_MUTEX_INITIALIZER;

/* Raw pthread calls on purpose: chroot_main()'s atfork handlers call these from inside
 * fork(), where the per-thread held-lock mask must not move (mem.c has the
 * story). */
void sigact_locks_take(void)   { pthread_mutex_lock(&sigact_lock); }
void sigact_locks_drop(void)   { pthread_mutex_unlock(&sigact_lock); }
void sigact_locks_reinit(void) { pthread_mutex_init(&sigact_lock, NULL); }

/* Does the guest have its children reaped at their death -- SIGCHLD ignored,
 * or SA_NOCLDWAIT set (do_notify_parent's autoreap)? */
int sig_chld_reaps(struct Machine *m) {
    /* Plain loads, read from a signal handler too: on a 32-bit host an 8-byte
     * atomic of a 4-aligned member may be libatomic's locked one, and a torn
     * word can only miss a disposition changing as it is read, which the
     * kernel's own send races the same way. */
    u64 h = *(volatile u64 *)&m->sigact[SIGCHLD].handler;
    u64 f = *(volatile u64 *)&m->sigact[SIGCHLD].flags;
    return h == GSIG_IGN || (f & G_SA_NOCLDWAIT);
}

/* ...and is the emulator doing that reaping itself, the host being barred
 * from it by a clone child (sig_chld_host), or not doing it at all
 * (sig_probe_host)? Async-signal-safe. */
int sig_chld_reap_emulated(void) {
    return clonekids_any() || ptrace_held_kids(0) || !g_sig_nocld_ok;
}

static int sig_chld_emulating(void) {
    return sig_chld_reaps(&g_machine) && sig_chld_reap_emulated();
}

/* The kernel's sig_kernel_ignore: ignored where their disposition is the
 * default. */
static int sig_default_ignores(int sig) {
    return sig == SIGCHLD || sig == SIGCONT || sig == SIGURG || sig == SIGWINCH;
}

/* A host disposition that ignores a signal costs the process what it has
 * pending of it, in every thread (do_sigaction): what a kernel does of the
 * guest's own rt_sigaction, and of nothing else. The emulator looks at the
 * host's again for reasons of its own as well -- the last clone child is gone,
 * a tracer came or went, an execve or SA_RESETHAND dropped the handler, which a
 * kernel does without a look at what is pending -- and a signal the guest
 * blocks was lost each time: an ordinary child's SIGCHLD to a sigtimedwait as
 * its parent's last clone child was reaped, anything ignored by default to the
 * image an execve started or to a tracee its tracer left
 * (tests/arm64emu/chroot/fixtures/pendkeep.c). So for a reason of its own
 * (`own` 0) the host is told to ignore a signal only where none can be waiting:
 * by the process's one thread, which has it unblocked. Anywhere else the
 * capture stays, or is installed, with the flags wanted: a signal the guest
 * ignores is dropped where it would be delivered, having interrupted nothing
 * (sig_deliver_pending, sig_taken_quietly), as it is while a clone child or a
 * tracer is about. An execve looks at those again (sig_kept).
 *
 * Not a SIGCHLD the guest has set to be ignored: a child's death sends such a
 * parent none, and the capture would have one pending where it is blocked. What
 * is pending is taken instead, and one that is the guest's -- somebody sent it
 * -- queued again behind the change, which a kernel does of an ignored signal
 * that is blocked (sig_chld_ignore). While the SIGCHLD watcher runs it takes
 * each notice and drops it, and this is done as it goes dormant. */
static u64 sig_kept;   /* captured for this alone; under sigact_lock */
static int sig_may_wait(struct Machine *m, int sig) {
    u64 bit = 1ULL << (sig - 1);
    return !(g_tls.tid && !(g_tls.sigmask & bit) &&
             __atomic_load_n(&m->as.nthreads, __ATOMIC_ACQUIRE) <= 1);
}
static void sig_chld_ignore(const struct sigaction *sa) {
    siginfo_t si;
    PendSig p, sent;
    int have = 0;
    u64 prev = host_block_all();
    int watcher = cw_self();
    while (host_take_pending(1ULL << (SIGCHLD - 1), &si) == SIGCHLD) {
        if (watcher && si.si_code == SI_TKILL) continue;   /* a call-out of its
                                                            * own (cw_poke) */
        pendsig_from_host(&p, SIGCHLD, &si);
        if (!sig_chld_notice(&p, &si)) continue;
        if (p.signo != SIGCHLD) rq_put(&p);   /* a clone child's own signal */
        else if (!have++) sent = p;
    }
    sigaction(SIGCHLD, sa, NULL);
    if (have) rq_put(&sent);
    host_set_mask(prev);
}
static void sig_host_set(struct Machine *m, int sig, struct sigaction *sa, int own) {
    int ign = !(sa->sa_flags & SA_SIGINFO) &&
              (sa->sa_handler == SIG_IGN ||
               (sa->sa_handler == SIG_DFL && sig_default_ignores(sig)));
    sig_kept &= ~(1ULL << (sig - 1));
    if (ign && !own) {
        struct sigaction old;
        if (sigaction(sig, NULL, &old) == 0 && !(old.sa_flags & SA_SIGINFO) &&
            old.sa_handler == sa->sa_handler &&
            !((old.sa_flags ^ sa->sa_flags) & (SA_NOCLDSTOP | SA_NOCLDWAIT)))
            return;   /* as it is: setting it again would discard, too */
        if (sig_may_wait(m, sig)) {
            if (sig == SIGCHLD && sa->sa_handler == SIG_IGN && !sig_chld_watched()) {
                sig_chld_ignore(sa);
                return;
            }
            sa->sa_sigaction = host_catcher;
            sa->sa_flags |= SA_SIGINFO;           /* deliberately no SA_RESTART */
            sigfillset(&sa->sa_mask);
            sig_kept |= 1ULL << (sig - 1);
        }
    }
    sigaction(sig, sa, NULL);
}

/* ...and the other half: the guest's own rt_sigaction is about to have `sig`
 * ignored, and the host is not told, or not in time -- the signal is caught
 * for a tracer or a clone child's death, or waits in the ring, or with the
 * SIGCHLD watcher, which sends again what the host discarded (cw_check). What
 * is pending is taken, then, and dropped: the process's and this thread's. (A
 * sibling's own, sent to it by number, stays until it unblocks it, and is
 * dropped there.) A SIGCHLD is judged as any taker's is: a clone child's own
 * signal goes on. */
static void sig_discard_pending(int sig) {
    u64 bit = 1ULL << (sig - 1);
    int watched = sig == SIGCHLD && (sig_chld_watched() || sig_chld_reap_emulated());
    if (!watched && !ptrace_traced() && !sigq_pend(sig)) return;
    if (watched && (g_tls.sigmask & bit)) sig_chld_sync();   /* what it has in hand */
    u64 prev = host_block_all();   /* the ring's producer */
    if (g_tls.sigmask & bit)
        for (int t = sigq_tail; t != sigq_head; t = sigq_next(t))
            if (sigq[t].signo == sig) sigq_take(t);   /* older ones move up: t
                                                       * is next to visit */
    u64 hset = watched || ptrace_traced() ? sig_set_to_host(bit) : 0;
    siginfo_t si;
    int hs;
    while (hset && (hs = host_take_pending(hset, &si)) > 0) {
        if (hs == SIGCONT && si.si_code == SI_QUEUE &&
            (si.si_value.sival_int == PT_STOPWAKE_MAGIC ||
             si.si_value.sival_int == PT_FOREIGN_MAGIC)) {
            host_catcher(hs, &si, NULL);   /* the emulator's, none of the guest's */
            continue;
        }
        PendSig p;
        if (hs == SIGCHLD) {
            pendsig_from_host(&p, hs, &si);
            if (sig_chld_notice(&p, &si) && p.signo != SIGCHLD) rq_put(&p);
        } else if (!rq_claim(hs, &si, &p)) {   /* what it holds of ours, given
                                                * up -- and no more: a SIGCONT
                                                * is not sent now (jc_stamp) */
            sig_carry_claim(hs, &si, -1, &p);
        }
    }
    host_set_mask(prev);
}

/* SIGCHLD's host disposition. The kernel acts on the parent's as it sends:
 * do_notify_parent_cldstop sends no stop or continue notice to a parent that
 * ignores SIGCHLD or set SA_NOCLDSTOP, and do_notify_parent reaps a child at
 * its death, never to be waited for, when the parent ignores SIGCHLD or set
 * SA_NOCLDWAIT (sending an ignoring one nothing). So the host gets the
 * guest's SIG_IGN or SIG_DFL with both flags, and does the same -- or, where
 * the emulator has to see the notices (a handler; a clone child's death to
 * turn into its own signal, clonekids_signalling; a tracer to report a sent
 * SIGCHLD to, sig_host_update_locked; one that may be pending, sig_host_set),
 * the capture handler with both flags. Only the reaping cannot always go to the
 * host: the kernel reaps a child whose death signal is SIGCHLD and never a
 * clone child, while to the host every child is the former. With a clone child
 * about (clonekids_any), a guest that has its children reaped has SIGCHLD
 * caught instead, and the capture reaps the ordinary ones (host_catcher) -- a
 * wait that gets to one first passes it by (sys_proc.c, chld_autoreaped). The
 * flags used to be dropped altogether: an SA_NOCLDWAIT parent's children stayed
 * to be waited for, and an SA_NOCLDSTOP one's handler ran for every stop and
 * continue. */
static void sig_chld_host(struct Machine *m, int own) {
    u64 h = m->sigact[SIGCHLD].handler;
    u64 f = m->sigact[SIGCHLD].flags;
    int reap = h == GSIG_IGN || (f & G_SA_NOCLDWAIT);
    int any = sig_chld_reap_emulated();   /* a clone child, or a host that
                                           * ignores the flag */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    if (h > GSIG_IGN || clonekids_signalling() || (reap && any) || ptrace_traced()) {
        sa.sa_sigaction = host_catcher;
        sa.sa_flags = SA_SIGINFO;                 /* deliberately no SA_RESTART */
        sigfillset(&sa.sa_mask);
    } else {
        sa.sa_handler = h == GSIG_IGN ? SIG_IGN : SIG_DFL;
    }
    if (h == GSIG_IGN || (f & G_SA_NOCLDSTOP)) sa.sa_flags |= SA_NOCLDSTOP;
    if (reap && !any) sa.sa_flags |= SA_NOCLDWAIT;
    sig_host_set(m, SIGCHLD, &sa, own);
    proctab_chldact_set(sig_chldact_bits());   /* for the notices we are sent */
}

/* sig_host_update's body, for callers that already hold sigact_lock. `own`:
 * the guest's own rt_sigaction asks (sig_host_set). */
static void sig_host_update_locked(struct Machine *m, int sig, int own) {
    if (sig < 1 || sig > 64 || sig == SIGKILL || sig == SIGSTOP) return;
    if (sig == 32 || sig == 33) return;          /* host-libc internal rt sigs */
    if (sig == SIGSYS) return;                   /* owned by the SIGSYS net; guest
                                                    dispositions are honored via
                                                    the capture queue */
    if (sig == SIGBUS) return;                   /* owned by the bus-error recovery
                                                    net (mem.c as_bus_init), which
                                                    turns a host SIGBUS on a shrunk
                                                    file mapping into the guest's
                                                    own abort; the guest disposition
                                                    is applied by the run loop from
                                                    pend_exc, like every sync fault */
    if (is_sync_sig(sig)) return;                /* owned by the sync nets above:
                                                    a sent one is queued for the
                                                    guest, a fault is ours */
    if (sig == PTRACE_KICKSIG) return;           /* owned by the ptrace kick net;
                                                    guest dispositions honored via
                                                    the capture queue (sig_kick_net) */
    if ((sig == SIG_REMAP32_HOST &&
         __atomic_load_n(&g_sig_remap_armed[0], __ATOMIC_ACQUIRE)) ||
        (sig == SIG_REMAP33_HOST &&
         __atomic_load_n(&g_sig_remap_armed[1], __ATOMIC_ACQUIRE)))
        return;                                  /* armed 32/33 carrier: keep the
                                                    capture handler installed */
    if (sig == SIGCHLD) { sig_chld_host(m, own); return; }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    u64 h = m->sigact[sig].handler;
    if (h == GSIG_DFL) {
        /* A default-terminate signal is CAUGHT and the death performed by the
         * run loop (guest_terminate_by_signal), never left to the host
         * default: a bare host kill runs no guest code, so the robust futexes
         * the process holds stay locked forever for their waiters, its
         * registry slot, SEM_UNDO adjustments and tmpfs backing are left to
         * be reclaimed later, and a tracee never reports the signal-delivery
         * stop nor the WIFSIGNALED death its tracer's wait4 is polling for.
         * The exit status is the same either way (the run loop re-raises
         * with the default restored). It used to be caught only under ptrace
         * or while blocked.
         *
         * A default-ignore, -continue or -stop signal keeps the host default:
         * the kernel does with it exactly what the guest's disposition says,
         * a BLOCKED one included -- the guest's mask is the host thread's
         * (sig_sync_host_mask), so the kernel holds it pending, shows it to
         * sigpending, hands it to sigwait or a signalfd, and discards it at
         * the unblock if nobody took it, as it would for any process.
         *
         * Unless a thread of the process is traced: the kernel queues even
         * an ignored signal for a tracee (sig_ignored: "Tracers may want to
         * know about even ignored signal"), which stops for it and ignores
         * it only once resumed with it -- so while one is, everything that
         * can be caught is, SIG_IGN too, and the host ignores nothing a
         * tracer is to see. A stop signal a terminal sends then stops the
         * tracee for its tracer too, instead of freezing the process where
         * nobody can serve the tracer's requests. */
        if (sig_default_terminates(sig) || ptrace_traced()) {
            sa.sa_sigaction = host_catcher;
            sa.sa_flags = SA_SIGINFO;
            sigfillset(&sa.sa_mask);
        } else {
            sa.sa_handler = SIG_DFL;
        }
    } else if (h == GSIG_IGN && !ptrace_traced()) {
        sa.sa_handler = SIG_IGN;
    } else {
        sa.sa_sigaction = host_catcher;
        sa.sa_flags = SA_SIGINFO;                 /* deliberately no SA_RESTART */
        sigfillset(&sa.sa_mask);
    }
    sig_host_set(m, sig, &sa, own);
}

void sig_host_update(struct Machine *m, int sig) {
    EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
    sig_host_update_locked(m, sig, 0);
    EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
}

u64 sig_action_handler(struct Machine *m, int sig) {
    EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
    u64 h = m->sigact[sig].handler;
    EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
    return h;
}

/* Snapshot of the whole disposition, for a delivery that has to act on all four
 * words. Taken once and used from the copy: re-reading the shared entry field
 * by field is what let a sibling's rt_sigaction slip between them. */
static void sig_action_snapshot(struct Machine *m, int sig, GSigAction *out) {
    EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
    *out = m->sigact[sig];
    EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
}

void sig_action_swap(struct Machine *m, int sig, const GSigAction *act,
                     GSigAction *old) {
    int unowed = 0;
    if (act && (act->handler == GSIG_IGN ||
                (act->handler == GSIG_DFL && sig_default_ignores(sig))))
        sig_discard_pending(sig);
    EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
    if (old) *old = m->sigact[sig];
    if (act) {
        unowed = sig == SIGCHLD &&
                 (act->handler <= GSIG_IGN ||
                  (m->sigact[sig].handler <= GSIG_IGN &&
                   !(g_tls.sigmask & (1ULL << (SIGCHLD - 1)))));
        m->sigact[sig] = *act;
        /* sigdelsetmask(SIGKILL|SIGSTOP), which do_sigaction does at install
         * rather than at use: neither can be blocked, and stripping them here
         * is what makes the oldact a later call reads back the kernel's own
         * answer instead of the bits the caller happened to pass in. */
        m->sigact[sig].mask &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
        m->sigact[sig].flags &= G_UAPI_SA_FLAGS;
        sig_host_update_locked(m, sig, 1);
    }
    EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
    /* A SIGCHLD that is discarded -- as it was sent, so far, or now, with what
     * is pending -- was one all the same: none is owed for the children dead by
     * now (chld_judged). */
    if (unowed) chld_accounted();
}

/* Re-mirror every disposition. Called when a thread of this process becomes a
 * ptrace tracee (so every signal that can be caught is, the ignored ones too,
 * for the tracer to see) or the last traced one is detached (so the host
 * ignores again what the guest does); sig_host_update reads ptrace_traced() to
 * pick the right disposition. */
void sig_trace_update_all(struct Machine *m) {
    for (int s = 1; s <= 64; s++)
        sig_host_update(m, s);
}

/* The dispositions the guest starts with, and the host's mirrored to match
 * -- at startup, once the nets own their numbers. execve keeps SIG_IGN and
 * resets everything else to SIG_DFL, so a signal the emulator was launched
 * with ignored (nohup's SIGHUP, a shell's SIGINT for a background job) is
 * ignored for the guest, and reads back as SIG_IGN; it used to read SIG_DFL
 * while the host went on ignoring it. And every default-terminate signal gets
 * its catcher NOW rather than at the guest's first sigaction on it (or never,
 * for one it never touches): a SIGTERM the guest never mentioned killed the
 * process at the host default, with none of what the death owes performed --
 * a vfork child's writes never reached its parent, its robust futexes were
 * left locked -- while a SIGTERM the guest had once set a handler for died
 * through the run loop. */
void sig_inherit_host_dispositions(struct Machine *m) {
    for (int s = 1; s <= 64; s++) {
        if (s == SIGKILL || s == SIGSTOP || s == 32 || s == 33 || s == SIGSYS ||
            s == SIGBUS || is_sync_sig(s) || s == g_sig_kicksig ||
            s == SIG_REMAP32_HOST || s == SIG_REMAP33_HOST)
            continue;
        struct sigaction old;
        if (sigaction(s, NULL, &old) == 0 && old.sa_handler == SIG_IGN)
            m->sigact[s].handler = GSIG_IGN;
    }
    for (int s = 1; s <= 64; s++)
        sig_host_update(m, s);
}

/* The pending set survives an execve -- what came in while it ran is the new
 * image's, by the dispositions it starts with -- but for what a POSIX timer
 * sent (flush_itimer_signals). The queue used to be emptied here: a SIGTERM
 * caught between the execve's SVC and this point was gone, and `cmd & kill $!`
 * left cmd running whenever the kill came in time to meet the exec. */
static void sigq_exec(void) {
    u64 prev = host_block_all();
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t))
        if (sigq[t].code == SI_TIMER) sigq_take(t);   /* older ones move up:
                                                       * t is next to visit */
    host_set_mask(prev);
}

void sig_reset_for_exec(struct Machine *m) {
    EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
    for (int s = 1; s <= 64; s++) {
        /* flush_signal_handlers: a handler does not survive exec, an ignored
         * signal stays ignored -- and every disposition, default and ignored
         * ones too, loses its flags and its mask. SA_NOCLDSTOP or
         * SA_NOCLDWAIT on a SIGCHLD left at its default used to outlive the
         * exec, sparing the new image notices it never asked to be spared. */
        GSigAction *a = &m->sigact[s];
        int was_handler = a->handler > GSIG_IGN, had_flags = a->flags != 0;
        if (was_handler) a->handler = GSIG_DFL;
        a->flags = 0;
        a->mask = 0;
        a->restorer = 0;
        if (was_handler || had_flags || (sig_kept & (1ULL << (s - 1))))
            sig_host_update_locked(m, s, 0);
    }
    EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
    sigq_exec();
    g_tls.sig_altstack_sp = g_tls.sig_altstack_size = 0;   /* execve drops the
                                                            * stack, keeps the
                                                            * flags word */
}

/* do_sigaltstack's install half, shared by the syscall and by rt_sigreturn's
 * restore_altstack (which ignores what it returns). `on` says the caller's
 * stack pointer is on the current alternate stack, which no change may pull
 * out from under it. The mode is the flags word less SS_AUTODISARM, and only
 * SS_DISABLE, SS_ONSTACK and 0 are modes -- SS_ONSTACK is accepted and means
 * nothing on the way in; the flags word is kept as given, since that is what
 * a frame's uc_stack carries. Anything else used to be installed and read
 * back as whatever bits were passed. */
int sig_altstack_set(u64 sp, u32 flags, u64 size, int on, u64 min_size) {
    if (on) return -EPERM;
    u32 mode = flags & ~0x80000000u /*SS_AUTODISARM*/;
    if (mode != 2 /*SS_DISABLE*/ && mode != 1 /*SS_ONSTACK*/ && mode != 0) return -EINVAL;
    if (mode == 2) { sp = 0; size = 0; }
    else if (size < min_size) return -ENOMEM;
    g_tls.sig_altstack_sp = sp;
    g_tls.sig_altstack_size = size;
    g_tls.sig_altstack_flags = flags;
    return 0;
}

/* ---- guest frame layout (arm64 kernel ABI) ---- */
#define SI_OFF        0          /* siginfo, 128 bytes */
#define UC_OFF        128
#define UC_FLAGS      (UC_OFF + 0)
#define UC_LINK       (UC_OFF + 8)
#define UC_STACK      (UC_OFF + 16)      /* {sp u64, flags s32, pad, size u64} */
#define UC_SIGMASK    (UC_OFF + 40)
#define MCTX_OFF      (UC_OFF + 176)     /* sigcontext, 16-aligned */
#define MC_FAULTADDR  (MCTX_OFF + 0)
#define MC_REGS       (MCTX_OFF + 8)     /* x0..x30 */
#define MC_SP         (MCTX_OFF + 256)
#define MC_PC         (MCTX_OFF + 264)
#define MC_PSTATE     (MCTX_OFF + 272)
#define MC_RESERVED   (MCTX_OFF + 288)   /* fpsimd_context [, esr_context] +
                                          * terminator */
#ifndef FPSIMD_MAGIC  /* Bionic <asm/sigcontext.h> already defines it (same value) */
#define FPSIMD_MAGIC  0x46508001u
#endif
#ifndef ESR_MAGIC
#define ESR_MAGIC     0x45535201u
#endif
#ifndef EXTRA_MAGIC
#define EXTRA_MAGIC   0x45585401u
#endif
#define MC_ESR        (MC_RESERVED + 528)  /* after the fpsimd_context */
/* The kernel's frame, sizeof(struct rt_sigframe) whatever it holds: the
 * records' 4096 bytes are all there, used or not. Then the frame record on
 * top of it: {x29, x30} of the interrupted code, which the handler's x29
 * points at, so a frame-pointer walk goes from the handler into the code it
 * interrupted. */
#define SIGFRAME_SIZE (MC_RESERVED + 4096)
#define FRAME_SIZE    (SIGFRAME_SIZE + 16)
_Static_assert(SIGFRAME_SIZE == G_SIGFRAME_SIZE, "rt_sigframe is 4688 bytes");
/* parse_user_sigframe's bound on an extra_context's data, from the frame. */
#define SIGFRAME_MAXSZ (256u << 10)

/* Frame fields are laid into a host-side image of the frame, not written to
 * the guest one at a time -- see deliver_to_handler. */
static void wr64(u8 *fr, u64 off, u64 v) { memcpy(fr + off, &v, 8); }
static void wr32(u8 *fr, u64 off, u32 v) { memcpy(fr + off, &v, 4); }

/* Does the socket behind `fd` have a timeout of its own in this direction?
 * Not a socket, or no timeout: 0. */
static int sock_timeo_set(int fd, int opt) {
    /* Zeroed first: qemu-user answers this option without writing a byte
     * (sys_net.c, getsockopt), and the timeout judged was then whatever an
     * earlier call left in this frame -- accept4 and connect under an
     * SA_RESTART handler came back EINTR or restarted by the stack's
     * history (tests/fixtures/sarestart.c). What the host did not write
     * reads as no timeout. */
    struct timeval tv;
    memset(&tv, 0, sizeof tv);
    socklen_t len = sizeof tv;
    if (getsockopt(fd, SOL_SOCKET, opt, &tv, &len) != 0) return 0;
    return tv.tv_sec != 0 || tv.tv_usec != 0;
}

/* What the kernel's call would have come back with, interrupted by a signal,
 * where this one came back EINTR: decided by the syscall, as the kernel's
 * call decides it itself --
 *
 *   ERESTARTSYS          -- the blocking file and socket calls, the waits, the
 *                           locks, an untimed FUTEX_WAIT: restarted if the
 *                           handler has SA_RESTART, else EINTR.
 *   ERESTARTNOINTR       -- the PI futex ops, whose callers
 *                           (pthread_mutex_lock) are never shown EINTR:
 *                           restarted whatever the handler's flags.
 *   ERESTARTNOHAND       -- ppoll, pselect6, an absolute clock_nanosleep, the
 *                           SysV message waits, and whatever is not named
 *                           here: EINTR to a handler, restarted without one.
 *   ERESTART_RESTARTBLOCK -- a relative sleep, a timed FUTEX_WAIT: the same,
 *                           its restart going on with what was left of the
 *                           time (syscall_wait_begin).
 *   EINTR                -- epoll_pwait, sigtimedwait, semop: never
 *                           restarted, the ones signal(7) names as failing
 *                           with EINTR even with no handler.
 *
 * The socket calls carry one more rule (sock_intr_errno): a socket with a
 * timeout of its own (SO_RCVTIMEO for the receive side, SO_SNDTIMEO for the
 * send side) answers EINTR and is never restarted, and read/write on a socket
 * are socket calls. ppoll and pselect6 under personality(STICKY_TIMEOUTS)
 * with a timeout answer EINTR as well (poll_select_finish: a timeout left as
 * it was given cannot be restarted from). `a0` is x0 as the call was made,
 * x1..x5 still holding the rest of its arguments. A tracer at the exit stop
 * is shown the code (syscall_dispatch). The handler-side rules used to be a
 * list of sixteen numbers with no rule at all: accept4, flock,
 * fcntl(F_SETLKW) and the open of a FIFO came back EINTR under an SA_RESTART
 * handler where a kernel resumes them, and a timed futex wait was restarted
 * where a kernel reports it. */
s64 sc_restart_code(CPU *c, u64 nr, u64 a0) {
    int fd = (int)(s32)a0;   /* the descriptor, where there is one */
    switch (nr) {
    case G_NR_futex: {
        int op = (int)c->x[1] & 127;
        switch (op) {
        case 6: case 13: case 11:   /* LOCK_PI, LOCK_PI2, WAIT_REQUEUE_PI */
            return -G_ERESTARTNOINTR;
        case 0: case 9:             /* WAIT, WAIT_BITSET */
            return c->x[3] ? -G_ERESTART_RESTARTBLOCK : -G_ERESTARTSYS;
        default:
            return -G_ERESTARTNOHAND;
        }
    }
    case G_NR_read: case G_NR_readv: case G_NR_pread64:
    case G_NR_preadv: case G_NR_preadv2:
    case G_NR_accept: case G_NR_accept4: case G_NR_recvfrom:
    case G_NR_recvmsg: case G_NR_recvmmsg:
        return sock_timeo_set(fd, SO_RCVTIMEO) ? -EINTR : -G_ERESTARTSYS;
    case G_NR_write: case G_NR_writev: case G_NR_pwrite64:
    case G_NR_pwritev: case G_NR_pwritev2:
    case G_NR_connect: case G_NR_sendto: case G_NR_sendmsg: case G_NR_sendmmsg:
    case G_NR_sendfile:   /* out_fd is x0 */
        return sock_timeo_set(fd, SO_SNDTIMEO) ? -EINTR : -G_ERESTARTSYS;
    case G_NR_splice:     /* a socket may sit on either side */
        return sock_timeo_set(fd, SO_RCVTIMEO) ||
               sock_timeo_set((int)(s32)c->x[2], SO_SNDTIMEO) ? -EINTR : -G_ERESTARTSYS;
    case G_NR_openat: case G_NR_openat2:   /* a FIFO's wait for its partner */
    case G_NR_wait4: case G_NR_waitid:
    case G_NR_ioctl: case G_NR_fcntl: case G_NR_flock:
    case G_NR_tee: case G_NR_vmsplice: case G_NR_getrandom:
        return -G_ERESTARTSYS;
    case G_NR_epoll_pwait: case G_NR_epoll_pwait2:
    case G_NR_rt_sigtimedwait:
    case G_NR_semop: case G_NR_semtimedop:
        return -EINTR;
    case G_NR_ppoll:
    case G_NR_pselect6:
        /* A stop of the host's makes the sticky case EINTR itself, on the
         * host thread whose personality carries the bit (sys_proc.c); a
         * stop of the emulator's -- a tracee's -- comes here. */
        return (g_tls.personality & G_STICKY_TIMEOUTS) &&
               c->x[nr == G_NR_ppoll ? 2 : 4] ? -EINTR : -G_ERESTARTNOHAND;
    case G_NR_nanosleep:
        return -G_ERESTART_RESTARTBLOCK;
    case G_NR_clock_nanosleep:   /* hrtimer_nanosleep: HRTIMER_MODE_ABS */
        return (c->x[1] & 1 /*TIMER_ABSTIME*/) ? -G_ERESTARTNOHAND
                                               : -G_ERESTART_RESTARTBLOCK;
    default:
        return -G_ERESTARTNOHAND;
    }
}

/* Is the call a handler is about to interrupt one the kernel restarts once
 * the handler returns -- do_signal's rule, by the code the call came back
 * with (and a tracer may have changed at its exit stop)? */
static int sc_restart_wanted(unsigned saflags) {
    if (!g_tls.sc_ret_eintr) return 0;
    return g_tls.sc_rcode == -G_ERESTARTNOINTR ||
           (g_tls.sc_rcode == -G_ERESTARTSYS && (saflags & G_SA_RESTART));
}

/* ...and when no handler runs at all -- get_signal found the signal ignored,
 * or its default ignores, continues or stops: every restart code restarts
 * then, and only a call that answered a plain EINTR is left with it. */
static int sc_restart_nohandler(void) {
    return g_tls.sc_ret_eintr && sc_rcode_restarts(g_tls.sc_rcode);
}

/* A signal taken with no handler to run: the host call it interrupted --
 * our catcher has no SA_RESTART -- is resumed as the kernel would resume it
 * (loop.c, syscall_restart_internal, after the delivery). One queued only
 * because a tracer was to see it goes by sc_restart_nohandler, as it does on
 * a kernel. Any other the kernel never queued at all -- ignored, or ignored
 * by default, where the kernel discards it as it is sent; the emulator
 * catches it anyway, for a death signal a clone child's SIGCHLD stands for,
 * a notice that needs reaping, a number one of its nets owns -- and it
 * interrupted nothing. */
static void sig_taken_quietly(CPU *c, int traced) {
    /* A traced one, or a stop: the kernel did take it, and its rule settles
     * the call outright -- whatever mark of ours an EINTR came with -- and
     * the call it restarts is made anew (thread.h, sc_seen). */
    g_sig_selfintr = !traced || sc_restart_nohandler();
    if (traced) g_tls.sc_seen = 1;
}

/* A ptrace trap a tracer's request caused (PTRACE_INTERRUPT's): the call its
 * kick cut short is the trap's, as the kernel's signal_wake_up of the tracee
 * makes it -- no longer an interruption of the emulator's own, invisible --
 * and resumes by the rule for a call no handler ran for. */
void sig_after_trap(CPU *c) {
    g_sig_selfintr = 0;
    if (sc_restart_nohandler()) g_sig_selfintr = 1;
    g_tls.sc_seen = 1;   /* a restart of the kernel's: the call made anew */
}

/* One PendSig as the guest's 128-byte siginfo, into `si` (zeroed here). The
 * layout is the one siginfo_layout picks: by the signal for a kernel-raised
 * instance (si_code > 0 -- a fault's address, a seccomp trap's call, a
 * child's notice), and the _kill/_rt one, pid and uid and the payload, for
 * anything a process sent (SI_USER, SI_TKILL, SI_QUEUE are all <= 0) -- a
 * kill(SIGSEGV) carries the sender, not an address. The delivery frame and
 * rt_sigtimedwait both hand out this.
 *
 * A child's notice is _sigchld -- pid, uid, status, and the child's user and
 * system time in clock ticks -- for SIGCHLD, and for whatever other signal a
 * clone child dies with: a 64-bit kernel copies the 48 bytes of its siginfo
 * as they are, whichever layout the number would name, and do_notify_parent
 * builds them as a child's. The two times used to be left out, zeroes where
 * the kernel puts what the child cost. Any other kernel-raised siginfo of
 * those signals (SIGIO's band and fd, SI_KERNEL's nothing) comes through the
 * same words as the host laid it out. */
static void siginfo_to_guest(u8 *si, int sig, const PendSig *info) {
    memset(si, 0, 128);
    wr32(si, 0, (u32)sig);
    wr32(si, 4, (u32)info->err);
    wr32(si, 8, (u32)info->code);
    if (info->code > 0 && !is_sync_sig(sig) &&
        !(sig == SIGSYS && info->code == SIG_SECCOMP_CODE)) {
        wr32(si, 16, (u32)info->pid);
        wr32(si, 20, (u32)info->uid);
        wr64(si, 24, (u64)info->value);    /* the word status shares... */
        wr32(si, 24, (u32)info->status);   /* ...its low half, the same bytes */
        wr64(si, 32, (u64)info->utime);
        wr64(si, 40, (u64)info->stime);
    } else if (info->code > 0 && is_sync_sig(sig)) {
        wr64(si, 16, info->addr);
    } else if (sig == SIGSYS && info->code == SIG_SECCOMP_CODE) {
        /* _sigsys: the call address, the syscall number and the architecture
         * -- what a seccomp trap handler reads to decide what was blocked. */
        wr64(si, 16, info->addr);
        wr32(si, 24, (u32)info->status);
        wr32(si, 28, G_AUDIT_ARCH_AARCH64);
    } else {
        wr32(si, 16, (u32)info->pid);
        wr32(si, 20, (u32)info->uid);
        /* si_value: carries the rt_sigqueueinfo/sigqueue payload; the kernel
         * zeroes this union region for plain kill (SI_USER), so the captured
         * zero is faithful there too. */
        wr64(si, 24, (u64)(s64)info->value);
    }
}

/* siginfo_to_guest's inverse: a guest siginfo -- what a ptrace stop hands
 * back, with the tracer's SETSIGINFO in it -- as the PendSig it will be
 * delivered from. The layout is the one siginfo_to_guest writes for `sig` and
 * the code; thr and ptraced are the caller's to set. */
static void pendsig_from_guest(PendSig *p, int sig, const u8 *si) {
    memset(p, 0, sizeof *p);
    u32 w;
    u64 q;
    p->signo = sig;
    memcpy(&w, si + 4, 4);  p->err = (int)w;
    memcpy(&w, si + 8, 4);  p->code = (int)w;
    p->poll = sig_poll_layout(sig, p->code);   /* for a signalfd record */
    if (p->code > 0 && !is_sync_sig(sig) &&
        !(sig == SIGSYS && p->code == SIG_SECCOMP_CODE)) {
        memcpy(&w, si + 16, 4); p->pid = (int)w;
        memcpy(&w, si + 20, 4); p->uid = (int)w;
        memcpy(&q, si + 24, 8); p->value = (s64)q;
        memcpy(&w, si + 24, 4); p->status = (int)w;
        memcpy(&q, si + 32, 8); p->utime = (s64)q;
        memcpy(&q, si + 40, 8); p->stime = (s64)q;
    } else if (p->code > 0 && is_sync_sig(sig)) {
        memcpy(&q, si + 16, 8); p->addr = q;
    } else if (sig == SIGSYS && p->code == SIG_SECCOMP_CODE) {
        memcpy(&q, si + 16, 8); p->addr = q;
        memcpy(&w, si + 24, 4); p->status = (int)w;
    } else {
        memcpy(&w, si + 16, 4); p->pid = (int)w;
        memcpy(&w, si + 20, 4); p->uid = (int)w;
        memcpy(&q, si + 24, 8); p->value = (s64)q;
    }
}

/* access_ok, as a frame's delivery and its rt_sigreturn check the range:
 * below the top of user space, a tagged address only for a thread that took
 * the tagged-address ABI (sys.h guest_access_ok, which is the same test). */
static int frame_access_ok(u64 va, u64 len) {
    if (va >> 56) {
        if (!(g_tls.tagged_addr_ctrl & 1)) return 0;
        va = a64_untag(va);
    }
    return len <= GUEST_TASK_SIZE && va <= GUEST_TASK_SIZE - len;
}

/* Deliver `sig` to the guest handler in m->sigact[sig] (caller checked it is
 * a real handler). Builds the frame and redirects the CPU. */
static void deliver_to_handler(CPU *c, int sig, const PendSig *info) {
    struct Machine *m = c->m;
    /* One snapshot, used for the whole delivery: handler, flags, mask and
     * restorer are installed together (sig_action_swap) and must be acted on
     * together, or a sibling's rt_sigaction lands between the flags test at the
     * top and the handler read at the bottom. */
    GSigAction snap;
    sig_action_snapshot(m, sig, &snap);
    const GSigAction *act = &snap;

    int restart = sc_restart_wanted((unsigned)act->flags);
    u64 saved_pc = c->pc, saved_x0 = c->x[0];
    if (restart) { saved_pc = g_tls.sc_svc_pc; saved_x0 = syscall_restart_x0(); }

    /* SA_RESETHAND is get_signal's, as it takes the signal for a handler --
     * before the frame is written, so a delivery that fails below resets it
     * all the same -- and it resets the handler alone: the flags and the mask
     * stay (a SIGCHLD's SA_NOCLDWAIT goes on reaping), and read back as they
     * were. They used to be cleared with it. Only if this is still the
     * disposition being delivered: a sibling that installed a new handler in
     * the meantime must not have it cleared. */
    if (act->flags & G_SA_RESETHAND) {
        EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
        if (m->sigact[sig].handler == snap.handler &&
            m->sigact[sig].flags == snap.flags) {
            m->sigact[sig].handler = GSIG_DFL;
            sig_host_update_locked(m, sig, 0);
        }
        EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
    }

    /* Pick the stack: guest sigaltstack if requested and configured. Then
     * get_sigframe's layout: the frame record 16 bytes under it, rounded
     * down to 16, and the frame right under the record. */
    u64 sp = *cpu_cur_sp(c);
    if ((act->flags & G_SA_ONSTACK) && g_tls.sig_altstack_size && !sig_on_altstack(sp))
        sp = g_tls.sig_altstack_sp + g_tls.sig_altstack_size;
    u64 record = (sp - 16) & ~15ULL;
    u64 frame = record - SIGFRAME_SIZE;
    int siginfo = (act->flags & G_SA_SIGINFO) != 0;

    /* Build the frame in an image of our own and write it out once.
     *
     * It used to be built in place: one zeroing pass over the guest stack that
     * *was* checked, and then some sixty field writes that discarded whatever
     * copy_to_guest told them. Anything that unmapped or write-protected that
     * stack between the two passes -- a CLONE_VM sibling's munmap/mprotect,
     * the shrinking of a file mapping the stack came from -- therefore left a
     * half-built frame that was delivered anyway, with a handler entered on
     * whatever the guest happened to have there. A kernel has no such window:
     * every __put_user in setup_rt_frame is checked, and one failure fails
     * the whole delivery.
     *
     * One copy also means the zero pass costs nothing extra (it is a memset of
     * this image) and the whole frame crosses in one guest walk. The parts of
     * the frame a kernel leaves as the stack had them -- the padding, the
     * records' unused room -- are zeroes here instead, which nothing reads. */
    u8 fr[FRAME_SIZE];
    memset(fr, 0, sizeof fr);

    /* siginfo (LP64 layout: signo, errno, code, pad, fields at +16): an
     * SA_SIGINFO handler's alone, which is given x1 and x2 to find it by;
     * for any other the kernel writes none, and none is written below. */
    siginfo_to_guest(fr + SI_OFF, sig, info);
    /* hide_si_addr_tag_bits: a fault's si_addr reaches a handler untagged
     * (arch_untagged_si_addr) unless the handler asked for the tag with
     * SA_EXPOSE_TAGBITS, a BRK's always as it is. After the tracer's look,
     * as get_signal does it: a tracer is shown the address the CPU gave. */
    if (info->code > 0 && is_sync_sig(sig) && !(act->flags & G_SA_EXPOSE_TAGBITS) &&
        !(sig == SIGTRAP && info->code == 1 /*TRAP_BRKPT*/))
        wr64(fr, SI_OFF + 16, a64_untag(info->addr));

    /* ucontext */
    u64 mask_to_save = g_tls.have_saved_sigmask ? g_tls.saved_sigmask
                                                : g_tls.sigmask;
    /* uc_stack is __save_altstack's: the stored words as they are, the flags
     * word raw (sas_ss_flags), not the on-stack answer sigaltstack computes. */
    wr64(fr, UC_STACK + 0, g_tls.sig_altstack_sp);
    wr32(fr, UC_STACK + 8, g_tls.sig_altstack_flags);
    wr64(fr, UC_STACK + 16, g_tls.sig_altstack_size);
    wr64(fr, UC_SIGMASK, mask_to_save);

    /* sigcontext. fault_address is the thread's record (thread.h), not this
     * signal's: what the last fault left, for every signal until the next
     * one -- 0 after an SP/PC alignment fault or an undefined instruction,
     * the untagged address after an abort. It used to be the siginfo's
     * address for a fault and 0 for everything else. */
    wr64(fr, MC_FAULTADDR, g_tls.fault_address);
    for (int i = 0; i < 31; i++) wr64(fr, MC_REGS + 8u * (unsigned)i,
                                      (i == 0) ? saved_x0 : c->x[i]);
    wr64(fr, MC_SP, *cpu_cur_sp(c));
    wr64(fr, MC_PC, saved_pc);
    /* regs->pstate as a kernel saves it (el0_pstate): EL0t with DAIF clear,
     * what rt_sigreturn insists on getting back, and NZCV. */
    wr64(fr, MC_PSTATE, el0_pstate(c));

    /* fpsimd_context + terminator. The flags are accumulated lazily, so
     * c->fpsr is only current once fpsr_sync has folded what is pending --
     * a handler that inspects uc_mcontext would otherwise be shown the FPSR
     * as of the guest's last MRS rather than as of the signal. */
    fpsr_sync(c);
    wr32(fr, MC_RESERVED + 0, FPSIMD_MAGIC);
    wr32(fr, MC_RESERVED + 4, 528);
    wr32(fr, MC_RESERVED + 8, c->fpsr);
    wr32(fr, MC_RESERVED + 12, c->fpcr);
    for (int i = 0; i < 32; i++)
        memcpy(fr + MC_RESERVED + 16 + 16u * (unsigned)i, &c->v[i], 16);
    /* esr_context, setup_sigframe's "fault information, if valid": the ESR
     * of the thread's last fault, present while that is not 0 -- whatever
     * the signal, as nothing clears the record (thread.h). A handler reads
     * it to tell a read from a write (WnR) and what kind of fault it was. */
    if (g_tls.fault_code) {
        wr32(fr, MC_ESR + 0, ESR_MAGIC);
        wr32(fr, MC_ESR + 4, 16);
        wr64(fr, MC_ESR + 8, g_tls.fault_code);
    }
    /* terminator record is already zero */

    /* The frame record: the interrupted code's frame pointer and link. */
    wr64(fr, SIGFRAME_SIZE + 0, c->x[29]);
    wr64(fr, SIGFRAME_SIZE + 8, c->x[30]);

    /* get_sigframe's access_ok over all of it, up to the stack pointer it
     * was laid under, and then the writes. */
    u64 from = siginfo ? 0 : UC_OFF;
    if (!frame_access_ok(frame, sp - frame) ||
        copy_to_guest(c, frame + from, fr + from, sizeof fr - from) < 0) {
        /* signal_setup_done(failed): force_sigsegv. The signal is gone and
         * nothing of the handler's is installed -- no mask, no altstack
         * disarm -- but the restart the kernel decided before the frame was
         * tried stands, and a SIGSEGV of the kernel's own (SI_KERNEL) is
         * delivered in its place, to a handler of SIGSEGV that can take it:
         * a stack overflow caught on an alternate stack, whatever signal ran
         * into it. When it is the SIGSEGV whose frame failed, it is fatal
         * (force_fatal_sig): its handler goes back to SIG_DFL, the signal is
         * unblocked, and only a tracer may still stop it. */
        if (restart) { c->pc = saved_pc; c->x[0] = saved_x0; }
        g_tls.sc_ret_eintr = 0;
        if (sig == SIGSEGV) {
            EMU_LOCK(&sigact_lock, EMU_LK_SIGACT);
            m->sigact[SIGSEGV].handler = GSIG_DFL;
            sig_host_update_locked(m, SIGSEGV, 0);
            EMU_UNLOCK(&sigact_lock, EMU_LK_SIGACT);
            guest_sigmask_set(g_tls.sigmask & ~(1ULL << (SIGSEGV - 1)));
            sig_sync_host_mask(m);
        }
        sig_deliver_fault(c, SIGSEGV, 0x80 /*SI_KERNEL*/, 0);
        return;
    }

    /* Only now is the delivery committed: nothing above this point has changed
     * any state the guest can see but SA_RESETHAND, which the kernel's
     * get_signal applies before the frame too. */
    g_tls.have_saved_sigmask = 0;

    /* Redirect the CPU into the handler (setup_return): x0 the signal, x1
     * and x2 the siginfo and the ucontext for an SA_SIGINFO handler (any
     * other keeps the interrupted ones), x29 the frame record, x30 what the
     * handler returns to. */
    c->x[0] = (u64)sig;
    if (siginfo) {
        c->x[1] = frame + SI_OFF;
        c->x[2] = frame + UC_OFF;
    }
    c->x[29] = record;
    c->x[30] = (act->flags & G_SA_RESTORER) ? act->restorer : m->sigtramp_va;
    *cpu_cur_sp(c) = frame;
    c->pc = act->handler;
    /* SS_AUTODISARM: the alternate stack is disabled for the handler's run
     * (signal_delivered's sas_ss_reset, whether or not the frame went onto
     * it) and comes back at rt_sigreturn, restored from the frame's uc_stack
     * (sig_return). It used to stay armed, so a nested delivery from a
     * handler that had switched off it -- a coroutine library's whole reason
     * for the flag -- landed on top of the frame in use. */
    if (g_tls.sig_altstack_flags & 0x80000000u) {
        g_tls.sig_altstack_sp = g_tls.sig_altstack_size = 0;
        g_tls.sig_altstack_flags = 2 /*SS_DISABLE*/;
    }

    /* New blocked set while the handler runs -- and the host's with it, or
     * the kernel would go on delivering to a thread whose handler is
     * running with the signal blocked (sig_sync_host_mask). */
    u64 hmask = g_tls.sigmask | act->mask;
    if (!(act->flags & G_SA_NODEFER)) hmask |= 1ULL << (sig - 1);
    guest_sigmask_set(hmask & ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1))));
    sig_sync_host_mask(m);
    g_tls.sc_ret_eintr = 0;
}

/* One word of the frame, as __get_user_error reads it: 0 where it cannot be
 * read, and the failure noted -- the rest are read all the same. */
static int frame_rd64(CPU *c, u64 va, u64 *out) {
    if (copy_from_guest(c, out, va, 8) == 0) return 0;
    *out = 0;
    return 1;
}

/* parse_user_sigframe and restore_fpsimd_context: the records in the frame's
 * __reserved walked as the kernel walks them -- each 16-byte aligned and
 * inside what holds it, a zero magic of size 0 ending them, one
 * fpsimd_context and exactly 528 bytes of it, an esr_context passed over, an
 * extra_context followed into the data it names (which must start right
 * after the terminator that follows it, and stay within SIGFRAME_MAXSZ of the
 * frame), every other magic refused (this CPU has no SVE, SME, TPIDR2, ZA or
 * ZT) -- and the FP state taken from it. -1 for a frame the kernel refuses,
 * EFAULT and EINVAL alike, with nothing of the FP state changed. */
static int frame_records(CPU *c, u64 frame) {
    u64 base = frame + MC_RESERVED, off = 0, limit = 4096, fp = 0;
    u32 fp_size = 0;
    int have_extra = 0;
    for (;;) {
        u32 hd[2];
        if (limit - off < 8 || (off & 15)) return -1;
        if (copy_from_guest(c, hd, base + off, 8) < 0) return -1;
        u32 magic = hd[0], size = hd[1];
        if (limit - off < size) return -1;
        switch (magic) {
        case 0:
            if (size) return -1;
            goto done;
        case FPSIMD_MAGIC:
            if (fp) return -1;
            fp = base + off;
            fp_size = size;
            break;
        case ESR_MAGIC:
            break;
        case EXTRA_MAGIC: {
            u64 datap;
            u32 xsize, end[2];
            if (have_extra || size < 32) return -1;
            if (copy_from_guest(c, &datap, base + off + 8, 8) < 0 ||
                copy_from_guest(c, &xsize, base + off + 16, 4) < 0)
                return -1;
            if (limit - off - size < 16) return -1;
            u64 userp = base + off + size;   /* the terminator after it */
            if (copy_from_guest(c, end, userp, 8) < 0) return -1;
            if (end[0] || end[1]) return -1;
            userp += 16;
            have_extra = 1;
            if ((datap & 15) || (xsize & 15) || datap != userp) return -1;
            if (xsize > frame + SIGFRAME_MAXSZ - userp) return -1;
            base = datap;
            off = 0;
            limit = xsize;
            if (!frame_access_ok(base, limit)) return -1;
            continue;
        }
        default:
            return -1;
        }
        if (size < 8 || limit - off < size) return -1;
        off += size;
    }
done:
    if (!fp || fp_size != 528) return -1;
    u32 fpsr, fpcr;
    V128 v128[32];
    if (copy_from_guest(c, v128, fp + 16, sizeof v128) < 0 ||
        copy_from_guest(c, &fpsr, fp + 8, 4) < 0 ||
        copy_from_guest(c, &fpcr, fp + 12, 4) < 0)
        return -1;
    /* Committed only once all of it is in hand. What is pending is discarded
     * before the frame's value is taken, exactly as a guest MSR does: a
     * handler that cleared FPSR in the frame must not have flags raised
     * before the signal come back after it. */
    fpsr_sync(c);
    c->fpsr = fpsr;
    c->fpcr = fpcr;
    memcpy(c->v, v128, sizeof v128);
    return 0;
}

/* SPSR_EL1_AARCH64_RES0_BITS (arch/arm64/kernel/ptrace.c): what
 * valid_native_regs drops from a pstate before it judges it. */
#define PSTATE_RES0 (0xffffffff00000000ULL | 0x0c000000u | 0x00c00000u | \
                     0x001fe000u | 0x20u)
#define PSTATE_NZCV (PS_N | PS_Z | PS_C | PS_V)

/* regs->pstate at EL0, and how one is taken in (machine.h). NZCV is all of
 * PSTATE this CPU keeps at EL0: the rest of a valid one -- BTYPE, SSBS, SS,
 * DIT, TCO, none of which it implements -- lasts in pstate_extra until guest
 * code runs. cpu_pack_spsr is the CPU's own view, which in user mode is the
 * reset state's mode bits (SPSel 1, DAIF masked): no kernel shows those. */
u64 el0_pstate(CPU *c) {
    return (c->nzcv & PSTATE_NZCV) | g_tls.pstate_extra;
}

int el0_pstate_valid(u64 *v) {
    *v &= ~PSTATE_RES0;
    if (*v & (0x1fu /*M[4:0]: EL0t, AArch64*/ | PS_D | PS_A | PS_I | PS_F)) {
        *v &= PSTATE_NZCV;
        return 0;
    }
    return 1;
}

void el0_pstate_put(CPU *c, u64 v) {
    c->nzcv = (u32)v & PSTATE_NZCV;
    g_tls.pstate_extra = (u32)v & ~(u32)PSTATE_NZCV;
}

/* rt_sigreturn, as the kernel takes a frame back. The stack pointer must be
 * 16-aligned and the frame in user space (access_ok), or nothing is
 * restored. Then the mask, if it can be read; every register, each read on
 * its own, one that faults reading 0; the pstate, which must be EL0t AArch64
 * with D, A, I and F clear once its RES0 bits are gone (valid_user_regs: any
 * other is cut to NZCV, and refused); the records (frame_records); and the
 * alternate stack, from uc_stack. The pstate is taken as el0_pstate_put
 * takes it.
 *
 * A frame refused at any step is arm64_notify_segfault(regs->sp): a SIGSEGV
 * at the stack pointer as far as it was restored -- SEGV_MAPERR when no
 * mapping lies at or above it (find_vma), SEGV_ACCERR otherwise -- with the
 * fault record cleared (arm64_notify_die) and the call returning 0, which is
 * what the frame then shows in x0. It is due once the call has returned
 * (sig_badframe_deliver), and goes to a handler that can take it like any
 * fault: a bad frame used to kill the process whatever the guest had set up
 * for SIGSEGV. Nothing restarts after it, as nothing restarts after a frame
 * taken back (forget_syscall). */
u64 sig_return(CPU *c) {
    u64 frame = *cpu_cur_sp(c);
    int err = 0;
    c->excl_valid = false;
    if ((frame & 15) || !frame_access_ok(frame, SIGFRAME_SIZE)) goto bad;
    u64 v;
    if (copy_from_guest(c, &v, frame + UC_SIGMASK, 8) == 0) {
        guest_sigmask_set(v & ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1))));
        sig_sync_host_mask(c->m);
    } else {
        err = 1;
    }
    for (int i = 0; i < 31; i++)
        err |= frame_rd64(c, frame + MC_REGS + 8u * (unsigned)i, &c->x[i]);
    err |= frame_rd64(c, frame + MC_SP, &v);
    *cpu_cur_sp(c) = v;
    err |= frame_rd64(c, frame + MC_PC, &v);
    c->pc = v;
    err |= frame_rd64(c, frame + MC_PSTATE, &v);
    if (!el0_pstate_valid(&v)) err = 1;
    el0_pstate_put(c, v);
    if (err || frame_records(c, frame) < 0) goto bad;
    /* restore_altstack: the alternate stack comes back from the frame's
     * uc_stack -- what SS_AUTODISARM took away at delivery, or whatever the
     * handler wrote there -- judged against the restored stack pointer
     * (do_sigaltstack refuses a change from under a stack in use) and with
     * every refusal but an unreadable frame ignored, as the kernel's is. */
    {
        u64 ss_sp, ss_size;
        u32 ss_flags;
        if (copy_from_guest(c, &ss_sp, frame + UC_STACK, 8) < 0 ||
            copy_from_guest(c, &ss_flags, frame + UC_STACK + 8, 4) < 0 ||
            copy_from_guest(c, &ss_size, frame + UC_STACK + 16, 8) < 0)
            goto bad;
        sig_altstack_set(ss_sp, ss_flags, ss_size, sig_on_altstack(*cpu_cur_sp(c)),
                         G_MINSIGSTKSZ);
    }
    return c->x[0];
bad: {
        u64 sp = *cpu_cur_sp(c);
        as_lock();
        int above = as_next_region(&c->m->as, a64_untag(sp)) != NULL;
        as_unlock();
        g_tls.fault_address = 0;
        g_tls.fault_code = 0;
        g_tls.badframe = 1;
        g_tls.badframe_code = above ? 2 /*SEGV_ACCERR*/ : 1 /*SEGV_MAPERR*/;
        g_tls.badframe_addr = sp;
        return 0;
    }
}

/* The SIGSEGV of a frame rt_sigreturn refused, now that the call has
 * returned: a fault's, delivered as faults are (sig_deliver_fault). */
void sig_badframe_deliver(CPU *c) {
    g_tls.badframe = 0;
    sig_deliver_fault(c, SIGSEGV, g_tls.badframe_code, g_tls.badframe_addr);
}

/* Is there anything queued that this thread's mask lets through -- ignored
 * or not? The delivery point has it to take, or to drop, under this mask. */
int sig_pending_unblocked(void) {
    sigq_sync();
    for (int sig = 1; sig <= 64; sig++)
        if (sigq_pend(sig) && !(g_tls.sigmask & (1ULL << (sig - 1)))) return 1;
    return 0;
}

/* Does this thread's capture queue hold a signal that sig_deliver_pending
 * would act on under the current per-thread mask? rt_sigsuspend polls this:
 * its host sleep only wakes for new arrivals, so a signal queued before the
 * mask swap must short-circuit the sleep. Skips what delivery would discard
 * (ignored, and default-ignore dispositions), matching the kernel, where
 * those never wake sigsuspend. */
int sig_pending_deliverable(struct Machine *m) {
    sigq_sync();
    for (int sig = 1; sig <= 64; sig++) {
        if (!sigq_pend(sig)) continue;
        if (g_tls.sigmask & (1ULL << (sig - 1))) continue;
        u64 h = sig_action_handler(m, sig);
        int ign = h == GSIG_IGN ||
                  (h == GSIG_DFL && (sig == SIGCHLD || sig == SIGWINCH ||
                                     sig == SIGURG || sig == SIGCONT));
        /* An ignored signal ends no wait -- unless this thread is traced
         * and no stop has been through it yet: the kernel queues it for a
         * tracee (sig_ignored), the wait it lands in returns to get_signal,
         * and the tracee stops for it there. Waited through instead, it
         * stopped nobody: a tracer's wait for that stop never ended. */
        if (ign && !(g_ptrace_active && sigq_unstopped(sig))) continue;
        return 1;
    }
    return 0;
}

/* Is a signal that will KILL this process waiting: unblocked, at SIG_DFL, and
 * default-terminate. What a killable wait -- the vfork parent's, whose
 * kernel counterpart wait_for_completion_killable ends for a fatal signal and
 * nothing else, and execve's de_thread (sys_proc.c) -- looks at. The number,
 * or 0. */
int sig_pending_fatal(struct Machine *m) {
    sigq_sync();
    for (int sig = 1; sig <= 64; sig++) {
        if (!sigq_pend(sig)) continue;
        if (g_tls.sigmask & (1ULL << (sig - 1))) continue;
        if (sig_action_handler(m, sig) == GSIG_DFL && sig_default_terminates(sig))
            return sig;
    }
    return 0;
}

/* ---- de_thread: the signals of the threads an execve dismantles ----------
 *
 * A kernel's de_thread SIGKILLs every other thread and waits for them, and
 * the signals sent meanwhile go where they would go to any thread group with
 * dying members: a fatal one kills the group, execve and all (complete_signal
 * makes it group-wide); a process-directed one is dequeued by a thread that is
 * not dying -- the exec'ing one -- and the new image receives it; one aimed
 * at a dying thread dies with it. Here a thread parked at the rendezvous
 * would otherwise go on capturing whatever the host delivered to it, and a
 * victim's capture ring ends with the victim. So a parked thread holds
 * blocked, host-side, every signal but those that would kill the process
 * (sig_park_mask): the host then routes a process-directed signal to a thread
 * that is not parked, as the kernel's wants_signal would, and the fatal ones
 * still land somewhere that acts on them.
 *
 * What a thread had already captured when it parked is handed over
 * (sig_handover_give): a victim's entries except the ones tkill/tgkill aimed
 * at it (SI_TKILL, the one thread-directed kind a siginfo tells apart), and
 * the whole ring of an exec'ing thread that is not the main one -- in the
 * kernel it becomes the leader and keeps its own pending signals, where here
 * the main thread carries on in its place. The main thread takes them into
 * its own ring once the new image is its (sig_handover_take). */
void sig_park_mask(struct Machine *m) {
    u64 keep = 0;   /* guest signals that would kill: left to the host */
    for (int sig = 1; sig <= 64; sig++)
        if (!(g_tls.sigmask & (1ULL << (sig - 1))) &&
            sig_action_handler(m, sig) == GSIG_DFL && sig_default_terminates(sig))
            keep |= 1ULL << (sig - 1);
    host_set_mask(sig_set_to_host(~keep));
}

/* ...and an exec'ing thread that has handed its image over: it is gone as far
 * as the guest is concerned (in the kernel its tid is), so nothing more of the
 * guest's is to land on it -- the fatal signals included, which the main
 * thread, parked, is there to take. */
void sig_quiet_mask(void) {
    host_set_mask(sig_set_to_host(~0ULL));
}

static PendSig *dt_hand;           /* handed over, oldest first */
static int dt_hand_n, dt_hand_cap;
static char dt_hand_lk;            /* victims give at once: a spin flag */

static void dt_hand_add(const PendSig *p) {   /* caller holds dt_hand_lk */
    if (dt_hand_n == dt_hand_cap) {
        int nc = dt_hand_cap ? dt_hand_cap * 2 : 32;
        void *nb = realloc(dt_hand, (size_t)nc * sizeof *dt_hand);
        if (!nb) return;   /* dropped, as a full queue drops */
        dt_hand = nb;
        dt_hand_cap = nc;
    }
    dt_hand[dt_hand_n++] = *p;
}

/* Take one of the host's pending signals in `set` (host numbers) without
 * waiting: the signal, or <= 0. Raw, with a raw 8-byte set, because a libc's
 * sigset_t cannot always spell the RT signals (Bionic's 32-bit one); and a
 * zero timeout is zero whether the kernel reads it as two 32-bit words or two
 * 64-bit ones. The host takes its own queue first (dequeue_signal). */
static int host_take_pending(u64 set, siginfo_t *si) {
    u64 zero[2] = { 0, 0 };
    return (int)syscall(SYS_rt_sigtimedwait, &set, si, zero, (size_t)8);
}

/* ...or wait for one, up to `ns` nanoseconds (< 0: for as long as it takes).
 * A 32-bit host's plain SYS_rt_sigtimedwait takes its timeout as a pair of
 * 32-bit words, which a struct timespec with a 64-bit tv_sec (-D_TIME_BITS=64,
 * the Makefile's) is not: it read the two halves of tv_sec, which are 0 and 0
 * for anything under a second, and the wait returned EAGAIN at once. The
 * time64 call takes the 64-bit pair; a kernel older than 5.1 has none, and
 * the 32-bit pair it does take is built for it instead. */
static long host_sigtimedwait(u64 set, siginfo_t *si, s64 ns) {
#if defined(SYS_rt_sigtimedwait_time64) && __SIZEOF_LONG__ == 4
    struct { s64 tv_sec, tv_nsec; } ts = { ns / 1000000000, ns % 1000000000 };
    long r = syscall(SYS_rt_sigtimedwait_time64, &set, si, ns < 0 ? NULL : (void *)&ts,
                     (size_t)8);
    if (r >= 0 || errno != ENOSYS) return r;
    s64 sec = ns / 1000000000;
    struct { s32 tv_sec, tv_nsec; } t32 = { sec > INT32_MAX ? INT32_MAX : (s32)sec,
                                            (s32)(ns % 1000000000) };
    return syscall(SYS_rt_sigtimedwait, &set, si, ns < 0 ? NULL : (void *)&t32, (size_t)8);
#else
    struct timespec ts = { host_sec(ns / 1000000000), (long)(ns % 1000000000) };
    return syscall(SYS_rt_sigtimedwait, &set, si, ns < 0 ? NULL : &ts, (size_t)8);
#endif
}

void sig_handover_give(int all) {
    u64 prev = host_block_all();   /* the ring's producer */
    sigq_sync();
    while (__atomic_test_and_set(&dt_hand_lk, __ATOMIC_ACQUIRE)) ;
    /* Given, and so gone from here: the thread's exit would otherwise hand
     * the same ones back to the process a second time (sig_thread_exit). */
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t))
        if (all || !sigq[t].thr) {
            dt_hand_add(&sigq[t]);
            sigq_take(t);
        }
    /* The exec'ing thread's signals the host holds for it -- blocked ones,
     * which never reach the ring -- are the new image's as well: the
     * kernel's exec'ing thread keeps its own pending set. (The process's
     * shared ones come along too, which only moves them to where they would
     * have been delivered anyway.) */
    if (all) {
        siginfo_t si;
        int hs;
        while ((hs = host_take_pending(sig_set_to_host(~0ULL), &si)) > 0) {
            PendSig p;
            pendsig_from_host(&p, hs, &si);
            if (hs == SIGCHLD && !sig_chld_notice(&p, &si)) continue;   /* no guest's */
            dt_hand_add(&p);
        }
    }
    __atomic_clear(&dt_hand_lk, __ATOMIC_RELEASE);
    host_set_mask(prev);
}

/* The host's thread-private pending set for the calling thread: /proc's
 * SigPnd, the one place it is told apart from the process's shared set. 0
 * where it cannot be read. */
static u64 host_private_pending(void) {
    u64 v = 0;
    char line[128];
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    FILE *f = fopen("/proc/thread-self/status", "re");
    if (!f) {   /* a kernel older than thread-self (3.17) */
        snprintf(line, sizeof line, "/proc/self/task/%d/status", (int)g_tls.tid);
        f = fopen(line, "re");
    }
    if (f) {
        while (fgets(line, sizeof line, f))
            if (!strncmp(line, "SigPnd:", 7)) { v = strtoull(line + 7, NULL, 16); break; }
        fclose(f);
    }
    fdwin_leave();
    return v;
}

/* The main thread taking over from an exec'ing sibling: what was sent to IT
 * -- by tkill/tgkill or a timer of its own, and still in its ring, or held by
 * the host for it while blocked -- was sent to the old leader, which the
 * kernel kills, and a dying thread's own signals die with it. The process's
 * shared ones stay. */
void sig_leader_takeover(void) {
    u64 prev = host_block_all();
    sigq_sync();
    for (int t = sigq_tail; t != sigq_head; t = sigq_next(t))
        if (sigq[t].thr) sigq_take(t);   /* moves the older ones up */
    /* Taken one at a time, each by its own number: the host dequeues a
     * thread's own queue before the process's, so a signal in both loses
     * only its private instance. Bounded, in case the file reads stale. */
    for (int round = 0; round < 256; round++) {
        u64 pend = host_private_pending() & sig_set_to_host(~0ULL);
        if (!pend) break;
        siginfo_t si;
        host_take_pending(pend & -pend, &si);
    }
    host_set_mask(prev);
}

void sig_handover_take(void) {
    u64 prev = host_block_all();
    while (__atomic_test_and_set(&dt_hand_lk, __ATOMIC_ACQUIRE)) ;
    for (int i = 0; i < dt_hand_n; i++) sigq_push(&dt_hand[i], NULL);
    dt_hand_n = 0;
    __atomic_clear(&dt_hand_lk, __ATOMIC_RELEASE);
    host_set_mask(prev);
}

/* One PendSig as the 128-byte guest siginfo rt_sigtimedwait hands back. */
static int pendsig_to_guest(CPU *c, const PendSig *p, u64 info_va) {
    u8 si[128];
    siginfo_to_guest(si, p->signo, p);
    return copy_to_guest(c, info_va, si, sizeof si) < 0 ? -EFAULT : 0;
}

/* rt_sigtimedwait: consume one pending signal from `set` without running its
 * handler, as sigwait/sigwaitinfo do. The guest keeps the waited signals
 * blocked (the POSIX contract), and since the guest's mask is the host
 * thread's they wait in the KERNEL's pending set -- so the kernel's own
 * rt_sigtimedwait does the waiting, with everything that comes with it: the
 * waited set is held blocked for the duration (do_sigtimedwait does that, so
 * a signal the guest left unblocked is dequeued here rather than delivered),
 * a process-directed signal is dequeued from the shared set whichever thread
 * it was aimed at, and the wait sleeps rather than polls. The ring is asked
 * first, for what was captured while deliverable and blocked since (or is a
 * number the emulator's nets own, which never reaches the kernel's set): a
 * set made only of those is polled in short naps, as everything used to be.
 * -EAGAIN on timeout; -EINTR when a caught signal interrupted the wait (the
 * run loop delivers it), or when a call-out to a run-loop safepoint did
 * (execve's de_thread), which is invisible to the guest via the dispatcher's
 * restart. timeout_ns < 0 waits forever. */
s64 sig_timedwait(CPU *c, u64 set, u64 info_va, s64 timeout_ns) {
    struct Machine *m = c->m;
    set &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
    u64 hset = sig_set_to_host(set);
    struct timespec dl;
    int synced = 0;
    if (timeout_ns > 0) {
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec = host_sec((s64)dl.tv_sec + timeout_ns / 1000000000);
        dl.tv_nsec += (long)(timeout_ns % 1000000000);
        if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
    }
    /* What was sent before the call is there to be found, in the kernel's
     * order (sig_chld_sync): a wait that does not sleep needs no second look. */
    if (((hset | g_tls.sigmask) & (1ULL << (SIGCHLD - 1))) && sig_chld_sync() && timeout_ns == 0)
        synced = 2;
    for (;;) {
        sigq_sync();
        int t = sigq_pick(set);   /* in the kernel's order, as dequeue_signal */
        if (t >= 0) {
            PendSig p = sigq[t];
            sigq_take(t);
            if (sig_jc_flushed(&p)) continue;   /* never pending, to the kernel */
            if (info_va && pendsig_to_guest(c, &p, info_va) < 0) return -EFAULT;
            return p.signo;
        }
        /* Nothing from `set` in the ring: a caught signal that arrived makes
         * the kernel return EINTR -- mirror that when the ring holds another
         * deliverable signal, so the run loop can deliver it. */
        if (g_sig_npend && sig_pending_deliverable(m)) return -EINTR;
        /* Called out to a run-loop safepoint (execve's de_thread): stop waiting
         * and go there. This is the loop that made a libc SIGEV_THREAD timer
         * helper look permanently parked. */
        if (guest_stop_pending(m)) return -EINTR;
        /* ...and for a tracer's kick, which the boundary serves: an attach's
         * SIGSTOP ends the kernel's wait with EINTR once its stop is over (a
         * sigtimedwait is never restarted), a seize ends none -- the kick's
         * EINTR is ours, and the call is restarted with what is left of its
         * timeout (syscall_wait_begin_ns). Waited through, the attach stop
         * never came. */
        if (g_ptrace_kick) return -EINTR;
        /* ...and a sibling's fork holding the group (sys_proc.c,
         * fork_quiesce): held here, and on waiting after it, what the hold
         * took off the deadline included. */
        fork_gate_pass(m);
        /* What is left of the timeout. */
        s64 left = timeout_ns;
        if (timeout_ns > 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            left = ((s64)dl.tv_sec - now.tv_sec) * 1000000000LL + (dl.tv_nsec - now.tv_nsec);
            if (left <= 0) {
                if (synced != 1) return -EAGAIN;
                synced = 2;   /* (the one look past the deadline, below) */
                left = 0;
            }
        }
        if (!hset) {
            /* Only numbers the ring serves: poll it. */
            if (timeout_ns == 0) return -EAGAIN;
            struct timespec nap = { 0, 2 * 1000 * 1000 };
            nanosleep(&nap, NULL);
            continue;
        }
        siginfo_t hsi;
        memset(&hsi, 0, sizeof hsi);
        long r = host_sigtimedwait(hset, &hsi, left);
        if (r > 0) {
            PendSig p;
            pendsig_from_host(&p, (int)r, &hsi);
            /* What the host's SIGCHLD is to the guest (sig_chld_notice): none
             * at all, and the wait goes on, or a clone child's own signal --
             * this wait's, or the process's, where the kernel would have
             * sent it. */
            if (r == SIGCHLD && !sig_chld_notice(&p, &hsi)) continue;
            if (p.signo != (int)r && r == SIGCHLD && !(set & (1ULL << (p.signo - 1)))) {
                u64 prev = host_block_all();
                rq_put(&p);
                host_set_mask(prev);
                continue;
            }
            if (info_va && pendsig_to_guest(c, &p, info_va) < 0) return -EFAULT;
            return p.signo;
        }
        if (errno == EAGAIN) {
            /* Unless the watcher had one in hand: one more look, which does
             * not wait. */
            if (synced || !((hset | g_tls.sigmask) & (1ULL << (SIGCHLD - 1))) ||
                !sig_chld_sync())
                return -EAGAIN;
            synced = 1;
            continue;
        }
        if (errno != EINTR) return -errno;
        /* A handler of ours ran (the capture handler, a net, the kick): back to
         * the top, where the ring and the call-out are looked at. A caught
         * signal the guest cannot take yet (blocked, or nothing to run) is
         * not an interruption a kernel would report, so the wait goes on. */
    }
}

void guest_terminate_by_signal(CPU *c, int sig) {
    diag_death(c);                       /* ring, profile, JIT statistics */
    robust_list_exit_group(c);           /* every thread's robust futexes:
                                          * OWNER_DIED, as at any death */
    vfork_child_flush(c);                /* a vfork child's writes reach its
                                          * parent at its death too (exit_mm) */
    /* Report the WIFSIGNALED death to the tracer(s) (a no-op when untraced):
     * the pre-exit PTRACE_EVENT_EXIT under TRACEEXIT, then the terminal status
     * word -- for every traced thread of this process, since the signal kills
     * them all without their own exit paths running. Without this a tracer
     * that is not our host parent (strace -p / a followed child) never learns
     * we died and its wait4 poll hangs. A death by signal is get_signal's,
     * outside any call, whatever call it ends: its exit stop shows what the
     * thread has outside one -- -1, or what a tracer wrote at the signal's
     * own stop, the two being one get_signal (ptrace.h). */
    ptrace_leave_syscall();
    ptrace_report_exit_stop(c, sig & 0x7f);
    ptrace_report_exit_group(sig & 0x7f);
    ptrace_tracer_exit();                /* a tracer's tracees: detached, or
                                          * killed under PTRACE_O_EXITKILL */
    proctab_unregister();                /* our registry slot: a zombie's */
    sembroker_exit(c->m);                /* apply SEM_UNDO now, not at the
                                          * broker's reclaim tick */
    ptrace_wake_waiters();               /* wake a parent polling in wait4 */
    tmpfs_session_leave();               /* the session's last process: its
                                          * emulated tmpfs. Only the end itself
                                          * may follow (path.c) */
    /* Restore the host default and re-raise so the real parent also sees the same
     * WIFSIGNALED status (the guest default action really is terminate). */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_DFL;
    sigaction(sig, &sa, NULL);
    sigset_t ss;
    sigemptyset(&ss);
    sigaddset(&ss, sig);
    sigprocmask(SIG_UNBLOCK, &ss, NULL);
    raise(sig);
    _exit(128 + sig);
}

/* Is `pc` on an rt_sigreturn trampoline, about to make the call: at its
 * `mov x8, #139` with the `svc #0` next, or at an `svc #0` with x8 already
 * 139? Ours (the page a handler with no SA_RESTORER returns to), or any of
 * the guest's own -- a restorer SA_RESTORER names, musl's __restore_rt and
 * Bionic's among them, which are the same two instructions.
 *
 * A signal is not delivered there: the trampoline runs to its sigreturn, and
 * a signal that arrives while a handler is returning is delivered after the
 * sigreturn, into the context it restores. A kernel may deliver at either
 * point -- a signal that arrives on the handler's way out, at the
 * trampoline's first instruction, is delivered right there, with the frame's
 * pc pointing at it -- but on a kernel that takes an interrupt landing in a
 * two-instruction window, and here it is the rule: the trampoline is a block
 * of its own, so any signal pending when a handler returns is found at its
 * entry. And an unwinder cannot step through such a frame. libgcc's
 * aarch64 fallback (linux-unwind.h, which is what finds the frame, the
 * trampoline having no CFI -- the kernel's vDSO one has none either)
 * recognizes the code at a frame's return address and reads an rt_sigframe
 * at that frame's CFA; for the frame the outer handler's sigcontext
 * describes, the one whose pc IS the trampoline, the CFA it has is the
 * sigcontext's own address, not the outer rt_sigframe's, and what it reads
 * as saved registers is the middle of the inner frame. A pthread_cancel
 * unwinding out of the inner handler then jumped to garbage -- a guest
 * SIGSEGV in uw_frame_state_for, one run in ten under load, in any program
 * whose handler returns while another signal is on its way.
 *
 * The postponement is at most the two instructions, and ends at an SVC,
 * where the run loop is always back: a delivery waits for the sigreturn, and
 * never for anything that could block. */
#define TRAMP_MOV_X8 0xd2801168u     /* mov x8, #139 */
#define TRAMP_MOV_W8 0x52801168u     /* mov w8, #139 */
#define TRAMP_SVC    0xd4000001u     /* svc #0 */
int sig_on_trampoline(CPU *c, u64 pc) {
    u64 t = c->m->sigtramp_va;
    if (t && pc - t < 8) return 1;
    u32 w[2];
    size_t n = copy_from_guest_look(c, w, pc, sizeof w);
    if (n >= 4 && w[0] == TRAMP_SVC) return c->x[8] == 139;
    return n == 8 && (w[0] == TRAMP_MOV_X8 || w[0] == TRAMP_MOV_W8) && w[1] == TRAMP_SVC;
}

/* get_signal found no handler to run: the mask a sigsuspend or a p-variant
 * wait installed for its sleep goes back (the kernel's restore_saved_sigmask)
 * before the call is restarted -- which installs it again -- or answers
 * EINTR. Only a handler's frame used to give it back: a stop that ended with
 * the signal suppressed, or ignored after all, left the wait's mask in place,
 * the restarted call took it for the caller's own, and the caller's mask was
 * gone for good. */
static void sig_saved_mask_back(struct Machine *m) {
    if (!g_tls.have_saved_sigmask) return;
    guest_sigmask_set(g_tls.saved_sigmask);
    g_tls.have_saved_sigmask = 0;
    sig_sync_host_mask(m);
}

void sig_deliver_pending(CPU *c) {
    struct Machine *m = c->m;
    if (sig_on_trampoline(c, c->pc)) return;   /* after the sigreturn */
    /* get_signal's first business: a SIGCONT's notice (the real parent's
     * view, above). */
    if (UNLIKELY(__atomic_load_n(&m->jc_rp_notify, __ATOMIC_RELAXED))) jc_rp_notify();
    sigq_sync();
    while (sigq_tail != sigq_head) {
        /* get_signal's loop takes a job-control trap before each dequeue: a
         * trap_notify or an INTERRUPT that came during the last one's stop is
         * reported before the next signal is (ptrace_service_kick) -- and
         * before that, a SIGCONT's notice, which may have come during it. */
        if (UNLIKELY(__atomic_load_n(&m->jc_rp_notify, __ATOMIC_RELAXED))) jc_rp_notify();
        if (UNLIKELY(g_ptrace_kick)) ptrace_service_kick(c);
        if (UNLIKELY(__atomic_load_n(&m->jc_rp_notify, __ATOMIC_RELAXED))) jc_rp_notify();
        /* The kernel's next, of those not blocked -- none, and what is queued
         * waits for the unblock (the counts say so without a walk). */
        int pick = sigq_pick(~g_tls.sigmask);
        if (pick < 0) {
            sig_saved_mask_back(m);
            return;
        }
        PendSig p = sigq[pick];
        int sig = p.signo;
        sigq_take(pick);
        if (sig_jc_flushed(&p)) {       /* never pending, to the kernel */
            sig_taken_quietly(c, 0);
            continue;
        }
        /* What do_signal_stop asks of a stop signal's default action: that
         * a stop signal was the one taken (JOBCTL_STOP_DEQUEUED) and no
         * SIGCONT has come since -- during its signal-delivery stop, say. */
        int stop_taken = sig_is_stop(sig);
        u32 stop_gen = p.gen;

        /* ptrace signal-delivery stop: the tracer sees WSTOPSIG==sig and may
         * suppress it (return 0) or substitute another signal before it is
         * dispositioned. SIGKILL is never interceptable, and a signal a stop
         * has already handed on is not stopped for again. */
        if (UNLIKELY(g_ptrace_active) && !p.ptraced) {
            u8 si[128];
            siginfo_to_guest(si, sig, &p);
            u32 pre_stop = __atomic_load_n(&m->jc_contgen, __ATOMIC_ACQUIRE);
            int ns = ptrace_report_signal(c, sig, si);
            if (ns == 0) {                      /* suppressed by the tracer */
                sig_taken_quietly(c, 1);
                continue;
            }
            /* ptrace_signal marks a stop signal dequeued whatever the tracer
             * hands back (JOBCTL_STOP_DEQUEUED), so a stop signal it puts in
             * place of another stops all the same -- unless a SIGCONT came
             * while the stop lasted, which clears the mark. Judged by the
             * signal first taken, a SIGSTOP a tracer substituted for a
             * SIGUSR1 was dropped unseen. */
            stop_taken = 1;
            stop_gen = pre_stop;
            /* What the tracer left: its SETSIGINFO, or SI_USER from it for a
             * substitute (ptrace_signal). A signal the thread now blocks is
             * queued again, a fresh one that stops again once unblocked. */
            int thr = p.thr;
            pendsig_from_guest(&p, ns, si);
            p.thr = thr;
            sig = ns;
            if (g_tls.sigmask & (1ULL << (sig - 1))) {
                sigq_push_local(&p);
                continue;
            }
        }

        u64 h = sig_action_handler(m, sig);
        if (h == GSIG_IGN) { sig_taken_quietly(c, g_ptrace_active); continue; }
        if (h == GSIG_DFL) {
            /* A default-terminate signal: the process's death, performed here
             * -- robust futexes marked, registry slot and SEM_UNDO given
             * back, the WIFSIGNALED status reported to a tracer -- and then
             * the same death by the same signal, re-raised with the default
             * restored (does not return). */
            if (sig_default_terminates(sig))
                guest_terminate_by_signal(c, sig);
            /* A traced thread's stop is a group-stop its tracer is told of,
             * and it ends when the tracer resumes it -- unless the tracer is
             * gone, when it is the host stop below after all. An orphaned
             * process group stops for SIGSTOP alone (get_signal), which the
             * host's own stop would decide by itself. */
            /* A process a tracer holds threads of stops as the emulator's
             * group stop: the traced threads trap, the others park -- a host
             * stop would freeze the traced ones where their tracer cannot
             * reach them. An orphaned process group stops for SIGSTOP alone
             * (get_signal), which the host's own stop would decide by
             * itself. */
            if (sig_is_stop(sig) && ptrace_traced()) {
                if ((sig != SIGSTOP && pgrp_orphaned()) || !stop_taken ||
                    stop_gen != __atomic_load_n(&m->jc_contgen, __ATOMIC_ACQUIRE)) {
                    sig_taken_quietly(c, 1);
                    continue;
                }
                sig_jc_stop(c, sig);
                continue;
            }
            /* One the kernel ignores by default: nothing more is done with it
             * (get_signal). It used to be raised again with the host's own
             * default in place for a moment, which discards what the process
             * has pending of that number and what is sent meanwhile -- of
             * SIGCHLD the notice of another child's death, and with a clone
             * child's the signal of its own that it stands for. */
            if (sig_default_ignores(sig)) {   /* a SIGCONT continued as it
                                               * was sent */
                sig_taken_quietly(c, g_ptrace_active);
                continue;
            }
            /* A stop: let the host default apply. */
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = SIG_DFL;
            sigaction(sig, &sa, NULL);
            raise(sig);
            sig_host_update(m, sig);   /* stopped+continued: re-mirror */
            /* A stop is the kernel's too, whoever sent it; the rest it
             * discards as they are sent unless a tracer is to see them. */
            sig_taken_quietly(c, g_ptrace_active || sig_is_stop(sig));
            continue;
        }
        deliver_to_handler(c, sig, &p);
        return;   /* one at a time; the next check happens after sigreturn */
    }
    sig_saved_mask_back(m);
    sigq_lower_npend();
}

/* SECCOMP_RET_TRAP: SIGSYS to the guest, carrying the blocked syscall. It is
 * synchronous like a fault -- the guest is at the syscall it just attempted --
 * so it takes the same path, but with the _sigsys siginfo fields. The `data`
 * bits of the filter's return travel in si_errno, as the kernel puts them. */
void sig_deliver_seccomp_trap(CPU *c, int data, s32 nr) {
    struct Machine *m = c->m;
    int sig = SIGSYS;
    PendSig p;
    memset(&p, 0, sizeof p);
    p.signo = sig;
    p.code = SIG_SECCOMP_CODE;
    p.addr = c->pc;
    p.status = nr;
    p.err = data;   /* SECCOMP_RET_DATA -> si_errno, as the kernel does */
    if (UNLIKELY(g_ptrace_active)) {
        u8 si[128];
        siginfo_to_guest(si, sig, &p);
        int ns = ptrace_report_fault(c, sig, si);
        if (ns == 0) return;
        pendsig_from_guest(&p, ns, si);   /* as the tracer left it */
        sig = ns;
    }
    u64 h = sig_action_handler(m, sig);
    if (h > GSIG_IGN && !(g_tls.sigmask & (1ULL << (sig - 1)))) {
        g_tls.sc_ret_eintr = 0;
        deliver_to_handler(c, sig, &p);
        return;
    }
    /* No handler: the default action for SIGSYS is to terminate, and a filter
     * that traps a call the guest cannot survive means exactly that. */
    guest_terminate_by_signal(c, sig);
}

void sig_deliver_fault(CPU *c, int sig, int code, u64 addr) {
    struct Machine *m = c->m;
    /* Under ptrace, a synchronous fault is a signal-delivery stop first: the
     * tracer (gdb hitting a BRK software breakpoint, or catching a SIGSEGV) sees
     * it before any guest handler or the fatal default action, and may suppress
     * it (return 0 -> resume, e.g. after gdb steps over a breakpoint) or
     * substitute another signal. The caller's `code` already equals the intended
     * siginfo si_code (BRK->TRAP_BRKPT, SEGV perm->SEGV_ACCERR / else MAPERR,
     * align->1, undef->1). */
    PendSig p;
    memset(&p, 0, sizeof p);
    p.signo = sig;
    p.code = code;
    p.addr = addr;
    if (UNLIKELY(g_ptrace_active)) {
        u8 si[128];
        siginfo_to_guest(si, sig, &p);
        int ns = ptrace_report_fault(c, sig, si);
        if (ns == 0) return;              /* tracer suppressed: resume the guest */
        /* Delivered as the tracer left it: the fault's own siginfo, one it
         * set, or SI_USER from it for a substitute (ptrace_signal). */
        pendsig_from_guest(&p, ns, si);
        sig = ns;
    }
    u64 h = sig_action_handler(m, sig);
    if (h > GSIG_IGN && !(g_tls.sigmask & (1ULL << (sig - 1)))) {
        g_tls.sc_ret_eintr = 0;
        deliver_to_handler(c, sig, &p);
        return;
    }
    force_sig_fault(c, sig, p.code, p.addr);
}
