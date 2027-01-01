/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Signal mediation for traced tasks, and the reserved kick signal.
 *
 * Everything else in the monitor lets the guest's signals reach the guest's own
 * handlers untouched — that is the cheapest and most faithful thing to do. Two
 * signals cannot: SIGSYS, whose real disposition is the monitor's for the life
 * of the process, and the kick signal below. For those the guest's rt_sigaction
 * is answered from a mirror of what it asked for, and a delivery that is the
 * guest's (a kill(SIGSYS), a kick-numbered signal without our magic) is run
 * from that mirror by the handler that received it. A ptrace tracee cannot
 * work that way either: the kernel stops a traced task *before*
 * delivering any signal to it, lets the tracer see it, and lets the tracer
 * suppress it, substitute another, or read the registers at the point of the
 * fault. gdb is built out of exactly that: a breakpoint is a `brk` the tracer
 * poked into the text, and it reaches the tracer as a SIGTRAP stop.
 *
 * So while a task is traced we take its signals over: our handler is installed
 * for every catchable signal, mirroring the flags the guest asked for (so
 * restart semantics and SA_ONSTACK behave as the guest expects) and with every
 * other signal blocked while it works, the stop is reported, and only then is
 * the signal handed to the guest's own disposition — its handler, under the
 * mask the kernel would give it, or the default action emulated in place. A
 * signal that finds the thread in a call made from guest context is held back
 * until the call is over (ptrace.c, cng_pt_signal_frame). Leaving traced state
 * puts the guest's real dispositions back.
 *
 * The kick signal is separate and always installed: it is how a tracer reaches
 * a *running* task (PTRACE_ATTACH/SEIZE/INTERRUPT, a cooperative group-stop) and
 * how a process learns it has become a tracer. A guest-directed signal of the
 * same number is told apart by the magic in si_value and forwarded. A task
 * that holds the kick blocked is sent the stopping kind as a SIGSYS as well,
 * which the guest can never block (sigsys.c, sigsys_kick).
 */
#include "cng/monitor.h"
#include "cng/ptrace.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/uapi.h"

#define PT_NSIG 64

#define SIG_KILL_  9
#define SIG_STOP_  19
#define SIG_CHLD_  17
#define SIG_TRAP_  5
#define SIG_CONT_  18

/* Kernel struct sigaction for AArch64 (generic layout). */
struct pt_ksigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    cng_sigset_t mask;
};

extern void cng_sigrestore(void); /* monitor/sig.S */

/* What the guest asked for, per signal. Ordinary memory: dispositions are
 * inherited across fork exactly like this table is, and the emulated execve
 * resets both together (cng_pt_sig_exec_reset). */
static struct pt_ksigaction g_disp[PT_NSIG + 1];
static unsigned char g_disp_set[PT_NSIG + 1];
/* Our handler is currently installed for this signal (this process). */
static unsigned char g_hooked[PT_NSIG + 1];

static int sig_default_ignores(int s) {
    return s == SIG_CHLD_ || s == SIG_CONT_ || s == 23 /*URG*/ ||
           s == 28 /*WINCH*/;
}
/* Would the kernel throw such a signal away as it is sent (unless blocked)? */
static int sig_ignored_by(int s, const struct pt_ksigaction *a) {
    return a->handler == (void *)1 || (!a->handler && sig_default_ignores(s));
}
static int sig_default_stops(int s) {
    return s == SIG_STOP_ || s == 20 || s == 21 || s == 22;
}
/* A signal we must never take over: SIGKILL/SIGSTOP cannot be caught, and
 * SIGSYS is the monitor's own. */
static int sig_reserved(int s) {
    return s == SIG_KILL_ || s == SIG_STOP_ || s == CNG_SIGSYS;
}

static long sys_rt_sigaction(int s, const struct pt_ksigaction *a,
                             struct pt_ksigaction *o) {
    return CNG_SYS(__NR_rt_sigaction, s, a, o, sizeof(cng_sigset_t), 0, 0);
}

/* Every signal but SIGSYS held off, the mask it was into *was. */
static void sig_hold(cng_sigset_t *was) {
    cng_sigset_t all;
    all.sig[0] = ~0UL & ~(1UL << (CNG_SIGSYS - 1));
    CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, &all, was, sizeof all, 0, 0);
}
static void sig_unhold(const cng_sigset_t *was) {
    CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, was, 0, sizeof *was, 0, 0);
}
/* One signal of `set` pending on this thread or, after those, on the process,
 * taken into *si: its number, or -EAGAIN when there is none. */
static long sig_take(unsigned long set, struct cng_ksiginfo *si) {
    static const struct cng_timespec now = {0, 0};
    cng_sigset_t s;
    s.sig[0] = set;
    return CNG_SYS(__NR_rt_sigtimedwait, &s, si, &now, sizeof s, 0, 0);
}
/* ...and put back: on this thread, or on the process. */
static void sig_give(int sig, struct cng_ksiginfo *si, int own) {
    if (own)
        CNG_SYS(__NR_rt_tgsigqueueinfo, sys_getpid(), sys_gettid(), sig, si, 0,
                0);
    else
        CNG_SYS(__NR_rt_sigqueueinfo, sys_getpid(), sig, si, 0, 0, 0);
}

/* A disposition of the kernel's changed for a reason of ours: an execve, a
 * tracer letting go. rt_sigaction discards what is pending of a signal that it
 * has ignored, which is the kernel's own rule for a process that asks for it
 * and for nothing else -- an execve drops a handler without a look at what is
 * pending, and so does the end of a trace, which changes no disposition at
 * all. What is pending is taken, then, and queued again behind the change: a
 * blocked signal is kept however it is disposed of, and everything is blocked
 * here. (What another thread has pending of its own is out of reach: nobody but
 * it can take that.) */
void cng_sig_set_keep(int sig, const void *act) {
    const struct pt_ksigaction *a = act;
    if (!sig_ignored_by(sig, a)) {
        sys_rt_sigaction(sig, a, 0);
        return;
    }
    cng_sigset_t was, pend;
    unsigned long bit = 1UL << (sig - 1);
    struct cng_ksiginfo si[2]; /* one of a thread's own, one of the process's */
    int n = 0;
    sig_hold(&was);
    pend.sig[0] = 0;
    CNG_SYS(__NR_rt_sigpending, &pend, sizeof pend, 0, 0, 0, 0);
    unsigned long own = pend.sig[0] & bit ? cng_sig_own_pending() : 0;
    if (pend.sig[0] & bit)
        while (n < 2 && sig_take(bit, &si[n]) == sig)
            n++;
    sys_rt_sigaction(sig, a, 0);
    for (int i = 0; i < n; i++)
        sig_give(sig, &si[i], i == 0 && (own & bit));
    sig_unhold(&was);
}

/* The other half: the guest's own rt_sigaction has `sig` ignored and the kernel
 * is not told, ours being the handler installed. What is pending goes. */
static void sig_discard(int sig) {
    cng_sigset_t was;
    struct cng_ksiginfo si;
    sig_hold(&was);
    while (sig_take(1UL << (sig - 1), &si) == sig)
        ;
    sig_unhold(&was);
}

/* The signals pending on this thread alone, for the thread that is to carry its
 * exec (execve.c): the thread lives on under the leader's id, and they with it,
 * where the leader's own go with the leader. Up to `max` of them; the number. */
int cng_sig_own_take(struct cng_ksiginfo *si, int max) {
    unsigned long own;
    int n = 0;
    while (n < max && (own = cng_sig_own_pending()) != 0) {
        /* A thread's own are taken before the process's, so one of a set all
         * of which it has pending is its own. */
        if (sig_take(own, &si[n]) <= 0)
            break;
        n++;
    }
    return n;
}
void cng_sig_own_give(struct cng_ksiginfo *si, int n) {
    for (int i = 0; i < n; i++)
        sig_give(si[i].signo, &si[i], 1);
}

int cng_pt_sig_default(int sig) {
    return sig < 1 || sig > PT_NSIG || !g_disp_set[sig] || !g_disp[sig].handler;
}

int cng_pt_sig_sa_restart(int sig) {
    void *h = g_disp_set[sig] ? g_disp[sig].handler : 0;
    /* A disposition of ignore (explicit or by default) never interrupts a
     * syscall; our handler would, so the kernel is asked to restart it. */
    return !h || h == (void *)1 || (g_disp[sig].flags & CNG_SA_RESTART) != 0;
}

/* ---- delivering a signal to the guest's own disposition ---- */

/* Die the way the default action would, after telling the tracer: its
 * PTRACE_EVENT_EXIT stop first, if it asked for one (do_exit's ptrace_event,
 * with the signal as the exit code -- it used to be skipped, the death
 * reported with no stop before it), on the frame the signal was taken on.
 * Not for SIGKILL, which stops for nothing. Restores the real disposition and
 * re-raises, so the parent's wait sees WIFSIGNALED with the right signal
 * rather than a synthetic exit code. */
static void pt_die_by_signal(int sig, struct cng_ucontext *uc) {
    if (uc && sig != SIG_KILL_)
        cng_pt_exit_stop(cng_pt_uregs(uc), sig);
    cng_pt_group_exit(sig);
    cng_pt_exit_report(sig);
    struct pt_ksigaction dfl;
    memset(&dfl, 0, sizeof dfl);
    sys_rt_sigaction(sig, &dfl, 0);
    unsigned long unblock = 1UL << (sig - 1);
    CNG_SYS(__NR_rt_sigprocmask, 1 /*SIG_UNBLOCK*/, &unblock, 0,
            sizeof(cng_sigset_t), 0, 0);
    CNG_SYS(__NR_tgkill, sys_getpid(), sys_gettid(), sig, 0, 0, 0);
    /* A blocked-or-ignored corner: leave no doubt about the outcome. */
    CNG_SYS(__NR_exit_group, sig & 0x7f, 0, 0, 0, 0, 0);
}

/* Run the guest's disposition for `sig` now that the tracer has approved it
 * (or there is none to ask). Reached from three handlers of ours standing in
 * for the guest's: the trace hook, the kick handler forwarding a guest-directed
 * signal of its number, and the SIGSYS handler for a SIGSYS that is not a
 * seccomp trap. */
static void pt_deliver_to_guest(int sig, cng_siginfo_t *si, void *ucv) {
    struct cng_ucontext *uc = ucv;
    void *h = g_disp_set[sig] ? g_disp[sig].handler : 0;
    unsigned long flags = g_disp_set[sig] ? g_disp[sig].flags : 0;
    unsigned long smask = g_disp_set[sig] ? g_disp[sig].mask.sig[0] : 0;
    /* With no handler to run, a call the signal cut short is made again
     * (cng_pt_restart_settle); a handler decides it by its SA_RESTART. */
    if (h == (void *)1) { /* SIG_IGN */
        cng_pt_restart_settle(uc, 0, 0);
        return;
    }
    if (!h) {           /* SIG_DFL */
        if (sig_default_ignores(sig)) {
            cng_pt_restart_settle(uc, 0, 0);
            return;
        }
        if (sig_default_stops(sig)) {
            /* do_signal_stop: a group stop, which a traced thread's tracer
             * sees -- after the signal's own stop, for a signal the tracer
             * let through or substituted. */
            if (cng_pt_active())
                cng_pt_group_stop(uc, sig);
            cng_pt_restart_settle(uc, 0, 0);
            return;
        }
        pt_die_by_signal(sig, uc);
        return;
    }
    cng_pt_restart_settle(uc, 1, flags);
    cng_pt_take_requests(uc, -1); /* the handler may not come back */
    /* What get_signal() does on the way to a handler. SA_RESETHAND puts the
     * default back before the handler runs, so a second arrival takes the
     * default action — and the mirror is the only record there is of it here,
     * since the real disposition is ours. The handler then runs under the mask
     * the kernel would have computed: the guest's own (the frame's, which
     * sigreturn restores) plus sa_mask plus the signal itself unless
     * SA_NODEFER — except SIGSYS, which is never blocked (a masked seccomp
     * SIGSYS force-kills), so a SIGSYS handler is re-enterable by another
     * kill(SIGSYS) where the kernel would have queued it. The live mask until
     * here was whichever of our handlers the signal reached: right already for
     * the trace hook, which mirrors the guest's flags and mask into the real
     * sigaction, and everything-blocked for the other two. */
    if (flags & CNG_SA_RESETHAND) {
        g_disp_set[sig] = 0;
        memset(&g_disp[sig], 0, sizeof g_disp[sig]);
    }
    unsigned long m = uc->uc_sigmask.sig[0] | smask;
    if (!(flags & CNG_SA_NODEFER))
        m |= 1UL << (sig - 1);
    m &= ~(1UL << (CNG_SIGSYS - 1));
    CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, &m, 0, sizeof m, 0, 0);
    if (flags & CNG_SA_SIGINFO)
        ((void (*)(int, cng_siginfo_t *, void *))h)(sig, si, uc);
    else
        ((void (*)(int))h)(sig);
}

/* A SIGSYS that is not a seccomp trap — kill(2), tgkill, sigqueue, whoever —
 * reaching the monitor's handler, which owns the real disposition of SIGSYS
 * for the life of the process. It used to be swallowed there: the signal was
 * consumed and nothing happened, where the kernel's default action for SIGSYS
 * is a core dump and a guest may have installed a handler or SIG_IGN through
 * rt_sigaction (answered from the mirror, see cng_pt_sigaction). Delivered the
 * way the trace hook delivers any other signal: a traced task reports the
 * signal-delivery-stop first and the tracer may suppress or substitute it. */
static int pt_report(int sig, cng_siginfo_t *si, struct cng_ucontext *uc,
                     int deliver, int *dsig, cng_siginfo_t *dsi);

void cng_pt_deliver_sigsys(cng_siginfo_t *si, void *ucv) {
    struct cng_ucontext *uc = ucv;
    struct cng_uregs *r = cng_pt_uregs(uc);
    cng_pt_set_frame(r, uc);
    cng_pt_hold_requests(); /* as pt_trace_handler does around its stop */
    cng_sig_in_handler(1);
    cng_pt_signal_frame(uc, CNG_SIGSYS, si); /* never held: put back only */
    int dsig = CNG_SIGSYS;
    cng_siginfo_t dsi;
    int run = pt_report(CNG_SIGSYS, si, uc,
                        cng_pt_report_signal(r, CNG_SIGSYS, si),
                        &dsig, &dsi);
    cng_sig_in_handler(-1);
    if (cng_sig_take_deferred())
        cng_pt_sigsys_kick(uc, 0);
    if (run)
        pt_deliver_to_guest(dsig, run == 2 ? &dsi : si, uc);
    else
        cng_pt_restart_settle(uc, 0, 0);
}

/* ---- our handler for a traced task's signals ---- */

/* The handler's own work, up to the guest's disposition: 1 when that is to
 * run with the signal as it came, 2 with the tracer's substitute (`*dsig`,
 * `*dsi`), 0 when nothing is delivered. */
static int pt_trace_report(int sig, cng_siginfo_t *si, struct cng_ucontext *uc,
                           int *dsig, cng_siginfo_t *dsi) {
    struct cng_uregs *r = cng_pt_uregs(uc);
    cng_pt_set_frame(r, uc);

    /* Our own single-step breakpoint, not a guest SIGTRAP: report the step
     * (which also unwinds the planted instruction, so a tracer reading the text
     * back never sees it). */
    if (sig == SIG_TRAP_ && cng_pt_step_hit(r->pc)) {
        cng_pt_step_report(r);
        return 0;
    }
    /* A sibling's step breakpoint: the text is shared, so a thread that runs
     * through the instruction a stepping thread is about to reach traps on
     * it, and it is neither a guest SIGTRAP nor this task's step. The kernel,
     * stepping in hardware, has no such word in the text at all. Wait for the
     * stepping task to take it back — it does so at its very next stop — and
     * resume at the same pc, which then executes the original instruction. */
    if (sig == SIG_TRAP_ && cng_pt_step_shared(r->pc, 0)) {
        while (cng_pt_step_shared(r->pc, 0))
            CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    /* Let through already, at the stop it was queued after (pt_send_stop):
     * the guest's disposition runs, and nothing is reported again. */
    if (cng_pt_nostop(sig))
        return 1;
    return pt_report(sig, si, uc, cng_pt_report_signal(r, sig, si), dsig, dsi);
}

/* What ptrace_signal does with the signal a stop returns, `deliver`: 0, the
 * tracer suppressed it; the stop's own, delivered as it came (1); another,
 * the tracer's substitute, delivered in its place (2, `*dsig` and `*dsi`)
 * with the siginfo the kernel gives one -- SI_USER from the tracer -- by its
 * own disposition, with no stop of its own: it is not stopped for again, and
 * a stop signal's default action makes the group stop. One the thread holds
 * blocked is queued for later instead, and is stopped for when it comes. The
 * substitute used to be raised: stopped for a second time, and a SIGSTOP
 * stopped the process for real, which its tracer then waited for forever. */
static int pt_report(int sig, cng_siginfo_t *si, struct cng_ucontext *uc,
                     int deliver, int *dsig, cng_siginfo_t *dsi) {
    (void)si;
    if (deliver == 0)
        return 0; /* suppressed by the tracer */
    if (deliver == sig)
        return 1;
    memset(dsi, 0, sizeof *dsi);
    dsi->si_signo = deliver;
    dsi->si_code = 0; /* SI_USER */
    ((int *)&dsi->_u)[0] = (int)cng_pt_tracer_pid();
    ((int *)&dsi->_u)[1] = (int)cng_remap_uid((unsigned)sys_getuid());
    *dsig = deliver;
    if (deliver < 1 || deliver > PT_NSIG)
        return 0;
    if (deliver != SIG_KILL_ && deliver != SIG_STOP_ &&
        (uc->uc_sigmask.sig[0] & (1UL << (deliver - 1)))) {
        CNG_SYS(__NR_rt_tgsigqueueinfo, sys_getpid(), sys_gettid(), deliver,
                dsi, 0, 0);
        return 0;
    }
    return 2;
}

/* A ptrace request carried by SIGSYS that lands while this handler does its
 * own work is left for it (sigsys.c, sigsys_kick), and taken here on the
 * frame, which is the guest's — before the guest's handler, which may never
 * come back. */
static void pt_trace_handler(int sig, cng_siginfo_t *si, void *ucv) {
    struct cng_ucontext *uc = (struct cng_ucontext *)ucv;
    cng_pt_hold_requests();
    cng_sig_in_handler(1);
    /* Where it landed first: held back for the end of a call the thread is
     * in from guest context, or put back onto the guest's own registers
     * (cng_pt_signal_frame). */
    if (cng_pt_signal_frame(uc, sig, si)) {
        cng_sig_in_handler(-1);
        return;
    }
    int dsig = sig;
    cng_siginfo_t dsi;
    int run = pt_trace_report(sig, si, uc, &dsig, &dsi);
    cng_sig_in_handler(-1);
    if (cng_sig_take_deferred())
        cng_pt_sigsys_kick(uc, 0);
    if (run)
        pt_deliver_to_guest(dsig, run == 2 ? &dsi : si, uc);
    else
        cng_pt_restart_settle(uc, 0, 0);
}

/* ---- the kick signal ---- */

/* Which signal number the kick actually uses. SIGRTMAX is the intent (glibc
 * claims SIGRTMIN..+2 and Go preempts with SIGURG, so the top of the range is
 * the quietest slot), but it has to be *deliverable*: qemu-user reserves the
 * host's top real-time signals for itself and refuses to queue the guest's, so
 * the number is probed downwards at startup rather than assumed. Chosen once,
 * before the guest can fork, so every process in the session agrees. */
int cng_g_kicksig = CNG_PT_KICKSIG;
int cng_g_kick_live;
static volatile int g_kick_seen;

/* The kick's handler is entered with SIGSYS blocked too, which every other of
 * ours leaves open, and opens it here, first thing. A request by SIGSYS that
 * landed in front of this would come back by a sigreturn, and the sleep the
 * kick has cut short could not be gone on with (ptrace.c, pt_again): one sent
 * before the handler `holds` them off is taken out, what it asks being in the
 * link for this handler to find. Any other SIGSYS -- an exec's, to end this
 * thread, or the guest's -- is queued again, and lands. */
static void pt_open_sigsys(int holds) {
    unsigned long sys = 1UL << (CNG_SIGSYS - 1);
    if (holds) {
        struct cng_ksiginfo q;
        struct cng_timespec now = {0, 0};
        memset(&q, 0, sizeof q);
        if (CNG_SYS(__NR_rt_sigtimedwait, &sys, &q, &now, 8, 0, 0) ==
                CNG_SIGSYS &&
            !(q.code == -1 /*SI_QUEUE*/ && (int)q.rest[1] == CNG_PT_KICK_ATTACH))
            CNG_SYS(__NR_rt_tgsigqueueinfo, sys_getpid(), sys_gettid(),
                    CNG_SIGSYS, &q, 0, 0);
    }
    CNG_SYS(__NR_rt_sigprocmask, 1 /*SIG_UNBLOCK*/, &sys, 0, 8, 0, 0);
}

static void pt_kick_handler(int sig, cng_siginfo_t *si, void *ucv) {
    struct cng_ucontext *uc = (struct cng_ucontext *)ucv;
    /* si_code SI_QUEUE with one of our magics in si_value (offset 24, i.e.
     * _pad[1]) is ours; anything else is a guest-directed signal that happens
     * to use the same number, and must reach the guest untouched. */
    if (si->si_code == -1) {
        int magic = (int)si->_u._pad[1];
        /* Ours: its own work, where a request carried by SIGSYS is left for
         * the end of it (sigsys.c, sigsys_kick). Not for the guest's signal
         * of the same number, whose handler may never return. */
        if (magic != CNG_PT_KICK_WAKE && magic != CNG_PT_KICK_ATTACH) {
            pt_open_sigsys(0);
            pt_deliver_to_guest(sig, si, ucv);
            return;
        }
        pt_open_sigsys(cng_pt_hold_requests());
        cng_sig_in_handler(1);
        /* What it interrupted natively, for the guest to find as the kernel
         * would have left it: a sleep to go on with, and for an attach the
         * call its tracer read it to be in. Then, for the request, the stops
         * it asks for. */
        int cut = cng_pt_sleep_cut(uc);
        if (magic == CNG_PT_KICK_WAKE) {
            g_kick_seen++;
        } else {
            if (!cut)
                cng_pt_attach_rewind(uc);
            cng_pt_set_frame(cng_pt_uregs(uc), uc);
            cng_pt_service_kick(uc);
        }
        /* ...and a call in a bounce stub it cut short (a stop has already put
         * the frame back): a wait for children, which is what WAKE is for, to
         * be made anew. */
        cng_pt_kick_unwind(uc);
        cng_sig_in_handler(-1);
        /* A request carried by SIGSYS that came in while this ran, left for
         * it (sigsys.c, sigsys_kick); the frame is the guest's to stop on. */
        if (cng_sig_take_deferred())
            cng_pt_sigsys_kick(uc, 0);
        cng_sig_note_return(uc);
        return;
    }
    pt_open_sigsys(0);
    pt_deliver_to_guest(sig, si, ucv);
}

/* Can our handler stand in for this disposition at all? SIGCHLD's SIG_IGN is
 * not delivery behaviour, it is the instruction that asks the kernel to reap
 * children itself, and any catching handler — ours included — silently turns
 * that off. So that one signal is left to the kernel for as long as the guest
 * wants its children reaped, and the cost is that its delivery stops are not
 * reported. SA_NOCLDWAIT means the same thing and does not cost the hook: it
 * survives pt_install's flag mask, so the kernel keeps reaping while our
 * handler still routes the delivery through the stop machinery. */
static int pt_sig_hookable(int sig, const struct pt_ksigaction *d, int set) {
    return !(sig == SIG_CHLD_ && set && d->handler == (void *)1);
}

/* Install `h` for `sig` with flags mirroring what the guest asked for, so
 * restart semantics, SA_ONSTACK delivery and the blocked-signal set during the
 * handler all behave as the guest expects. SIGSYS is never blocked (a masked
 * seccomp SIGSYS force-kills) and our restorer is always ours. */
static void pt_install(int sig, cng_sighandler_t h) {
    struct pt_ksigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = cng_sig_entry(sig, h);
    unsigned long gf = g_disp_set[sig] ? g_disp[sig].flags : 0;
    /* SA_NOCLDWAIT and SA_NOCLDSTOP are instructions to the kernel's child
     * reaper rather than delivery behaviour, so substituting our handler must
     * not drop them: without SA_NOCLDWAIT the kernel stops reaping and the
     * guest's wait() starts finding children it had asked to be rid of
     * (measured — the flag flips waitpid between ECHILD and a reaped child even
     * with a handler installed). */
    sa.flags = CNG_SA_SIGINFO | CNG_SA_RESTORER | CNG_SA_ONSTACK |
               (gf & (CNG_SA_NODEFER | CNG_SA_NOCLDSTOP | CNG_SA_NOCLDWAIT));
    if (cng_pt_sig_sa_restart(sig))
        sa.flags |= CNG_SA_RESTART;
    /* Every other signal blocked while the handler does its own work: the
     * kernel's get_signal takes one signal at a time, lowest first, and stops
     * for each before the next -- a second pending one nested over the first
     * was stopped for ahead of it. The guest's handler runs under the mask
     * the kernel would give it (pt_deliver_to_guest), which is where the
     * next one comes, as the kernel builds its frame over the first's.
     * SIGSYS is never blocked. */
    sa.mask.sig[0] = ~0UL & ~(1UL << (CNG_SIGSYS - 1));
    sa.restorer = (void *)cng_sigrestore;
    sys_rt_sigaction(sig, &sa, 0);
}

/* Put back what the guest actually asked for. */
static void pt_restore_guest(int sig) {
    struct pt_ksigaction sa;
    memset(&sa, 0, sizeof sa);
    if (g_disp_set[sig]) {
        sa = g_disp[sig];
        sa.flags |= CNG_SA_RESTORER;
        sa.mask.sig[0] &= ~(1UL << (CNG_SIGSYS - 1));
        if (!sa.restorer)
            sa.restorer = (void *)cng_sigrestore;
    }
    cng_sig_set_keep(sig, &sa);
}

void cng_pt_sig_install_kick(void) {
    struct pt_ksigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = cng_sig_entry(cng_g_kicksig, pt_kick_handler);
    /* SA_RESTART, because the kick is not the guest's signal and must not show
     * as one. An attach is a stop, not a delivery, and the kernel restarts the
     * call the stop cut short; the kick used to end it with EINTR instead, so a
     * tracee blocked in read() came out of an attach with -1. The restart is
     * also what the kick's other job needs, a wait for children the kernel
     * makes put back to be made anew (cng_pt_kick_unwind): one that a handler
     * of the guest's has ended comes back EINTR, and is told apart by that. */
    sa.flags = CNG_SA_SIGINFO | CNG_SA_RESTORER | CNG_SA_ONSTACK |
               CNG_SA_RESTART;
    sa.mask.sig[0] = ~0UL; /* SIGSYS as well: pt_open_sigsys */
    sa.restorer = (void *)cng_sigrestore;
    sys_rt_sigaction(cng_g_kicksig, &sa, 0);
}

/* Settle on a kick signal: install the handler for a candidate, queue one to
 * ourselves, and keep the first number that is both accepted by the kernel and
 * actually delivered. Run once at startup while we are still single-threaded
 * and the guest has no dispositions of its own to disturb. */
void cng_pt_pick_kicksig(void) {
    for (int s = CNG_PT_KICKSIG; s >= 33; s--) {
        cng_g_kicksig = s;
        cng_pt_sig_install_kick();
        int before = g_kick_seen;
        cng_pt_kick((s32)sys_getpid(), (s32)sys_gettid(), CNG_PT_KICK_WAKE);
        if (g_kick_seen != before) {
            cng_g_kick_live = 1;
            return;
        }
        struct pt_ksigaction dfl; /* unusable: put it back and try the next */
        memset(&dfl, 0, sizeof dfl);
        sys_rt_sigaction(s, &dfl, 0);
    }
    cng_g_kicksig = CNG_PT_KICKSIG; /* none worked; ptrace attach will not */
    cng_pt_sig_install_kick();
}

void cng_pt_sig_trace_enter(void) {
    cng_pt_polls_shut();
    for (int s = 1; s <= PT_NSIG; s++) {
        if (sig_reserved(s) || s == cng_g_kicksig)
            continue;
        if (!pt_sig_hookable(s, &g_disp[s], g_disp_set[s]))
            continue;
        pt_install(s, pt_trace_handler);
        g_hooked[s] = 1;
    }
    cng_pt_polls_open();
}

void cng_pt_sig_trace_leave(void) {
    for (int s = 1; s <= PT_NSIG; s++) {
        if (!g_hooked[s])
            continue;
        g_hooked[s] = 0;
        pt_restore_guest(s);
    }
}

/* A real execve resets dispositions; the emulated one calls this so our mirror
 * and the guest's table agree, and re-arms what must survive. */
void cng_pt_sig_exec_reset(void) {
    for (int s = 1; s <= PT_NSIG; s++) {
        /* Caught signals become SIG_DFL, ignored ones stay ignored — the
         * kernel's rule (flush_signal_handlers), applied to our record of
         * them. The flags, mask and restorer go in both cases: an ignored
         * signal's sigaction reads back as a bare SIG_IGN after an exec. */
        if (g_disp_set[s]) {
            int ign = g_disp[s].handler == (void *)1;
            memset(&g_disp[s], 0, sizeof g_disp[s]);
            if (ign)
                g_disp[s].handler = (void *)1;
            else
                g_disp_set[s] = 0;
        }
        g_hooked[s] = 0;
    }
    cng_pt_sig_install_kick();
    if (cng_pt_active())
        cng_pt_sig_trace_enter();
}

int cng_pt_sigaction(int sig, u64 act, u64 oact, u64 sz, long *out) {
    if (sig < 1 || sig > PT_NSIG || sz != sizeof(cng_sigset_t))
        return 0; /* not ours to model: let the kernel answer */
    /* Two signals are ours by number, for the life of the process, and are
     * answered from the mirror alone: the real disposition is the monitor's
     * and the guest's request must never reach the kernel. SIGSYS is the
     * monitor itself — it used to be answered with a bare 0 before any of
     * this, so a bad pointer was never EFAULT, a query never saw the handler
     * the guest had installed, and (with the delivery side swallowing every
     * non-seccomp SIGSYS) the handler never ran. The kick signal is ours too. */
    int by_number = sig == CNG_SIGSYS || sig == cng_g_kicksig;
    int mine = g_hooked[sig] || by_number;

    struct pt_ksigaction nd;
    if (act) {
        if (cng_user_copyin(&nd, (void *)act, sizeof nd) < 0) {
            if (!mine)
                return 0; /* let the re-issue produce the EFAULT */
            *out = -EFAULT;
            return 1;
        }
        /* SIGCHLD changes hands with its own disposition, so the decision
         * trace_enter made once is remade on every sigaction: take the signal
         * back the moment the guest asks for something we can mirror. */
        if (!mine && cng_pt_active() && !sig_reserved(sig) &&
            pt_sig_hookable(sig, &nd, 1))
            mine = 1;
    }

    if (!mine) {
        /* Not intercepting this one, but keep the mirror current: it is what a
         * later trace_enter installs from, and what the kick handler forwards
         * a guest-directed signal to.
         *
         * The test used to be `!mine && !cng_pt_active()`, which treated "the
         * task is traced" as "we own every signal". We do not: g_hooked already
         * records exactly the ones whose real disposition we took over, and
         * trace_enter deliberately skips SIGKILL, SIGSTOP and a SIGCHLD the
         * guest had already set to SIG_IGN. For those three the call fell into
         * the branch below and was answered from the mirror alone — so while
         * traced, sigaction(SIGKILL, act) reported success where the kernel
         * answers EINVAL (measured), and a guest that had been auto-reaping its
         * children and then installed a real SIGCHLD handler never got one:
         * the kernel went on discarding the children and its wait() answered
         * ECHILD. SIGKILL and SIGSTOP still belong here — the kernel's refusal
         * is the right answer and only it can give it — while SIGCHLD is taken
         * back above as soon as it is hookable again. */
        if (act) {
            g_disp[sig] = nd;
            g_disp_set[sig] = 1;
        }
        return 0;
    }
    /* We own the real disposition for this signal: answer from the mirror and
     * never let the guest's handler reach the kernel, or the next delivery
     * would bypass the stop (or, for the kick signal, take over our slot). */
    struct pt_ksigaction old = g_disp[sig];
    int had = g_disp_set[sig];
    if (act) {
        g_disp[sig] = nd;
        g_disp_set[sig] = 1;
        if (!by_number && sig_ignored_by(sig, &nd))
            sig_discard(sig);
        if (!pt_sig_hookable(sig, &nd, 1)) {
            /* The guest just asked for the kernel's own child reaper. Hand the
             * signal back rather than installing over it: pt_install would put
             * a catching handler where SIG_IGN was, the reaping would stop, and
             * the guest's wait() would start finding children it had asked the
             * kernel to discard. trace_enter already declines to hook this
             * case; nothing repeated the decision when the guest arrived at it
             * later, from a disposition we had hooked. */
            if (g_hooked[sig]) {
                g_hooked[sig] = 0;
                pt_restore_guest(sig);
            }
        } else if (!by_number) {
            /* The kick signal and SIGSYS are ours by number, not by hook:
             * their own handlers stay installed and must not be replaced.
             * Everything else here we either already hooked, or just took
             * back above. */
            g_hooked[sig] = 1;
            pt_install(sig, pt_trace_handler); /* re-mirror flags/mask */
        }
    }
    if (oact) {
        struct pt_ksigaction o;
        memset(&o, 0, sizeof o);
        if (had)
            o = old;
        if (cng_user_copyout((void *)oact, &o, sizeof o) < 0) {
            *out = -EFAULT;
            return 1;
        }
    }
    *out = 0;
    return 1;
}
