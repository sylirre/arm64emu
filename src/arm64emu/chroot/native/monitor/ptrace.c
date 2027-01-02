/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Guest ptrace(2): the shared link registry, the tracee's stop/service loop,
 * and the tracer's request and wait4 handling. See include/cng/ptrace.h for the
 * model; this file is its implementation.
 *
 * Two things make the in-process design work where a cross-process one would
 * need host ptrace permission we do not have:
 *
 *  - the tracee answers requests about *itself*. It is parked inside our own
 *    code at the stop, so its memory is simply our memory (guest VA == host VA
 *    here) and its register file is the frame the kernel handed us.
 *  - the registry is one MAP_SHARED anonymous mapping created before the first
 *    guest fork, so every guest process sees the same links at the same
 *    addresses, and a futex in one of them is a cross-process wakeup.
 *
 * Everything is lock-free: a stopped tracee and its tracer alternate through a
 * sequence-numbered mailbox, and the registry's slots are CAS-claimed. That is
 * not for speed — it is because all of this runs inside the SIGSYS handler,
 * where a sleeping lock could deadlock against the thread it interrupted.
 */
#include "cng/loader.h"
#include "cng/monitor.h"
#include "cng/ownmap.h"
#include "cng/procreg.h"
#include "cng/ptrace.h"
#include "cng/rt.h"
#include "cng/seccomp.h"
#include "cng/syscall.h"
#include "cng/tab.h"
#include "cng/uapi.h"

/* Set once the SIGSYS handler is installed (cng_install_monitor). The stacked
 * ptrace filters are gated on it: a RET_TRAP with no handler for the signal
 * would kill the task outright. */
int cng_g_sigsys_ready = 0;

#define PT_MAX  128  /* concurrent traced tasks in one session */
#define PT_NDEF 16   /* signals one call can hold back (pt_self.def) */
#define PT_MBOX 1024 /* mailbox payload cap (>= the largest regset, 528) */

/* Link state. */
enum { PT_ST_RUNNING = 0, PT_ST_STOPPED = 1, PT_ST_EXITED = 2 };

/* Mailbox commands (tracer -> parked tracee). Requests answerable from the
 * link's own published fields (GETEVENTMSG, GETSIGINFO, GET_SYSCALL_INFO,
 * SETOPTIONS) never reach the mailbox at all. */
enum {
    PT_CMD_NONE = 0,
    PT_CMD_PEEK,    /* addr -> 8 bytes in data[] */
    PT_CMD_POKE,    /* addr, arg = value; writes through a read-only text page */
    PT_CMD_READ,    /* addr, arg = len: tracee memory -> data[]; result = bytes */
    PT_CMD_WRITE,   /* addr, arg = len: data[] -> tracee memory */
    PT_CMD_GETREGS, /* addr = NT_* -> regset in data[], rlen bytes */
    PT_CMD_SETREGS, /* addr = NT_*, rlen bytes in data[] */
    PT_CMD_RESUME,  /* addr = inject sig, arg = PT_RES_* */
    PT_CMD_DETACH,  /* addr = inject sig */
    PT_CMD_LET_GO,  /* its tracer has ended; arg = this command's cmd_seq */
};

/* Resume submodes. */
enum { PT_RES_CONT = 0, PT_RES_SYSCALL = 1, PT_RES_SINGLESTEP = 2 };

/* A job-control report for the real parent (pt_link.jc_state). */
#define PT_JC_STOPPED   1
#define PT_JC_CONTINUED 2

/* A wait's options, waitid's and wait4's (whose WUNTRACED is WSTOPPED), and
 * the last three a child's kind and whose it is. */
#define PT_WNOHANG    0x00000001u
#define PT_WSTOPPED   0x00000002u
#define PT_WEXITED    0x00000004u
#define PT_WCONTINUED 0x00000008u
#define PT_WNOWAIT    0x01000000u
#define PT_WNOTHREAD  0x20000000u
#define PT_WALL       ((u32)CNG_WALL)
#define PT_WCLONE     0x80000000u
#define PT_WKINDS     CNG_WKINDS
#define PT_WPOLL_MS   50
#define PT_SIGCHLD    17

/* PTRACE_GET_SYSCALL_INFO ops. */
#define PT_SCI_NONE  0
#define PT_SCI_ENTRY 1
#define PT_SCI_EXIT  2

/* pt_link.tracer of a tracee whose tracer, a thread, has ended (pt_let_go). */
#define PT_LET_GO (-1)

struct pt_link {
    s32 tracee; /* 0 = free (CAS-claimed); tid (a main thread's tid is its pid) */
    s32 tgid;   /* the tracee's thread group */
    s32 tracer; /* tracer pid, 0 once detached */
    s32 tracer_tid; /* ...and the thread of it that traces: a tracer is a task,
                     * whose own requests these are, and with whose end they
                     * are over */
    u32 nth;    /* its attach among the session's: of the tracees that are not
                 * its children, a tracer's wait comes to the latest first
                 * (pt_before) */
    s32 pgid;   /* its process group, as of the attach, or of its end */
    s32 killed; /* the tracee, once a guest has sent it SIGKILL: in no stop
                 * any more (cng_pt_killed) */
    u32 collected; /* a wait has its end */
    u32 options;
    u32 state;             /* PT_ST_*; release/acquire flag for the stop fields */
    u32 reported;          /* a wait already consumed the current stop */
    u32 stop_sig;          /* WSTOPSIG of the current stop */
    u32 event;             /* PTRACE_EVENT_* of the current stop (0 = none) */
    u32 syscall_stop;      /* current stop is a syscall-entry/exit stop */
    u32 attach_pending;    /* a tracer ATTACH/SEIZE'd us; adopt at the next stop
                            * point: 1 pending, 2 claimed by the task adopting
                            * it, 0 once adopted -- our catchers in -- or never
                            * asked (a futex word: pt_attach_adopted) */
    u32 interrupt_pending; /* PTRACE_INTERRUPT */
    u32 stopsig_pending;   /* a stop signal to report as a cooperative group-stop */
    u32 seize;             /* attached with SEIZE (no initial SIGSTOP; group stops) */
    u32 listening;         /* PTRACE_LISTEN: parked awaiting SIGCONT */
    s32 exit_status;       /* PT_ST_EXITED: the wait-status word for the tracer */
    u64 eventmsg;          /* PTRACE_GETEVENTMSG payload */
    s32 si_signo, si_code, si_errno;
    u64 fault_addr; /* siginfo si_addr of a fault stop */
    u8 si_raw[128];  /* a signal stop's whole siginfo, when si_full */
    u32 si_full;
    /* A stop signal sent to this tracee (cng_pt_signal_route), to be taken as
     * get_signal takes one: its signal-delivery-stop first, with the sender's
     * siginfo, and a group stop only if the tracer lets it through. */
    u32 sendsig_pending;
    s32 sd_code, sd_pid;
    u32 sd_uid;
    /* Job control, for the real parent (pt_jc_stop): the group is stopped,
     * by the stop this link's thread took, and a report of it, or of the
     * SIGCONT that ended it, waits for a wait of that parent's. */
    u32 jc_stopped;
    s32 jc_parent;
    u32 jc_state; /* PT_JC_* */
    u32 jc_sig;
    /* The stop was the host's, which an attach found the process in
     * (attach_stopped), and the real parent had taken the host's report of
     * it: a detach that stops the process again leaves the parent no new one
     * (pt_detach_restop). */
    u32 jc_taken;
    /* An attach that found the process stopped -- by the host, or in a group
     * stop of its traced threads: the stop signal, from bit 8; bit 0 set;
     * bit 1 when the real parent had taken the host's report; bit 2 when the
     * tracer woke the process with a SIGCONT (pt_attach_settle). The tracee
     * adopts the attach into that group stop (cng_pt_service_kick). */
    u32 attach_stopped;
    /* The status its thread group died with, an exit_group's or a fatal
     * signal's, left by the thread that made the death (cng_pt_group_exit)
     * in the link of every other traced thread of the group, with bit 16
     * set: what the kernel's do_group_exit ends each of them with, and
     * what pt_mark_dead reports for one killed so. */
    u32 group_exit;
    /* PTRACE_GET_SYSCALL_INFO, published at each syscall stop. */
    u32 sc_op;
    s64 sc_nr; /* the in-flight syscall number: the arm64 kernel's regs->syscallno,
                * which is what NT_ARM_SYSTEM_CALL reads and writes (x8 itself is
                * not re-read after the entry stop) */
    u64 sc_args[6], sc_pc, sc_sp;
    s64 sc_rval;
    /* The call the tracee sat in, natively, when an attach was asked: the
     * tracer reads it from /proc before the kick (pt_attach_blocked), and
     * the tracee's handler of the kick makes it again where the kick cut it
     * short (cng_pt_attach_rewind). bc_on is written last, released: 1, and 2
     * once the handler has looked for the call. */
    u32 bc_on;
    s32 bc_nr;
    u64 bc_args[6], bc_sp, bc_pc;
    /* The tracee is in a handler of ours that may go on with a sleep it cut
     * short once it is done (pt_again), which a signal delivered in between
     * would put an end to: no request is sent it by SIGSYS meanwhile, and it
     * looks for one itself at the end (cng_pt_hold_requests). `sending` counts
     * those that saw it clear and are sending one. */
    u32 hold;
    u32 sending;
    /* Mailbox: the tracer bumps cmd_seq to submit, the tracee bumps done_seq. */
    u32 cmd_seq, done_seq;
    u32 cmd;
    u64 addr, arg;
    s64 result;
    u32 rlen;
    u8 data[PT_MBOX];
};

/* A thread in a wait for children that the kernel makes for it ("a wait, and
 * who makes it"). */
struct pt_waiter {
    s32 tid;    /* 0: free, -1: being filled in */
    s32 tgid;
    u32 sigsys; /* it holds the kick blocked: told by SIGSYS */
    u64 rec;    /* the record of the wait, below the guest's sp (sigsys.c) */
};
#define PT_WAITERS 1024

struct pt_tab {
    u32 global_gen; /* bumped on every stop/exit; the wait-poll sleep futex */
    u32 any_trace;  /* set once anything in the session starts tracing */
    u32 nattach;    /* attaches so far (pt_link.nth) */
    u32 waiters_hi; /* the waiters' entries used so far: no wait is past them */
    struct pt_link links[PT_MAX];
    struct pt_waiter waiters[PT_WAITERS];
};

static struct pt_tab *g_tab;

/* Per-task state. The native tier cannot use __thread: it runs on the guest's own
 * threads, whose TPIDR_EL0 belongs to the guest's libc, so a thread-local of
 * ours would be resolved against the guest's TLS block. Per-task state is
 * therefore a tid-keyed table, claimed lock-free exactly like the SIGSYS
 * handler's scratch stacks. Only traced or tracing tasks ever claim a slot.
 *
 * The table grows (cng_tab), and a slot is given back: by the task's own
 * exit, or — for one whose task died without passing there (exit_group, a
 * fatal signal, an exec's de_thread) — taken over by the next claimant once
 * no free slot is left, as the scratch-stack table does. It used to be 128
 * slots that were never given back, so the 129th task ever traced or tracing
 * in a process found none: a tracer was told its attach succeeded, and the
 * tracee, with nowhere to keep its state, never stopped for it. */
struct pt_self {
    long tid; /* 0 = free */
    struct pt_link *link;
    struct cng_uregs *regs;  /* the frame this entry into monitor code runs on */
    struct cng_ucontext *uc; /* and the signal frame it came from, if any */
    struct cng_ucontext *fpuc; /* a stop's FP/SIMD frame, when not that one */
    int active;              /* this task is a tracee */
    int armed;               /* resumed with PTRACE_SYSCALL */
    int entry_seen;          /* an entry stop was reported for the syscall in
                              * flight, so its exit stop is owed */
    int step;                /* resumed with PTRACE_SINGLESTEP */
    int skip_exit_stop;      /* skip the exit stop of the call in flight */
    int in_stop;             /* re-entrancy guard */
    int traceall;            /* the trap-everything filter is installed here */
    struct cng_pt_step bkpt; /* the single-step breakpoint this task planted */
    /* The call in progress, as the kernel's regs->syscallno and orig_x0 have
     * it (pt_stop): in_call from its entry until it is over, call_nr its
     * number (x8's low 32 bits, as the tracer left it at the entry stop),
     * orig_x0 x0 as the trap found it, before the entry stop. */
    int in_call;
    s32 call_nr;
    u64 orig_x0;
    int at_entry; /* at the call's entry stop, where orig_x0 follows the
                   * tracer's x0 (pt_orig_x0_sync) */
    /* A stop outside a call starts at -1, and what a tracer writes there
     * lasts until the kernel is entered again: the next stop of the same
     * way back to user space shows it (pt_stop). Calls entered, and the
     * frame the last such stop left, tell the one from the next. */
    u32 traps;
    int keep;
    s32 keep_nr;
    u32 keep_traps;
    struct cng_uregs keep_regs;
    /* A signal that cut a call short with a restart pending: the frame is at
     * the call's svc (`svc`) with orig_x0, the code what the kernel's call
     * came back with (cng_pt_restart_settle). */
    int rs_on;
    u64 rs_svc;
    s64 rs_code;
    int rs_live; /* the kernel still has what to restart (pt_again) */
    /* A call cut short that is at its svc, to be made again, and has not been
     * yet (pt_back_cut): its number, its arguments, its place. */
    int back_on;
    s32 back_nr;
    u64 back_svc, back_sp, back_args[6];
    /* Signals that reached a dispatch running from guest context, put off
     * until the call is over (cng_pt_signal_frame, cng_pt_dispatch_end):
     * the kernel stops for them on the way back to user space, after the
     * call's exit stop. And the kick's stops, put off the same way. */
    int ndef;
    struct {
        int sig;
        cng_siginfo_t si;
    } def[PT_NDEF];
    int kick_attach, kick_intr;
    u32 kick_sd; /* a stop signal the thread sent itself (cng_pt_signal_route) */
    struct cng_uregs *deliver; /* the frame cng_pt_deliver delivers onto */
    /* The siginfo the next stop publishes whole, for GETSIGINFO (pt_stop). */
    const cng_siginfo_t *stop_si;
    /* A signal the tracer let through at a stop of ours that it is queued
     * from (pt_send_stop): delivered by its disposition when it arrives,
     * with no stop of its own (cng_pt_nostop). */
    int nostop_sig;
};
static struct cng_tab g_self = CNG_TAB_INIT(struct pt_self);

/* Does this *process* have any traced or tracing task? An ordinary global, so
 * it is inherited by fork exactly as the seccomp filter and the dispositions
 * are. Every hot-path entry point tests it before touching anything else. */
static int g_pt_local;

/* How many of this process's tasks are tracees. Signal dispositions are
 * process-wide, so our handlers may only be taken down when the last of them is
 * gone — one thread detaching must not stop its siblings' stops from being
 * reported. */
static int g_pt_traced;

/* Has any task of this process entered the tracer role (cng_pt_arm_tracer)?
 * As permanent as a filter: from then on its waits go through the registry,
 * never straight to the kernel (cng_pt_wait_route). A fork starts over, as the
 * child traces nothing. */
static int g_pt_tracer;

static u32 g_polls_open, g_polls_shut; /* (pt_poll_open) */

static void pt_traced_inc(void) {
    if (__atomic_add_fetch(&g_pt_traced, 1, __ATOMIC_SEQ_CST) == 1)
        cng_pt_sig_trace_enter();
}

static void pt_traced_dec(int restore) {
    if (__atomic_sub_fetch(&g_pt_traced, 1, __ATOMIC_SEQ_CST) <= 0 && restore)
        cng_pt_sig_trace_leave();
}

/* ---- futex ---- */

struct pt_timespec {
    long tv_sec, tv_nsec;
};

#define PT_FUTEX_WAIT 0
#define PT_FUTEX_WAKE 1

static void fx_wake(volatile u32 *a) {
    /* No FUTEX_PRIVATE_FLAG: tracer and tracee are different processes. */
    CNG_SYS(__NR_futex, a, PT_FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
}

static void fx_wait(volatile u32 *a, u32 val, int ms) {
    struct pt_timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    CNG_SYS(__NR_futex, a, PT_FUTEX_WAIT, val, ms >= 0 ? &ts : 0, 0, 0);
}

/* ---- registry ---- */

void cng_pt_init(void) {
    if (g_tab)
        return;
    void *p = cng_own_map(sys_mmap(0, sizeof(struct pt_tab),
                                   CNG_PROT_READ | CNG_PROT_WRITE,
                                   CNG_MAP_SHARED | CNG_MAP_ANONYMOUS, -1, 0),
                          sizeof(struct pt_tab));
    if (p == CNG_MAP_FAILED || cng_is_err((long)p))
        return; /* no registry: ptrace answers -EPERM */
    g_tab = (struct pt_tab *)p;
    cng_pt_pick_kicksig();
}

static struct pt_link *pt_find(s32 tid) {
    if (!g_tab || tid <= 0)
        return 0;
    for (int i = 0; i < PT_MAX; i++)
        if (__atomic_load_n(&g_tab->links[i].tracee, __ATOMIC_ACQUIRE) == tid)
            return &g_tab->links[i];
    return 0;
}

/* Reserves a slot while its body is cleared, so no scan ever sees a link that
 * is about to be wiped. Never a valid tid, which is always > 0. */
/* A slot reserved but not yet filled in, keyed by the tid it is being claimed
 * for: negative, so no scan that looks for a tid can match it. */
#define PT_CLAIMING(tid) (-(tid))

/* Wait out a claim in progress at `i` for `tid`; 1 if it resolved to that tid.
 * The claimant only has a memset between the reservation and the publish, so
 * this is a handful of yields — bounded anyway, since a claimant killed inside
 * that window would never publish. */
static int pt_claim_settled(int i, s32 tid) {
    for (int spin = 0; spin < 4096; spin++) {
        s32 v = __atomic_load_n(&g_tab->links[i].tracee, __ATOMIC_SEQ_CST);
        if (v == tid)
            return 1;
        if (v != PT_CLAIMING(tid))
            return 0;
        __asm__ volatile("yield");
    }
    return 0;
}

/* Find or create the link for `tid`.
 *
 * The find and the create cannot be one atomic step, and both callers of the
 * fork pair race for the same key: the parent publishes the child from
 * cng_pt_report_event while the child claims itself from cng_pt_fork_child, and
 * a fork gives pid == tid so both ask for the same value. The scan is not
 * quick — a link is ~1.2 KiB and PT_MAX of them is well over 100 KiB of shared
 * memory — so the window between "not found" and "claimed" is microseconds, and
 * a followed fork lands two links for one tid often enough to be seen: it is
 * what made `pt_case fork` flaky here, reporting a death for a pid that had
 * already been reaped.
 *
 * Two links for one tid is not merely untidy. pt_find takes the lowest index,
 * and the ghost the parent made has state PT_ST_RUNNING, so every
 * PTRACE_CONT/SYSCALL/GETREGS against the real stop answers -ESRCH and the
 * tracee is never resumed — the tracer then waits for an exit that cannot come.
 *
 * So publish, then look below: whoever holds the lower index keeps it, and the
 * other releases and adopts it. Each racer scans only strictly below itself, so
 * exactly one can conclude it lost — and the SEQ_CST publish is what guarantees
 * the loser sees the winner.
 *
 * That is not enough on its own, and the hang above is what is left when it is
 * missed: a racer that has taken a lower slot but published only the
 * reservation is invisible to the one above, which keeps its own link, while
 * the lower one scans below itself and sees nothing. Both survive. The
 * reservation therefore carries the tid it is for — as its negative, which no
 * tid scan can match — so a claim in progress can be recognised and waited
 * out, both here and in the loser test. */
static int pt_task_dead(s32 tid, s32 *ppid_out);
static int pt_sweep(void);

static struct pt_link *pt_claim(s32 tid, s32 tgid) {
    if (!g_tab || tid <= 0)
        return 0;
again:
    for (int i = 0; i < PT_MAX; i++) {
        s32 v = __atomic_load_n(&g_tab->links[i].tracee, __ATOMIC_SEQ_CST);
        if (v == tid)
            return &g_tab->links[i];
        if (v == PT_CLAIMING(tid) && pt_claim_settled(i, tid))
            return &g_tab->links[i];
    }
    struct pt_link *e;
    for (int i = 0; i < PT_MAX; i++) {
        s32 expect = 0;
        if (!__atomic_compare_exchange_n(&g_tab->links[i].tracee, &expect,
                                         PT_CLAIMING(tid), 0, __ATOMIC_ACQ_REL,
                                         __ATOMIC_RELAXED))
            continue;
        e = &g_tab->links[i];
        /* Everything but the claim key: a recycled slot must not inherit the
         * previous tenant's stop state or mailbox sequence. Done under the
         * reservation, so a concurrent pt_find cannot be handed the link
         * between its key going in and its body being cleared. */
        memset((char *)e + sizeof(s32), 0, sizeof *e - sizeof(s32));
        e->tgid = tgid;
        __atomic_store_n(&e->tracee, tid, __ATOMIC_SEQ_CST);
        for (int j = 0; j < i; j++) {
            s32 v = __atomic_load_n(&g_tab->links[j].tracee, __ATOMIC_SEQ_CST);
            if (v == PT_CLAIMING(tid))
                v = pt_claim_settled(j, tid) ? tid : 0;
            if (v != tid)
                continue;
            __atomic_store_n(&e->tracee, 0, __ATOMIC_RELEASE);
            return &g_tab->links[j];
        }
        return e;
    }
    if (pt_sweep())
        goto again;
    return 0; /* registry full: the caller degrades to untraced */
}

static void pt_free(struct pt_link *e) {
    if (!e)
        return;
    __atomic_store_n(&e->tracer, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&e->tracee, 0, __ATOMIC_RELEASE); /* slot free */
}

/* The links of tasks that are gone and that nobody is left to free: one killed
 * along with its tracer, or before it could see that it had been let go of
 * (pt_let_go). Given back, where there is no free slot: 1 when any was. */
static int pt_sweep(void) {
    int any = 0;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        s32 tr = __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE);
        if (t <= 0 || !tr || !pt_task_dead(t, 0) ||
            (tr > 0 && !pt_task_dead(tr, 0)))
            continue;
        pt_free(e);
        any = 1;
    }
    return any;
}

/* Link `e` is getting its tracer, thread `tid` of one: said, and numbered,
 * before a stop of it can be seen. Once: a followed child's is claimed by its
 * creator and by itself. */
static void pt_link_attached(struct pt_link *e, s32 tid) {
    u32 none = 0, nth = __atomic_add_fetch(&g_tab->nattach, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&e->tracer_tid, tid, __ATOMIC_RELAXED);
    __atomic_store_n(&e->pgid,
                     (s32)CNG_SYS(__NR_getpgid, e->tgid, 0, 0, 0, 0, 0),
                     __ATOMIC_RELAXED);
    __atomic_compare_exchange_n(&e->nth, &none, nth, 0, __ATOMIC_RELEASE,
                                __ATOMIC_RELAXED);
}

/* The stop signal of a group stop in force in thread group `tgid`: one a
 * traced thread of it took (pt_jc_stop), or the host's an attach found it in
 * (attach_stopped), that no SIGCONT has ended since (pt_route_cont) --
 * the kernel's SIGNAL_STOP_STOPPED, which a tracer's resume does not end. 0
 * when there is none. */
static int pt_group_sig(s32 tgid) {
    for (int i = 0; g_tab && i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        if (__atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE) <= 0 ||
            e->tgid != tgid || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) <= 0)
            continue;
        if (__atomic_load_n(&e->jc_stopped, __ATOMIC_ACQUIRE) && e->jc_sig)
            return (int)e->jc_sig;
    }
    return 0;
}

/* The signal of a PTRACE_EVENT_STOP trap of `e`'s that no stop signal makes
 * -- an INTERRUPT's, or the one a SIGCONT asks of a SEIZE'd tracee
 * (pt_route_cont): SIGTRAP, or the stop signal of a group stop in force, as
 * do_jobctl_trap reports one. */
static int pt_trap_sig(const struct pt_link *e) {
    int sig = pt_group_sig(e->tgid);
    return sig ? sig : 5 /*SIGTRAP*/;
}

/* Is a thread of `e`'s group other than `e`'s own traced still? */
static int pt_group_traced_other(const struct pt_link *e) {
    for (int i = 0; g_tab && i < PT_MAX; i++) {
        struct pt_link *o = &g_tab->links[i];
        s32 t = __atomic_load_n(&o->tracee, __ATOMIC_ACQUIRE);
        if (o == e || t <= 0 || o->tgid != e->tgid ||
            __atomic_load_n(&o->tracer, __ATOMIC_ACQUIRE) <= 0 ||
            __atomic_load_n(&o->state, __ATOMIC_ACQUIRE) == PT_ST_EXITED)
            continue;
        return 1;
    }
    return 0;
}

static void pt_bump_gen(void) {
    if (!g_tab)
        return;
    __atomic_add_fetch(&g_tab->global_gen, 1, __ATOMIC_SEQ_CST);
    fx_wake(&g_tab->global_gen);
}

/* Wake tracer `tr` after publishing a stop or an exit. It can be waiting in any
 * of three ways: the poll futex (our own wait4, pt_bump_gen), SIGCHLD exactly
 * as the kernel raises it on a tracee state change (a gdb-style event loop),
 * and a wait for children the kernel makes for a thread of it, from before it
 * was a tracer, which has to be told to look again (pt_kick_waiters). Nothing
 * else of it is told anything: whatever a thread of it is in when its tracee
 * stops -- a sleep, a poll -- the kernel cuts short by the SIGCHLD alone, and
 * only for a handler of it. */
static void pt_kick_waiters(s32 tgid);

static void pt_wake_tracer(s32 tr) {
    /* The signal first: one the tracer ignores is dropped as it is sent while
     * its wait sleeps, and is another thread's to be disturbed by once the
     * wait is awake (pt_poll_open). */
    if (tr > 0) {
        CNG_SYS(__NR_kill, tr, 17 /*SIGCHLD*/, 0, 0, 0, 0);
        pt_kick_waiters(tr);
    }
    pt_bump_gen();
}

/* Queue the reserved kick signal at one task, carrying `magic` in si_value so
 * the handler can tell it from a guest-directed signal of the same number.
 * Thread-targeted (rt_tgsigqueueinfo): the kick is about what one task is
 * in, and a process-directed signal could land on any thread. 0, or what the
 * kernel refused it with. */
long cng_pt_kick(s32 tgid, s32 tid, int magic) {
    struct {
        int signo, errno_, code;
        int pad;
        int pid;
        unsigned uid;
        int sival_int;
        int pad2;
        u64 rest[12];
    } si;
    memset(&si, 0, sizeof si);
    si.signo = cng_g_kicksig;
    si.code = -1; /* SI_QUEUE: the kernel refuses si_code >= 0 from a stranger */
    si.pid = (int)sys_getpid();
    si.uid = 0;
    si.sival_int = magic;
    long r = CNG_SYS(__NR_rt_tgsigqueueinfo, tgid, tid, cng_g_kicksig, &si, 0, 0);
    /* A thread that is gone has nothing to be told, and no other of its
     * process is to be told in its place. */
    if (r < 0 && r != -ESRCH)
        CNG_SYS(__NR_rt_sigqueueinfo, tgid, cng_g_kicksig, &si, 0, 0, 0);
    return r < 0 ? r : 0;
}

/* The first `pat` in the NUL-terminated `s`, or 0. */
static const char *pt_strfind(const char *s, const char *pat) {
    size_t n = strlen(pat);
    for (; *s; s++)
        if (!strncmp(s, pat, n))
            return s;
    return 0;
}

/* A signal mask of thread `tid` of `tgid`'s status file: `field` is the
 * line's name with the newline before it ("\nSigBlk:"). 0 when it cannot be
 * read. */
static unsigned long long pt_status_mask(s32 tgid, s32 tid,
                                         const char *field) {
    char path[64], buf[2048];
    cng_snprintf(path, sizeof path, "/proc/%d/task/%d/status", (int)tgid,
                 (int)tid);
    long fd = sys_openat(CNG_AT_FDCWD, path, CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    /* The masks sit past the Groups line, which a process with many groups
     * makes long: a window at a time, the tail carried over. */
    long keep = 0, n;
    size_t flen = strlen(field);
    unsigned long long m = 0;
    while ((n = sys_read((int)fd, buf + keep, sizeof buf - 1 - (size_t)keep)) >
           0) {
        n += keep;
        buf[n] = 0;
        const char *f = pt_strfind(buf, field);
        if (f && strchr(f + 1, '\n')) {
            f += flen;
            while (*f == ' ' || *f == '\t')
                f++;
            for (;; f++) {
                int d = (*f >= '0' && *f <= '9')   ? *f - '0'
                        : (*f >= 'a' && *f <= 'f') ? *f - 'a' + 10
                                                   : -1;
                if (d < 0)
                    break;
                m = m * 16 + (unsigned long long)d;
            }
            break;
        }
        keep = n > 64 ? 64 : n; /* enough for a field name split in two */
        memmove(buf, buf + n - keep, (size_t)keep);
    }
    sys_close((int)fd);
    return m;
}

/* Does thread `tid` of `tgid` hold the kick blocked? Asked of its own status
 * file (SigBlk), which is the kernel's answer for the moment of reading: the
 * guest's mask while it runs its own code, ours (everything) while it is in a
 * handler of ours. 0 when it cannot be read. */
static int pt_kick_blocked(s32 tgid, s32 tid) {
    unsigned long long m = pt_status_mask(tgid, tid, "\nSigBlk:");
    return (int)((m >> (cng_g_kicksig - 1)) & 1);
}

/* Can a task of this session take a SIGSYS of ours? Every guest process has
 * the handler from the moment the monitor is installed, which this process
 * says for all of them; one without it would be killed by the signal's
 * default action. */
static int pt_sigsys_kickable(void) { return cng_g_sigsys_ready; }

/* The same request as a SIGSYS, which no guest mask holds back (see the
 * request's side in sigsys.c, sigsys_kick). A standard signal: one already
 * pending absorbs it, so sending it again costs nothing. */
static void pt_sigsys_kick(s32 tgid, s32 tid) {
    struct {
        int signo, errno_, code;
        int pad;
        int pid;
        unsigned uid;
        int sival_int;
        int pad2;
        u64 rest[12];
    } si;
    memset(&si, 0, sizeof si);
    si.signo = CNG_SIGSYS;
    si.code = -1; /* SI_QUEUE */
    si.pid = (int)sys_getpid();
    si.sival_int = CNG_PT_KICK_ATTACH;
    CNG_SYS(__NR_rt_tgsigqueueinfo, tgid, tid, CNG_SIGSYS, &si, 0, 0);
}

/* One "0x..." field of a /proc syscall line, past the spaces before it. */
static int pt_hexfield(const char **pp, u64 *out) {
    const char *p = *pp;
    while (*p == ' ')
        p++;
    if (p[0] != '0' || p[1] != 'x')
        return -1;
    p += 2;
    u64 v = 0;
    int n = 0;
    for (;; p++, n++) {
        int d;
        if (*p >= '0' && *p <= '9')
            d = *p - '0';
        else if (*p >= 'a' && *p <= 'f')
            d = *p - 'a' + 10;
        else
            break;
        v = v << 4 | (u64)d;
    }
    if (!n)
        return -1;
    *out = v;
    *pp = p;
    return 0;
}

/* The call task `tid` is blocked in, as the kernel shows it
 * (/proc/<tgid>/task/<tid>/syscall: the number, the six arguments, sp, and
 * pc past the svc), kept in the link for the tracee -- read before the kick,
 * while the call is still there to be read. An attach is a stop, not a
 * delivery: the kernel restarts the call it cuts short, or does not cut it
 * short at all. The kick is a handler, and the kernel then answers EINTR for
 * the calls it restarts only when no handler runs -- ERESTARTNOHAND (ppoll,
 * pselect6 and epoll_pwait without a mask, which the filter lets through,
 * and so musl's pause), ERESTART_RESTARTBLOCK (the sleeps) -- and for the
 * calls never restarted, with orig_x0 gone from the frame. strace's start
 * (test_ptrace_seize) SEIZEs a child in pause() and kills it, and the child
 * came out of the pause and exited 0 first. Nothing is kept for a task that
 * is not in a call, nor where /proc will not say (the tracee then answers
 * EINTR as before). */
static void pt_attach_blocked(struct pt_link *e, s32 tgid, s32 tid) {
    __atomic_store_n(&e->bc_on, 0, __ATOMIC_RELAXED);
    char path[64];
    cng_snprintf(path, sizeof path, "/proc/%d/task/%d/syscall", (int)tgid,
                 (int)tid);
    long fd = sys_openat(CNG_AT_FDCWD, path, CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return;
    /* A task that is running may be on its way into a call, and the kick then
     * finds it there with nothing known of the call: one that has just been
     * made the tracee of a tracer it was waiting for, above all (strace's
     * child, entering its pause() as strace SEIZEs it: one start in twenty on
     * a Pixel 5). So it is looked at again for a moment, a fraction of a
     * millisecond, which is what the attach of a task that computes costs. */
    char buf[256];
    long n;
    for (int i = 0;; i++) {
        n = CNG_SYS(__NR_pread64, (int)fd, buf, sizeof buf - 1, 0, 0, 0);
        if (n <= 0 || buf[0] != 'r' || i == 40)
            break;
        CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    sys_close((int)fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    const char *p = buf;
    if (*p < '0' || *p > '9') /* "running", or -1: in no call */
        return;
    s32 nr = 0;
    while (*p >= '0' && *p <= '9')
        nr = nr * 10 + (*p++ - '0');
    u64 v[8];
    for (int i = 0; i < 8; i++)
        if (pt_hexfield(&p, &v[i]) < 0)
            return;
    e->bc_nr = nr;
    for (int i = 0; i < 6; i++)
        e->bc_args[i] = v[i];
    e->bc_sp = v[6];
    e->bc_pc = v[7];
    __atomic_store_n(&e->bc_on, 1, __ATOMIC_RELEASE);
}

/* A request by SIGSYS for the tracee of `e`, unless it holds them off and will
 * look for what it is asked itself. */
static void pt_sigsys_request(struct pt_link *e, s32 tgid, s32 tid) {
    __atomic_add_fetch(&e->sending, 1, __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&e->hold, __ATOMIC_SEQ_CST))
        pt_sigsys_kick(tgid, tid);
    __atomic_sub_fetch(&e->sending, 1, __ATOMIC_SEQ_CST);
}

/* A request that stops task `tid` — an attach, an interrupt, a routed stop
 * signal: the kick, and the SIGSYS as well when the task holds the kick
 * blocked, as GLib's threads do (the kernel's SIGSTOP stops them all the
 * same). The kick stays pending there, and finds nothing left to do if it is
 * ever let in. */
static void pt_kick_attach(s32 tgid, s32 tid) {
    /* Asked before the kick is sent: once it is, a task that takes it holds
     * everything blocked, being in its handler, and the SIGSYS would find it
     * there. One that blocks the kick in between is sent it again, by whoever
     * waits for the answer (pt_attach_adopted, pt_rekick_blocked). */
    int sys = tid > 0 && pt_sigsys_kickable() && pt_kick_blocked(tgid, tid);
    cng_pt_kick(tgid, tid, CNG_PT_KICK_ATTACH);
    struct pt_link *e = sys ? pt_find(tid) : 0;
    if (e)
        pt_sigsys_request(e, tgid, tid);
    else if (sys)
        pt_sigsys_kick(tgid, tid);
}

/* ---- per-task state ---- */

static struct pt_self *pt_self_find(long tid) {
    struct cng_tab_iter it;
    for (struct pt_self *s = cng_tab_first(&g_self, &it); s;
         s = cng_tab_next(&g_self, &it))
        if (__atomic_load_n(&s->tid, __ATOMIC_ACQUIRE) == tid)
            return s;
    return 0;
}

/* A slot just claimed, its fields cleared for the new owner. `tid` is already
 * ours, and the step record is already down (see pt_self_get). */
static struct pt_self *pt_self_init(struct pt_self *s) {
    s->link = 0;
    s->regs = 0;
    s->uc = 0;
    s->fpuc = 0;
    s->active = s->armed = s->step = 0;
    s->entry_seen = s->skip_exit_stop = s->in_stop = 0;
    s->traceall = 0;
    memset(&s->bkpt, 0, sizeof s->bkpt);
    return s;
}

/* This task's slot, claimed on first use when `create` is set: a free one, or
 * failing that one whose task is gone, or failing that a new one at the end
 * of the table. 0 only when the host would not give the page for it. */
static struct pt_self *pt_self_get(int create) {
    long tid = sys_gettid();
    struct pt_self *s = pt_self_find(tid);
    if (s || !create)
        return s;
    long pid = sys_getpid();
    for (;;) {
        unsigned long n = 0; /* slots the table has */
        for (int pass = 0; pass < 2; pass++) {
            struct cng_tab_iter it;
            for (s = cng_tab_first(&g_self, &it); s;
                 s = cng_tab_next(&g_self, &it)) {
                if (!pass)
                    n++;
                long t = __atomic_load_n(&s->tid, __ATOMIC_ACQUIRE);
                /* Free slots first; a dead task's only once there is none,
                 * since telling one costs a syscall per slot. */
                if (pass ? t == 0 || CNG_SYS(__NR_tgkill, pid, t, 0, 0, 0, 0) !=
                                          -ESRCH
                         : t != 0)
                    continue;
                if (!__atomic_compare_exchange_n(&s->tid, &t, tid, 0,
                                                 __ATOMIC_ACQ_REL,
                                                 __ATOMIC_RELAXED))
                    continue; /* another claimant got there first */
                /* Ours now. A step breakpoint the dead task left planted is
                 * accounted for by this record alone: take it down as the
                 * task's own next stop would have, before the record goes. */
                if (pass)
                    cng_pt_step_clear();
                return pt_self_init(s);
            }
        }
        /* None to be had: the first slot of a chunk that did not exist. A
         * claimant that maps the same chunk first takes that slot, and the
         * rest of the chunk is free for the pass above to find. */
        s = cng_tab_at(&g_self, n);
        if (!s)
            return 0;
        long zero = 0;
        if (__atomic_compare_exchange_n(&s->tid, &zero, tid, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return pt_self_init(s);
    }
}

/* The slot given back by its own task, at its exit. Nothing of it may be in
 * use by then: the link is dropped and the step record is down. */
static void pt_self_put(struct pt_self *s) {
    __atomic_store_n(&s->tid, 0, __ATOMIC_RELEASE);
}

struct cng_pt_step *cng_pt_step_self(int create) {
    struct pt_self *s = pt_self_get(create);
    return s ? &s->bkpt : 0;
}

int cng_pt_step_shared(u64 addr, u32 *orig) {
    long tid = sys_gettid(), pid = sys_getpid();
    struct cng_tab_iter it;
    for (struct pt_self *s = cng_tab_first(&g_self, &it); s;
         s = cng_tab_next(&g_self, &it)) {
        long t = __atomic_load_n(&s->tid, __ATOMIC_ACQUIRE);
        if (!t || t == tid)
            continue;
        struct cng_pt_step *st = &s->bkpt;
        if (!__atomic_load_n(&st->live, __ATOMIC_ACQUIRE) || st->addr != addr)
            continue;
        if (CNG_SYS(__NR_tgkill, pid, t, 0, 0, 0, 0) == -ESRCH) {
            /* The task that planted it is gone. Its record is the only
             * account of the original there is: put it back and take the
             * record down, the way its own next stop would have. */
            int one = 1;
            if (__atomic_compare_exchange_n(&st->live, &one, 0, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                cng_pt_poke_text(st->addr, &st->orig, 4);
            continue;
        }
        if (orig)
            *orig = st->orig;
        return 1;
    }
    return 0;
}

void cng_pt_step_mask(u64 addr, void *buf, unsigned long len) {
    struct cng_tab_iter it;
    for (struct pt_self *s = cng_tab_first(&g_self, &it); s;
         s = cng_tab_next(&g_self, &it)) {
        if (!__atomic_load_n(&s->tid, __ATOMIC_ACQUIRE) ||
            !__atomic_load_n(&s->bkpt.live, __ATOMIC_ACQUIRE))
            continue;
        u64 a = s->bkpt.addr;
        u32 orig = s->bkpt.orig;
        /* The four bytes of the word, wherever they fall in the window. */
        for (unsigned k = 0; k < 4; k++)
            if (a + k >= addr && a + k < addr + len)
                ((u8 *)buf)[a + k - addr] = (u8)(orig >> (8 * k));
    }
}

void cng_pt_step_clear_all(void) {
    struct cng_tab_iter it;
    for (struct pt_self *s = cng_tab_first(&g_self, &it); s;
         s = cng_tab_next(&g_self, &it)) {
        struct cng_pt_step *st = &s->bkpt;
        if (!s->tid || !st->live)
            continue;
        st->live = 0;
        cng_pt_poke_text(st->addr, &st->orig, 4);
        st->addr = 0;
    }
}

int cng_pt_active(void) {
    if (!g_pt_local || !g_tab)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s && s->active;
}

int cng_pt_syscall_armed(void) {
    if (!g_pt_local || !g_tab)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s && s->active && s->armed;
}

int cng_pt_traceall(void) {
    if (!g_pt_local)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s && s->traceall;
}

/* A task can carry a filter of ours that it did not stack: a thread created by
 * a traced one, whose clone the tracee's filter lets run natively, or a fork
 * child its tracer does not follow (cng_pt_fork_child) — both inherit every
 * filter, and neither inherits the creator's record, which is keyed by tid.
 * The dispatcher read every trap such a task took for a call it does not
 * handle as one an Android filter makes, and answered ENOSYS: write,
 * sched_yield and getpid failed in a thread made after an attach, and a fork
 * child of a tracee could make nearly no call at all. The tag on the trap
 * (monitor.h) says which filter caught it, so the record is made here from the
 * first such trap, before the dispatcher asks. g_pt_local follows: the record
 * is what it guards. */
void cng_pt_note_trap(int tag) {
    if (tag != CNG_TRAP_TAG_TRACEALL)
        return;
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    if (s && s->traceall)
        return;
    if (!(s = pt_self_get(1)))
        return;
    s->traceall = 1;
    g_pt_local = 1;
}

void cng_pt_set_frame(struct cng_uregs *r, struct cng_ucontext *uc) {
    if (!g_pt_local)
        return;
    struct pt_self *s = pt_self_get(0);
    if (s) {
        s->regs = r;
        s->uc = uc;
    }
}

struct cng_uregs *cng_pt_cur_regs(void) {
    if (!g_pt_local)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s ? s->regs : 0;
}

struct cng_ucontext *cng_pt_cur_uc(void) {
    if (!g_pt_local)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s ? s->uc : 0;
}

/* ---- regset marshalling (runs in the tracee, on its own live frame) ---- */

/* NT_PRFPREG: the FP/SIMD register file, as the kernel's struct
 * user_fpsimd_state lays it out — 32 q registers, then fpsr, fpcr and two
 * reserved words. The kernel has it for every stop, so this answers at every
 * stop too; where it is read from depends on how the stop was reached.
 *
 * In a signal frame — a SIGSYS trap, a signal- or attach-stop taken in one of
 * our handlers — it is the frame's: the kernel appends an _aarch64_ctx-tagged
 * record list to the sigcontext and restores whatever we leave there on
 * sigreturn, so the frame is both the read and the write path. Its FPSIMD
 * record is *not* a user_fpsimd_state: fpsr and fpcr come first, after the
 * header, and the q registers follow, which is why the two are converted
 * rather than copied.
 *
 * A stop of a dispatch bounced to guest context reads and writes the save
 * area the gate keeps the guest's registers in while the dispatch spends them
 * (gate.S, cng_bounce_dispatch; the gframe's fpsave) -- unless the stop came
 * in a window that has them loaded, the guest's own call or the delivery at
 * its end, whose frame then has them and gives them back to the save area.
 * With no signal frame and no save area — the emulated execve's stop — they
 * are the live ones, read and written in place. */
#define PT_FPSIMD_MAGIC 0x46508001
#define PT_SVE_MAGIC    0x53564501
#define PT_EXTRA_MAGIC  0x45585401
#define PT_TPIDR2_MAGIC 0x54504902 /* struct tpidr2_context { head; u64 tpidr2; } */

struct pt_aarch64_ctx {
    u32 magic, size;
};

#define PT_FPSIMD_SZ 528 /* struct user_fpsimd_state */
#define PT_FP_VREGS  0   /* its q0..q31 */
#define PT_FP_FPSR   512
#define PT_FP_FPCR   516
#define PT_REC_FPSR  8 /* and the same in a frame's FPSIMD record */
#define PT_REC_FPCR  12
#define PT_REC_VREGS 16

/* Find the `magic` record in the frame of the current stop, following an
 * EXTRA record to the part of the list the kernel spills beyond the frame
 * (it does for a large SVE vector length). 0 when the stop has no signal
 * frame, or the frame has no such record.
 *
 * The frame has to be the one `r` is in: a stop taken in a guest handler that
 * ran over a dispatch leaves the handler's frame recorded, dead, by the time
 * the dispatch reports its own. The one exception is named: a stop taken
 * inside a dispatch from guest context reports the guest's registers from the
 * dispatch's record, and the FP/SIMD state from the frame of the kick that
 * stopped it (s->fpuc, see pt_inflight_stop). */
static u8 *pt_frame_rec(struct pt_self *s, struct cng_uregs *r, u32 magic) {
    if (!s)
        return 0;
    struct cng_ucontext *uc = s->fpuc;
    if (!uc) {
        if (!s->uc || cng_pt_uregs(s->uc) != r)
            return 0;
        uc = s->uc;
    }
    u8 *p = uc->uc_mcontext.__reserved;
    u8 *end = p + sizeof uc->uc_mcontext.__reserved;
    while (p + sizeof(struct pt_aarch64_ctx) <= end) {
        struct pt_aarch64_ctx *c = (struct pt_aarch64_ctx *)p;
        if (c->magic == 0 || c->size < sizeof *c || c->size > end - p)
            return 0; /* end of the record list */
        if (c->magic == magic)
            return p;
        if (c->magic == PT_EXTRA_MAGIC && c->size >= 24) {
            /* struct extra_context { head; u64 datap; u32 size; ... }: the
             * list goes on at datap, and this record is its last here. */
            u8 *data = (u8 *)(unsigned long)*(u64 *)(p + 8);
            u32 dsize = *(u32 *)(p + 16);
            if (!data)
                return 0;
            p = data;
            end = data + dsize;
            continue;
        }
        p += c->size;
    }
    return 0;
}

/* The live registers, saved and loaded. The directives are for an assembler
 * whose default architecture leaves the FP and SIMD extensions out. */
#define PT_FP_ARCH ".arch_extension fp\n\t.arch_extension simd\n\t"

static void pt_fp_live_save(u8 *out) {
    __asm__ volatile(PT_FP_ARCH
                     "stp q0, q1, [%0, #0]\n\t"
                     "stp q2, q3, [%0, #32]\n\t"
                     "stp q4, q5, [%0, #64]\n\t"
                     "stp q6, q7, [%0, #96]\n\t"
                     "stp q8, q9, [%0, #128]\n\t"
                     "stp q10, q11, [%0, #160]\n\t"
                     "stp q12, q13, [%0, #192]\n\t"
                     "stp q14, q15, [%0, #224]\n\t"
                     "stp q16, q17, [%0, #256]\n\t"
                     "stp q18, q19, [%0, #288]\n\t"
                     "stp q20, q21, [%0, #320]\n\t"
                     "stp q22, q23, [%0, #352]\n\t"
                     "stp q24, q25, [%0, #384]\n\t"
                     "stp q26, q27, [%0, #416]\n\t"
                     "stp q28, q29, [%0, #448]\n\t"
                     "stp q30, q31, [%0, #480]\n\t"
                     "mrs x9, fpsr\n\t"
                     "str w9, [%0, #512]\n\t"
                     "mrs x9, fpcr\n\t"
                     "str w9, [%0, #516]\n\t"
                     "str xzr, [%0, #520]"
                     :
                     : "r"(out)
                     : "x9", "memory");
}

/* No clobbers to declare: the registers written are the guest's, which is the
 * point, and the compiler is not allowed to keep anything of its own there. */
static void pt_fp_live_load(const u8 *in) {
    __asm__ volatile(PT_FP_ARCH
                     "ldp q0, q1, [%0, #0]\n\t"
                     "ldp q2, q3, [%0, #32]\n\t"
                     "ldp q4, q5, [%0, #64]\n\t"
                     "ldp q6, q7, [%0, #96]\n\t"
                     "ldp q8, q9, [%0, #128]\n\t"
                     "ldp q10, q11, [%0, #160]\n\t"
                     "ldp q12, q13, [%0, #192]\n\t"
                     "ldp q14, q15, [%0, #224]\n\t"
                     "ldp q16, q17, [%0, #256]\n\t"
                     "ldp q18, q19, [%0, #288]\n\t"
                     "ldp q20, q21, [%0, #320]\n\t"
                     "ldp q22, q23, [%0, #352]\n\t"
                     "ldp q24, q25, [%0, #384]\n\t"
                     "ldp q26, q27, [%0, #416]\n\t"
                     "ldp q28, q29, [%0, #448]\n\t"
                     "ldp q30, q31, [%0, #480]\n\t"
                     "ldr w9, [%0, #512]\n\t"
                     "msr fpsr, x9\n\t"
                     "ldr w9, [%0, #516]\n\t"
                     "msr fpcr, x9"
                     :
                     : "r"(in)
                     : "x9", "memory");
}

/* The save area of the bounced dispatch whose registers `r` are, outside the
 * windows that have the guest's FP/SIMD state loaded (see above). */
static u8 *pt_fp_saved(struct pt_self *s, struct cng_uregs *r) {
    struct cng_gframe *gf = cng_gframe_cur();
    if (!gf || !gf->fpsave || gf->r != r || gf->reissuing || (s && s->deliver))
        return 0;
    return (u8 *)gf->fpsave;
}

static void pt_fp_get(struct pt_self *s, struct cng_uregs *r, u8 *out) {
    u8 *fs = pt_fp_saved(s, r);
    if (fs) {
        memcpy(out, fs, PT_FPSIMD_SZ);
        memset(out + PT_FP_FPCR + 4, 0, 8);
        return;
    }
    u8 *f = pt_frame_rec(s, r, PT_FPSIMD_MAGIC);
    if (!f) {
        pt_fp_live_save(out);
        return;
    }
    memcpy(out + PT_FP_VREGS, f + PT_REC_VREGS, 512);
    memcpy(out + PT_FP_FPSR, f + PT_REC_FPSR, 4);
    memcpy(out + PT_FP_FPCR, f + PT_REC_FPCR, 4);
    memset(out + PT_FP_FPCR + 4, 0, 8);
}

/* A write replaces the leading `len` bytes and keeps the rest, as the kernel's
 * fpr_set copies in over the current state.
 *
 * A frame taken while the thread's SVE state was live carries it in an SVE
 * record too, and then that is what sigreturn restores the vector registers
 * from — the FPSIMD record only supplies fpsr and fpcr — so a write that
 * stopped at the FPSIMD record would be silently undone. The kernel's own
 * answer to a NT_PRFPREG write over live SVE state is to zero the whole SVE
 * register file and put the new q registers in the bottom of the z registers
 * (sve_sync_from_fpsimd_zeropad); the record is given the same. */
static void pt_fp_set(struct pt_self *s, struct cng_uregs *r, const u8 *in,
                      u32 len) {
    u8 st[PT_FPSIMD_SZ];
    pt_fp_get(s, r, st);
    memcpy(st, in, len > sizeof st ? sizeof st : len);
    u8 *fs = pt_fp_saved(s, r);
    if (fs) {
        memcpy(fs, st, PT_FPSIMD_SZ);
        return;
    }
    u8 *f = pt_frame_rec(s, r, PT_FPSIMD_MAGIC);
    if (!f) {
        pt_fp_live_load(st);
        return;
    }
    memcpy(f + PT_REC_VREGS, st + PT_FP_VREGS, 512);
    memcpy(f + PT_REC_FPSR, st + PT_FP_FPSR, 4);
    memcpy(f + PT_REC_FPCR, st + PT_FP_FPCR, 4);
    /* struct sve_context { head; u16 vl; u16 flags; u16 reserved[2]; }, its
     * registers from offset 16: z0..z31 of vl bytes each, then the predicates.
     * A record no bigger than its header has none (the state was not live). */
    u8 *z = pt_frame_rec(s, r, PT_SVE_MAGIC);
    if (!z)
        return;
    u32 size = ((struct pt_aarch64_ctx *)z)->size;
    u32 vl = *(u16 *)(z + 8);
    if (size <= 16 || vl < 16 || (u64)vl * 32 > size - 16)
        return;
    memset(z + 16, 0, size - 16);
    for (int i = 0; i < 32; i++)
        memcpy(z + 16 + (u64)vl * i, st + PT_FP_VREGS + 16 * i, 16);
}

/* SME's TPIDR2_EL0, the second word of NT_ARM_TLS. The kernel has it where
 * the CPU has SME (system_supports_tpidr2), which is what AT_HWCAP2's
 * HWCAP2_SME says -- forwarded from the host verbatim -- and the register is
 * not even there to read otherwise.
 *
 * A stop with a signal frame finds the guest's value in the frame's TPIDR2
 * record (6.3 on), which sigreturn puts back, and which is the only place it
 * is: a kernel since 6.16 zeroes the register as it enters a handler, ours
 * included. With no frame, or no record in it (5.19 to 6.2 touched nothing),
 * the register is the guest's own. Spelled as its encoding, S3_3_C13_C0_5,
 * for an assembler that does not know SME. */
#define PT_HWCAP2_SME (1UL << 23)

/* The host's auxiliary vector, which the guest's is forwarded from. */
static unsigned long pt_auxval(unsigned long tag) {
    unsigned long *a = cng_host_auxv;
    if (!a)
        return 0;
    for (; a[0]; a += 2)
        if (a[0] == tag)
            return a[1];
    return 0;
}

static int pt_has_sme(void) {
    return (pt_auxval(26 /*AT_HWCAP2*/) & PT_HWCAP2_SME) != 0;
}

static u8 *pt_tpidr2_rec(struct pt_self *s, struct cng_uregs *r) {
    u8 *t = pt_frame_rec(s, r, PT_TPIDR2_MAGIC);
    return t && ((struct pt_aarch64_ctx *)t)->size >= 16 ? t : 0;
}

static u64 pt_tpidr2_get(struct pt_self *s, struct cng_uregs *r) {
    u64 v;
    u8 *t = pt_tpidr2_rec(s, r);
    if (t)
        memcpy(&v, t + 8, 8);
    else
        __asm__ volatile("mrs %0, s3_3_c13_c0_5" : "=r"(v));
    return v;
}

static void pt_tpidr2_set(struct pt_self *s, struct cng_uregs *r, u64 v) {
    u8 *t = pt_tpidr2_rec(s, r);
    if (t)
        memcpy(t + 8, &v, 8);
    else
        __asm__ volatile("msr s3_3_c13_c0_5, %0" ::"r"(v));
}

/* PACIA <Xd>, <Xn>: 0xDAC10000 | (Rn << 5) | Rd, spelled as a raw instruction
 * word so a baseline armv8-a assembler accepts it. Only ever executed once
 * AT_HWCAP has said the CPU has address authentication — it is UNDEFINED, not a
 * NOP, on one that does not. */
static u64 pt_pac_sign(u64 ptr, u64 mod) {
    register u64 x0 __asm__("x0") = ptr;
    register u64 x1 __asm__("x1") = mod;
    __asm__ volatile(".inst 0xdac10020" : "+r"(x0) : "r"(x1));
    return x0;
}

/* The pointer-authentication mask, for NT_ARM_PAC_MASK.
 *
 * The kernel's answer is GENMASK(54, vabits_actual) — the bits a signed user
 * pointer carries its PAC in — and we have no way to ask it for that: reading
 * it back is itself a ptrace request, and the VA size is not exported anywhere
 * a program can read. So it is measured instead. Sign one pointer under many
 * modifiers and OR the differences: every bit of the PAC field flips in about
 * half the samples, so after this many the union *is* the field, while every
 * bit outside it never moves. Bits above 54 are dropped, since the kernel's
 * mask never includes the top byte whether or not TBI is on.
 *
 * gdb asks for this whenever AT_HWCAP advertises PACA — which we forward from
 * the host verbatim — and treats a failure as fatal, so an -EINVAL here is the
 * "unable to fetch pauth registers" that stops a session before it starts. */
#define PT_HWCAP_PACA (1UL << 30)

static u64 pt_pac_mask(void) {
    static u64 cached;
    static int done;
    if (__atomic_load_n(&done, __ATOMIC_ACQUIRE))
        return cached;
    u64 mask = 0;
    if (pt_auxval(16 /*AT_HWCAP*/) & PT_HWCAP_PACA) {
        u64 p = (u64)(unsigned long)&cached & 0x00FFFFFFFFFFFFFFuLL;
        for (int i = 0; i < 96; i++)
            mask |= pt_pac_sign(p, (u64)i * 0x9E3779B97F4A7C15uLL) ^ p;
        mask &= 0x007FFFFFFFFFFFFFuLL;
    }
    cached = mask;
    __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
    return mask;
}

/* The kernel's geometry for each regset served here, which ptrace_regset
 * applies before the regset is so much as asked: a length that is not a whole
 * number of `unit`s is EINVAL, a longer one is cut to `size`, and the cut
 * length is what iov_len says afterwards — for a write as for a read. 0 for a
 * regset this does not have. */
static u32 pt_regset_geom(u64 which, u32 *size) {
    switch (which) {
    case CNG_NT_PRSTATUS:
        *size = (u32)sizeof(struct cng_uregs);
        return 8;
    case CNG_NT_PRFPREG:
        *size = PT_FPSIMD_SZ;
        return 4;
    case CNG_NT_ARM_TLS: /* TPIDR_EL0 and TPIDR2_EL0: two words since 5.19 */
        *size = 16;
        return 8;
    case CNG_NT_ARM_TAGGED_ADDR_CTRL:
        *size = 8;
        return 8;
    case CNG_NT_ARM_SYSTEM_CALL:
        *size = 4;
        return 4;
    case CNG_NT_ARM_PAC_MASK:
        *size = 16;
        return 8;
    }
    return 0;
}

/* pstate bits a write may not set: an exception level other than EL0t, the
 * AArch32 bit, and the D/A/I/F masks. The kernel's gpr_set refuses such a file
 * whole (valid_user_regs) rather than return to user mode with it; here,
 * sigreturn would kill the task for it instead. */
#define PT_PSTATE_BAD 0x3dfull

static u32 pt_build_regset(struct pt_self *s, struct cng_uregs *r, u32 which,
                           u8 *out) {
    switch (which) {
    case CNG_NT_PRSTATUS:
        memcpy(out, r, sizeof *r);
        return (u32)sizeof *r;
    case CNG_NT_PRFPREG:
        pt_fp_get(s, r, out);
        return PT_FPSIMD_SZ;
    case CNG_NT_ARM_TLS: {
        /* tls_get: TPIDR_EL0, then TPIDR2_EL0 -- 0 on a CPU without SME.
         * The guest's own, which a handler of ours keeps while the host's is
         * in the register (sigsys.c, cng_guest_tp). */
        u64 tls[2] = {0, 0};
        tls[0] = cng_guest_tp();
        if (pt_has_sme())
            tls[1] = pt_tpidr2_get(s, r);
        memcpy(out, tls, sizeof tls);
        return (u32)sizeof tls;
    }
    case CNG_NT_ARM_SYSTEM_CALL: {
        s32 nr = s && s->link ? (s32)s->link->sc_nr : -1;
        memcpy(out, &nr, 4);
        return 4;
    }
    case CNG_NT_ARM_PAC_MASK: {
        /* struct user_pac_mask { data_mask, insn_mask } — one value twice, as
         * the kernel reports it (the two can differ only under TCR_EL1.TBID*,
         * which Linux does not use). */
        u64 m = pt_pac_mask();
        if (!m)
            return 0; /* no address authentication: -EINVAL, as the kernel says */
        u64 pac[2] = {m, m};
        memcpy(out, pac, sizeof pac);
        return (u32)sizeof pac;
    }
    case CNG_NT_ARM_TAGGED_ADDR_CTRL: {
        /* MTE's tagged-address control. gdb asks for it whenever AT_HWCAP2 says
         * MTE, and is fatal about a failure the same way. The task can read its
         * own through prctl, so no ptrace is needed to answer. */
        long v = sys_prctl(CNG_PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0);
        if (v < 0)
            return 0;
        u64 ctl = (u64)v;
        memcpy(out, &ctl, sizeof ctl);
        return (u32)sizeof ctl;
    }
    default:
        return 0;
    }
}

/* update_syscall_orig_x0_after_ptrace, as gpr_set and system_call_set call it
 * (e057b9477232, "arm64: syscall: Ensure saved x0 is kept in-sync with tracer
 * updates", and its follow-up): at a call's entry stop orig_x0 is x0 as the
 * tracer leaves it -- what GET_SYSCALL_INFO reports and a restart starts from
 * -- unless the call is -1, whose x0 is the answer by then. */
static void pt_orig_x0_sync(struct pt_self *s, const struct cng_uregs *r) {
    if (!s || !s->at_entry || !s->link || (s32)s->link->sc_nr == -1)
        return;
    s->orig_x0 = r->x[0];
    s->link->sc_args[0] = r->x[0];
}

static long pt_apply_regset(struct pt_self *s, struct cng_uregs *r, u32 which,
                            const u8 *in, u32 len) {
    switch (which) {
    case CNG_NT_PRSTATUS: {
        /* A short write replaces that much of the file and keeps the rest,
         * as the kernel's copies in over the current registers. */
        struct cng_uregs nr = *r;
        memcpy(&nr, in, len > sizeof nr ? sizeof nr : len);
        if (nr.pstate & PT_PSTATE_BAD)
            return -EINVAL;
        *r = nr;
        pt_orig_x0_sync(s, r);
        return 0;
    }
    case CNG_NT_PRFPREG:
        pt_fp_set(s, r, in, len);
        return 0;
    case CNG_NT_ARM_TLS: {
        /* tls_set: the write over the two words as they stand -- 8 bytes
         * are TPIDR_EL0 alone -- and TPIDR2_EL0 taken only where the CPU has
         * it, a write of it ignored elsewhere. */
        u64 tls[2];
        pt_build_regset(s, r, CNG_NT_ARM_TLS, (u8 *)tls);
        memcpy(tls, in, len > sizeof tls ? sizeof tls : len);
        cng_guest_tp_set(tls[0]);
        if (pt_has_sme())
            pt_tpidr2_set(s, r, tls[1]);
        return 0;
    }
    case CNG_NT_ARM_TAGGED_ADDR_CTRL: {
        u64 ctl;
        if (len < 8)
            return -EINVAL;
        memcpy(&ctl, in, 8);
        return sys_prctl(CNG_PR_SET_TAGGED_ADDR_CTRL, (long)ctl, 0, 0, 0) < 0
                   ? -EINVAL
                   : 0;
    }
    /* NT_ARM_PAC_MASK is read-only in the kernel too (its regset has no
     * setter), so it falls through to the -EINVAL below. */
    case CNG_NT_ARM_SYSTEM_CALL: {
        s32 nr;
        if (len < 4)
            return -EINVAL;
        memcpy(&nr, in, 4);
        /* Redirect or cancel (-1) the in-flight syscall — the only way to do
         * that on arm64, where the kernel does not re-read x8 after the stop. */
        if (s && s->link)
            s->link->sc_nr = nr;
        pt_orig_x0_sync(s, r);
        return 0;
    }
    default:
        return -EINVAL;
    }
}

/* ---- tracee memory access ---- */

/* Protection of the mapping holding `addr`, from /proc/self/maps, or -1 if it
 * cannot be determined. Only used to put a text page back the way it was after
 * a breakpoint poke, so a miss falls back to the r-xp that text always is. */
static u64 pt_hex(char **p) {
    u64 v = 0;
    for (;; (*p)++) {
        char c = **p;
        int d = (c >= '0' && c <= '9')   ? c - '0'
                : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                                         : -1;
        if (d < 0)
            return v;
        v = v * 16 + (u64)d;
    }
}

static int pt_prot_of(u64 addr) {
    char name[40];
    cng_own_name("maps", name, sizeof name);
    long fd = sys_openat(CNG_AT_FDCWD, name, CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    /* Small on purpose: a POKETEXT can be serviced from a stop taken on a
     * guest thread's stack, which for a Go goroutine is 8 KiB and already holds
     * the kernel's ~4.5 KiB signal frame. A line split across two reads is
     * carried over by keeping the tail at the front of the next buffer. */
    char buf[1024];
    int prot = -1;
    long n, keep = 0;
    while ((n = sys_read((int)fd, buf + keep, sizeof buf - 1 - (size_t)keep)) >
           0) {
        n += keep;
        buf[n] = 0;
        char *p = buf, *nl;
        while (prot < 0 && (nl = strchr(p, '\n'))) {
            *nl = 0;
            char *q = p;
            u64 lo = pt_hex(&q); /* "lo-hi perms ..." */
            if (*q == '-') {
                q++;
                u64 hi = pt_hex(&q);
                if (*q == ' ' && addr >= lo && addr < hi) {
                    prot = (q[1] == 'r' ? CNG_PROT_READ : 0) |
                           (q[2] == 'w' ? CNG_PROT_WRITE : 0) |
                           (q[3] == 'x' ? CNG_PROT_EXEC : 0);
                }
            }
            p = nl + 1;
        }
        if (prot >= 0)
            break;
        keep = (long)strlen(p);
        if (keep >= (long)sizeof buf - 1)
            keep = 0; /* pathological line: drop it */
        else
            memmove(buf, p, (size_t)keep);
    }
    sys_close((int)fd);
    return prot;
}

/* Write `len` bytes at `addr` the way PTRACE_POKETEXT does: through a
 * write-protected mapping (a breakpoint lands in read-only text), and coherent
 * with the instruction stream afterwards. Returns 0 or -EIO. */
/* One poke into protected text at a time, process-wide. The write is a
 * three-step dance — make the page writable, store, put it back — and two
 * tasks dancing on the same page at once stepped on each other: one restored
 * read-only between the other's mprotect and its store, which came back EIO,
 * or read the page's protection while the other had it writable and left it
 * so. Two threads single-stepped through the same instruction do exactly this.
 * Held by tid so a task that holds it can poke again from a handler, and taken
 * over from a task that died holding it. */
static long g_poke_owner;
static int g_poke_depth;

static void pt_poke_lock(void) {
    long me = sys_gettid(), cur;
    for (int spin = 0;; spin++) {
        cur = __atomic_load_n(&g_poke_owner, __ATOMIC_ACQUIRE);
        if (cur == me) {
            g_poke_depth++;
            return;
        }
        long none = 0;
        if (cur == 0 &&
            __atomic_compare_exchange_n(&g_poke_owner, &none, me, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            g_poke_depth = 1;
            return;
        }
        if (spin > 100 && cur &&
            CNG_SYS(__NR_tgkill, sys_getpid(), cur, 0, 0, 0, 0) == -ESRCH)
            __atomic_compare_exchange_n(&g_poke_owner, &cur, 0, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
}

static void pt_poke_unlock(void) {
    if (--g_poke_depth == 0)
        __atomic_store_n(&g_poke_owner, 0, __ATOMIC_RELEASE);
}

long cng_pt_poke_text(u64 addr, const void *src, unsigned len) {
    unsigned char word[8];
    if (len > sizeof word || cng_user_copyin(word, src, len) < 0)
        return -EIO;
    pt_poke_lock();
    long w = cng_user_copyout((void *)addr, word, len);
    if (w == 0) {
        cng_flush_icache((void *)addr, (void *)(addr + len));
        pt_poke_unlock();
        return 0;
    }
    /* The page this lands in, at whatever the page size is here: mprotect takes
     * a page-aligned address, so rounding to 4 KiB on a 16 KiB kernel — which
     * is what the Android devices this targets run — refuses the call with
     * EINVAL and a breakpoint into read-only text comes back -EIO. */
    unsigned long page = cng_page_down((unsigned long)addr);
    unsigned long end = cng_page_up((unsigned long)addr + len);
    int prot = pt_prot_of(addr);
    if (prot < 0)
        prot = CNG_PROT_READ | CNG_PROT_EXEC;
    if (sys_mprotect((void *)page, (size_t)(end - page),
                     prot | CNG_PROT_READ | CNG_PROT_WRITE) < 0) {
        pt_poke_unlock();
        return -EIO;
    }
    w = cng_user_copyout((void *)addr, word, len);
    cng_flush_icache((void *)addr, (void *)(addr + len));
    sys_mprotect((void *)page, (size_t)(end - page), prot);
    pt_poke_unlock();
    return w < 0 ? -EIO : 0;
}

/* Copy as much of [addr, addr+len) as is accessible, the way process_vm_readv
 * reports a partial transfer: with GUP, to which the hole under a stack is not
 * there (uaccess.c). Returns the byte count. */
static u32 pt_copy_out(u64 addr, u8 *dst, u32 len) {
    if (cng_user_lookin(dst, (const void *)addr, len) == 0)
        return len;
    u32 done = 0;
    while (done < len &&
           cng_user_lookin(dst + done, (const void *)(addr + done), 1) == 0)
        done++;
    return done;
}

static u32 pt_copy_in(u64 addr, const u8 *src, u32 len) {
    if (cng_user_lookout((void *)addr, src, len) == 0)
        return len;
    u32 done = 0;
    while (done < len &&
           cng_user_lookout((void *)(addr + done), src + done, 1) == 0)
        done++;
    return done;
}

/* ---- tracee: leaving traced state ---- */

static void pt_self_detach(struct pt_self *s) {
    if (!s)
        return;
    struct pt_link *e = s->link;
    int was = s->active;
    s->link = 0;
    s->active = s->armed = s->step = s->skip_exit_stop = 0;
    if (e) {
        __atomic_store_n(&e->state, PT_ST_RUNNING, __ATOMIC_RELEASE);
        pt_free(e);
    }
    if (was) {
        cng_pt_step_clear();
        pt_traced_dec(1);
    }
}

/* Task `tid`'s state letter (/proc/<tid>/stat), and its parent into
 * `ppid_out` when asked for -- 0 there when it cannot be read. 0 for a task
 * /proc has no entry for, '?' for one whose entry cannot be read. */
static char pt_task_stat(s32 tid, s32 *ppid_out) {
    if (ppid_out)
        *ppid_out = 0;
    char path[64];
    cng_snprintf(path, sizeof path, "/proc/%d/stat", (int)tid);
    long fd = sys_openat(CNG_AT_FDCWD, path, CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0) /* gone; no descriptor to look with says nothing of it */
        return fd == -EMFILE || fd == -ENFILE || fd == -ENOMEM ? '?' : 0;
    char buf[256];
    long n = sys_read((int)fd, buf, sizeof buf - 1);
    sys_close((int)fd);
    if (n <= 0)
        return '?';
    buf[n] = 0;
    char *rp = strrchr(buf, ')'); /* comm can hold spaces and parens */
    if (!rp || !rp[1])
        return '?';
    const char *p = rp + 1;
    while (*p == ' ')
        p++;
    char st = *p++;
    if (ppid_out) { /* the field after the state is the parent's pid */
        while (*p == ' ')
            p++;
        s32 par = 0;
        while (*p >= '0' && *p <= '9')
            par = par * 10 + (*p++ - '0');
        *ppid_out = par;
    }
    return st ? st : '?';
}

/* Is task `tid` gone (reaped) or a zombie? A tracer that died leaves its
 * tracees parked forever otherwise. `ppid_out`, when asked for, gets the task's
 * parent — 0 if there was no /proc entry to read it from. A task /proc does
 * not show counts as gone, and that is more than the reaped ones: under
 * hidepid=2 (every Android since 7) a kernel before 4.10 shows only a task the
 * reader may ptrace, and one whose mm is gone — exiting, or a zombie — is
 * nobody's to ptrace. */
static int pt_task_dead(s32 tid, s32 *ppid_out) {
    char st = pt_task_stat(tid, ppid_out);
    return !st || st == 'Z' || st == 'X' || st == 'x';
}

/* Is task `tid` a child of ours, exited or not? Asked of the kernel, for
 * where /proc will not say (see pt_task_dead): a waitid that only peeks at
 * what it would collect fails ECHILD for anything else. waitid takes __WALL
 * only since 4.7 and refuses it EINVAL before, where a child whose exit
 * signal is not SIGCHLD cannot be asked about at all. */
static int pt_our_child(s32 tid) {
    u8 si[128];
    long opts = 4 /*WEXITED*/ | 1 /*WNOHANG*/ | 0x01000000 /*WNOWAIT*/;
    long r = CNG_SYS(__NR_waitid, 1 /*P_PID*/, tid, si, opts | CNG_WALL, 0, 0);
    if (r == -EINVAL)
        r = CNG_SYS(__NR_waitid, 1 /*P_PID*/, tid, si, opts, 0, 0);
    return r == 0;
}

/* ---- tracee: a detach in a group stop ----
 *
 * A group stop outlasts the trace: a tracee detached while it is in force --
 * no SIGCONT since the stop signal, or since the stop an attach found it in
 * -- stops again as the tracer lets it go (__ptrace_unlink), however its
 * tracer had resumed it meanwhile, and its real parent is told nothing new.
 * Here it ran on. The last of its group's traced threads to be let go stops
 * the process for real (a sibling still traced would be frozen in its
 * service loop): with SIGSTOP, which nothing catches, from inside the stop
 * it leaves, before any guest instruction. The host reports that stop to the
 * real parent, which a tracer that is that parent, where the parent had
 * taken the report of the stop it was attached in, takes back
 * (pt_restop_absorb); a report not taken stands in for the one the kernel
 * keeps. */
static int pt_detach_restop(const struct pt_link *e) {
    return __atomic_load_n(&e->jc_stopped, __ATOMIC_ACQUIRE) &&
           !pt_group_traced_other(e);
}

static void pt_restop_self(void) {
    CNG_SYS(__NR_kill, sys_getpid(), 19 /*SIGSTOP*/, 0, 0, 0, 0);
}

/* ---- tracee: a tracer that has ended ---- */

/* Has the tracer of `e`, our link, let go of it (pt_let_go)? The link is ours
 * to give back then, once that has written its last to it, the command that
 * says so -- some instructions after what this reads first. */
static int pt_is_let_go(const struct pt_link *e) {
    if (__atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) != PT_LET_GO)
        return 0;
    for (int spin = 0; spin < 4096 &&
                       (s32)(__atomic_load_n(&e->cmd_seq, __ATOMIC_ACQUIRE) -
                             (u32)e->arg) < 0;
         spin++)
        __asm__ volatile("yield");
    return 1;
}

/* What a stop leaves its tracee when its tracer ends: the code it has at that
 * moment, which exit_ptrace leaves alone. A signal-delivery stop's is its
 * signal, until a wait collects the stop (wait_task_stopped): "the pending
 * signal is injected" (ptrace(2)). It used to be dropped. A stop that is the
 * tracer's alone leaves nothing. */
static int pt_orphaned_sig(const struct pt_self *s, const struct pt_link *e) {
    return s->stop_si && !__atomic_load_n(&e->reported, __ATOMIC_ACQUIRE)
               ? (int)e->stop_sig
               : 0;
}

/* ---- tracee: the service loop ---- */

/* Answer tracer commands while parked. Returns the signal to inject on resume
 * (0 = none/suppressed). `seen` is the cmd_seq sampled *before* the stop was
 * published: the tracer can only post a command after observing STOPPED, so any
 * command it posts advances past `seen` and cannot be missed. */
static int pt_service_loop(struct pt_self *s, struct cng_uregs *r,
                           struct pt_link *e, u32 seen) {
    int inject = 0, restop = 0, again = 0;
    for (;;) {
        while (__atomic_load_n(&e->cmd_seq, __ATOMIC_ACQUIRE) == seen) {
            /* Let go of just before the stop: nobody is to say so again. */
            if (!pt_is_let_go(e))
                fx_wait(&e->cmd_seq, seen,
                        again < 10 && !__atomic_load_n(&e->reported,
                                                       __ATOMIC_ACQUIRE)
                            ? 50
                            : 500);
            if (__atomic_load_n(&e->cmd_seq, __ATOMIC_ACQUIRE) != seen)
                break;
            s32 tr = __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE);
            if (tr <= 0 || pt_task_dead(tr, 0)) {
                /* The tracer died. The kernel detaches its tracees (killing
                 * them first under PTRACE_O_EXITKILL); do the same rather than
                 * park here forever. */
                u32 opts = __atomic_load_n(&e->options, __ATOMIC_ACQUIRE);
                inject = pt_orphaned_sig(s, e);
                restop = pt_detach_restop(e);
                pt_self_detach(s);
                if (opts & CNG_PTRACE_O_EXITKILL)
                    CNG_SYS(__NR_kill, sys_getpid(), 9 /*SIGKILL*/, 0, 0, 0, 0);
                if (restop)
                    pt_restop_self();
                return inject;
            }
            /* Still unreaped after a while: a thread of the tracer's in a wait
             * the kernel makes may have missed our wake -- one that landed
             * while a guest handler ran on top of the wait, which the kernel
             * then restarted. Told again until it is collected, and by that
             * alone: a kernel sends one SIGCHLD for a stop, and a tracer that
             * took half a second over its wait was told of the stop twice. */
            if (!__atomic_load_n(&e->reported, __ATOMIC_ACQUIRE)) {
                pt_kick_waiters(tr);
                again++;
            }
        }
        seen = __atomic_load_n(&e->cmd_seq, __ATOMIC_ACQUIRE);
        int leave = 0;
        switch (e->cmd) {
        case PT_CMD_PEEK: {
            /* access_remote_vm's, as POKE is: it grows a stack, where the
             * process_vm_* of READ and WRITE below do not. */
            u64 w = 0;
            e->result = cng_user_copyin(&w, (const void *)e->addr, 8) == 0 ? 0 : -EIO;
            cng_pt_step_mask(e->addr, &w, 8); /* no task's step brk is shown */
            memcpy(e->data, &w, 8);
            e->rlen = 8;
            break;
        }
        case PT_CMD_POKE:
            e->result = cng_pt_poke_text(e->addr, &e->arg, 8);
            break;
        case PT_CMD_READ: {
            u32 n = e->arg > PT_MBOX ? PT_MBOX : (u32)e->arg;
            e->rlen = pt_copy_out(e->addr, e->data, n);
            cng_pt_step_mask(e->addr, e->data, e->rlen);
            e->result = (s64)e->rlen;
            break;
        }
        case PT_CMD_WRITE: {
            u32 n = e->arg > PT_MBOX ? PT_MBOX : (u32)e->arg;
            e->rlen = pt_copy_in(e->addr, e->data, n);
            e->result = (s64)e->rlen;
            break;
        }
        case PT_CMD_GETREGS: {
            u32 n = pt_build_regset(s, r, (u32)e->addr, e->data);
            e->rlen = n;
            e->result = n ? 0 : -EINVAL;
            break;
        }
        case PT_CMD_SETREGS:
            e->result = pt_apply_regset(s, r, (u32)e->addr, e->data, e->rlen);
            break;
        case PT_CMD_RESUME:
            s->armed = (e->arg == PT_RES_SYSCALL);
            s->step = (e->arg == PT_RES_SINGLESTEP);
            inject = (int)e->addr;
            e->result = 0;
            __atomic_store_n(&e->state, PT_ST_RUNNING, __ATOMIC_RELEASE);
            leave = 1;
            break;
        case PT_CMD_DETACH:
            inject = (int)e->addr;
            restop = e->arg != 0; /* pt_detach_restop, the tracer's to say */
            e->result = 0;
            pt_self_detach(s);
            leave = 1;
            break;
        case PT_CMD_LET_GO: /* as above, and with nobody there for an answer */
            inject = pt_orphaned_sig(s, e);
            restop = pt_detach_restop(e);
            pt_self_detach(s);
            if (restop)
                pt_restop_self();
            return inject;
        default:
            e->result = -EIO;
            break;
        }
        __atomic_add_fetch(&e->done_seq, 1, __ATOMIC_RELEASE);
        fx_wake(&e->done_seq);
        if (leave) {
            if (restop)
                pt_restop_self();
            return inject;
        }
    }
}

/* regs->syscallno at a stop, which NT_ARM_SYSTEM_CALL reads and writes
 * (e->sc_nr). A syscall stop and the events a call reports from inside
 * itself (fork, clone, exec, exit) show the call's number, and a write there
 * is the call's (an entry stop's redirects it). Every other stop is
 * get_signal's on the way back to user space, after do_signal's
 * forget_syscall, or follows an exception the kernel enters with
 * NO_SYSCALL: it starts at -1, and a write there lasts until the kernel is
 * entered again -- a fatal signal's exit event, the next signal's stop, the
 * group stop a substituted SIGSTOP makes all show it, user code run since
 * does not. Here the kernel is entered again at the next trap
 * (cng_pt_syscall_entry), or the stop is taken on a frame other than the one
 * the last such stop left: one the guest ran on to. One taken inside a call
 * -- a fork child's first stop, a legacy exec's SIGTRAP, a kick's stop in a
 * dispatch -- gives the call its number back afterwards. It used to be the
 * last call's number at every stop, and 0 at a fork child's first. */
static int pt_call_stop(const struct pt_self *s, int event, int sc_stop) {
    return sc_stop || (s->in_call && event && event != CNG_PTRACE_EVENT_STOP);
}

static s32 pt_stop_nr(const struct pt_self *s, const struct cng_uregs *r) {
    if (s->keep && s->keep_traps == s->traps &&
        !memcmp(&s->keep_regs, r, sizeof *r))
        return s->keep_nr;
    return -1;
}

/* Publish a stop and park until the tracer resumes us. Returns the signal it
 * asked us to inject (0 = none).
 *
 * A SEIZE'd tracee owes a PTRACE_EVENT_STOP trap for an INTERRUPT and for
 * every SIGCONT (interrupt_pending, pt_route_cont), which the kernel takes on
 * the way back to user space before any signal (do_jobctl_trap): one asked
 * for while it is stopped is taken as the stop ends -- after the call's exit
 * stop, for a syscall-entry stop the call is made from -- and one such trap
 * answers all that were asked for until it was taken ("STOP trap clears
 * NOTIFY"). */
static int pt_stop(struct pt_self *s, struct cng_uregs *r, int stop_sig,
                   int event, int sc_stop, int si_code, u64 addr) {
    struct pt_link *e = s ? s->link : 0;
    if (!e || s->in_stop)
        return stop_sig;
    if (pt_is_let_go(e)) {
        /* Nobody's tracee any more: a signal is its own, and a stop that is
         * a tracer's alone is not made. */
        pt_self_detach(s);
        return s->stop_si ? stop_sig : 0;
    }
    s->in_stop = 1;
    /* Our own step breakpoint must not be visible to the tracer's PEEKTEXT. */
    cng_pt_step_clear();
    int inject = 0, inject0 = -1;
    for (;;) {
        if (event == CNG_PTRACE_EVENT_STOP)
            __atomic_store_n(&e->interrupt_pending, 0, __ATOMIC_RELEASE);
        int callstop = pt_call_stop(s, event, sc_stop);
        e->sc_nr = callstop ? s->call_nr : pt_stop_nr(s, r);
        u32 seen = __atomic_load_n(&e->cmd_seq, __ATOMIC_ACQUIRE);
        e->stop_sig = (u32)stop_sig;
        e->event = (u32)event;
        e->syscall_stop = (u32)sc_stop;
        e->sc_op = sc_stop == 1   ? PT_SCI_ENTRY
                   : sc_stop == 2 ? PT_SCI_EXIT
                                  : PT_SCI_NONE;
        e->si_signo = stop_sig;
        /* An event's is the stop's signal with the event above it
         * (ptrace_do_notify): SIGTRAP, or a group stop's own signal. */
        e->si_code = si_code ? si_code : (event ? ((event << 8) | stop_sig) : 0);
        e->fault_addr = addr;
        e->si_errno = 0;
        e->si_full = s->stop_si != 0;
        if (s->stop_si)
            memcpy(e->si_raw, s->stop_si, sizeof e->si_raw);
        __atomic_store_n(&e->reported, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&e->state, PT_ST_STOPPED, __ATOMIC_RELEASE);
        pt_wake_tracer(__atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE));
        inject = pt_service_loop(s, r, e, seen);
        if (s->link != e)
            break; /* detached at the stop: nothing of its is ours now */
        if (callstop) {
            s->call_nr = (s32)e->sc_nr;
        } else {
            s->keep = 1;
            s->keep_nr = (s32)e->sc_nr;
            s->keep_traps = s->traps;
            s->keep_regs = *r;
        }
        /* The trap a SIGCONT or an INTERRUPT asked for meanwhile: what the
         * stop it ends was resumed with is kept for the caller (an EVENT_STOP
         * has no signal to inject). */
        if (sc_stop != 1 && e->seize && s->active &&
            __atomic_exchange_n(&e->interrupt_pending, 0, __ATOMIC_ACQ_REL)) {
            if (inject0 < 0)
                inject0 = inject;
            stop_sig = pt_trap_sig(e);
            event = CNG_PTRACE_EVENT_STOP;
            sc_stop = 0;
            si_code = 0;
            addr = 0;
            s->stop_si = 0;
            continue;
        }
        /* Resumed with PTRACE_SINGLESTEP: arm the temporary breakpoint that
         * brings us back after one instruction. Not at a syscall-*entry* stop,
         * where the step is the syscall itself and the stop is reported once it
         * returns (cng_pt_step_report) — exactly where TIF_SINGLESTEP reports
         * it. */
        if (!s->step || !s->active || sc_stop == 1)
            break;
        if (cng_pt_step_plant(r) == 0)
            break;
        /* The instruction cannot be decoded (a pointer-authenticated branch),
         * so there is nowhere to put the breakpoint. Report the step stop again
         * at the same pc — a step that did not advance, which a debugger can
         * see and act on — rather than resume a "stepping" tracee that would
         * then run to the next syscall or signal without stopping. */
        stop_sig = 5 /*SIGTRAP*/;
        event = 0;
        sc_stop = 0;
        si_code = 2 /*TRAP_TRACE*/;
        addr = r->pc;
        s->stop_si = 0; /* the step's own siginfo, not the stop's before it */
    }
    s->in_stop = 0;
    return inject0 >= 0 ? inject0 : inject;
}

/* ---- tracee: stop reports ---- */

int cng_pt_syscall_entry(struct cng_uregs *r, long *nr_out) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return 1;
    struct pt_link *e = s->link;
    /* el0_svc_common: the number is x8's low 32 bits, an int -- regs->
     * syscallno -- and orig_x0 is x0 as the svc found it, before the entry
     * stop: what a restart the kernel shows starts from. An entry to the
     * kernel, which a stop outside a call before it no longer lasts past. */
    s32 nr = (s32)(u32)r->x[8];
    s->orig_x0 = r->x[0];
    s->traps++;
    s->keep = 0;
    s->rs_on = 0;
    s->back_on = 0;
    s->in_call = 1;
    s->call_nr = nr;
    s->entry_seen = s->armed;
    if (!s->armed) {
        *nr_out = nr;
        return 1;
    }
    for (int i = 0; i < 6; i++)
        e->sc_args[i] = r->x[i];
    e->sc_pc = r->pc;
    e->sc_sp = r->sp;
    /* A syscall the guest itself issued as -1 answers -ENOSYS, and the
     * tracer sees that as the pending result — exactly as arm64's
     * el0_svc_common sets it before the entry stop (NO_SYSCALL only: any
     * other number is an unknown one, which do_ni_syscall answers). */
    if (nr == -1)
        r->x[0] = (u64)(s64)-ENOSYS;
    u64 x8_before = r->x[8];
    s->at_entry = 1;
    pt_stop(s, r, 5 /*SIGTRAP*/, 0, 1, 0, 0);
    s->at_entry = 0;
    if (!s->active) { /* detached at the stop */
        *nr_out = (s32)(u32)r->x[8];
        return 1;
    }
    /* The syscall number after the stop. NT_ARM_SYSTEM_CALL is the kernel's
     * only channel for this on arm64 (x8 is not re-read), and it is what
     * proot-style tracers use; we also honor a plain x8 rewrite, which the
     * kernel ignores, so a tracer carrying x86 habits still works here. */
    s32 nr2 = s->call_nr;
    if (r->x[8] != x8_before)
        nr2 = (s32)(u32)r->x[8];
    s->call_nr = nr2;
    *nr_out = nr2;
    if (nr2 == -1)
        return 0; /* cancelled: x0 is whatever the tracer left */
    /* ...and orig_x0 is x0 as the tracer left it, for a call that is made:
     * what a restart starts from (e057b9477232, "arm64: syscall: Ensure saved
     * x0 is kept in-sync with tracer updates", in every stable kernel). It
     * used to stay x0 as the svc found it, so a signal's stop showed, and the
     * restart made, the call the tracer had changed. */
    s->orig_x0 = r->x[0];
    return 1;
}

void cng_pt_syscall_exit(struct cng_uregs *r) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return;
    /* Only a syscall whose entry stop was reported owes an exit stop. Without
     * this, a tracer that armed PTRACE_SYSCALL from a stop taken *inside* a
     * syscall — the group-stop of a self-directed SIGSTOP, which is where every
     * strace session starts — would be handed a stray exit stop and have its
     * entry/exit pairing inverted for the rest of the run. */
    if (s->armed && s->entry_seen) {
        s->entry_seen = 0;
        if (s->skip_exit_stop) {
            s->skip_exit_stop = 0;
        } else {
            struct pt_link *e = s->link;
            e->sc_rval = (s64)r->x[0];
            e->sc_pc = r->pc;
            e->sc_sp = r->sp;
            pt_stop(s, r, 5 /*SIGTRAP*/, 0, 2, 0, 0);
        }
    }
    /* The call is over: what stops on the way back to user space is
     * get_signal's. A skip meant for it goes with it, whether or not there
     * was a stop to skip. */
    s->skip_exit_stop = 0;
    s->in_call = 0;
}

int cng_pt_entry_owed(void) {
    if (!g_pt_local)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s && s->entry_seen;
}

void cng_pt_call_set(int owed, long nr) {
    if (!g_pt_local)
        return;
    struct pt_self *s = pt_self_get(0);
    if (!s)
        return;
    s->entry_seen = owed;
    s->in_call = 1;
    s->call_nr = (s32)nr;
}

u64 cng_pt_orig_x0(u64 x0) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    return s && s->active && s->in_call ? s->orig_x0 : x0;
}

int cng_pt_stepping(void) {
    if (!g_pt_local || !g_tab)
        return 0;
    struct pt_self *s = pt_self_get(0);
    return s && s->active && s->step;
}

void cng_pt_step_report(struct cng_uregs *r) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->step || !s->link)
        return;
    cng_pt_step_clear();
    /* si_code TRAP_TRACE: a step completed, as opposed to the TRAP_BRKPT of a
     * breakpoint. gdb distinguishes them. */
    pt_stop(s, r, 5 /*SIGTRAP*/, 0, 0, 2 /*TRAP_TRACE*/, r->pc);
}

void cng_pt_exec_call(s32 *nr, int *owed) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    int in = s && s->active && s->in_call;
    *nr = in ? s->call_nr : __NR_execve;
    *owed = in && s->entry_seen;
}

void cng_pt_report_exec(struct cng_uregs *r, s32 nr, int owed) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return;
    struct pt_link *e = s->link;
    int event = (__atomic_load_n(&e->options, __ATOMIC_ACQUIRE) &
                 CNG_PTRACE_O_TRACEEXEC)
                    ? CNG_PTRACE_EVENT_EXEC
                    : 0;
    /* The call being finished is the exec'ing thread's: this one's own, or a
     * sibling's this leader carries (cng_pt_exec_call there), whose number and
     * owed exit stop are the ones de_thread hands the surviving thread. */
    if (nr >= 0) {
        s->call_nr = nr;
        s->entry_seen = owed;
    }
    s->in_call = 1;
    s->step = 0;
    /* The order execve has on a kernel: PTRACE_EVENT_EXEC is a stop inside the
     * call (start_thread keeps syscallno, so it shows the call's number), and
     * the call's exit stop follows it — owed to a tracer that resumed from that
     * stop with PTRACE_SYSCALL, as TIF_SYSCALL_TRACE decides at the exit,
     * whether or not it saw the entry. Without the option the exit stop is the
     * entry stop's, and the legacy SIGTRAP (send_sig's, for a tracee attached
     * without PTRACE_SEIZE only) is taken by get_signal after it, once the
     * call is over, showing -1 (pt_stop). The registers are the new program's
     * entry state, x0 the 0 the call returns. strace pairs entry and exit
     * stops by counting them, and every trace it took through an exec here
     * was one stop out from then on: the exit stop used to be left out. */
    if (event) {
        pt_stop(s, r, 5 /*SIGTRAP*/, event, 0, 0, 0);
        s->entry_seen = 1;
        cng_pt_syscall_exit(r);
    } else {
        cng_pt_syscall_exit(r);
        if (s->link == e && !e->seize)
            pt_stop(s, r, 5 /*SIGTRAP*/, 0, 0, 0, 0);
    }
    s->in_call = 0;
}

/* Publish the new child's link from the parent, before the event stop that
 * announces it. The child claims the same link when it runs its own
 * cng_pt_fork_child, but the tracer typically waits on the new pid the instant
 * it sees the event — and that pid is not the tracer's own child, so a host
 * wait4 answers ECHILD. Without a link already in the registry that ECHILD is
 * terminal, and the tracer misses a child that is about to stop. */
static void pt_child_claim(s32 pid, struct pt_link *parent) {
    if (pid <= 0 || !parent)
        return;
    struct pt_link *e = pt_claim(pid, pid);
    if (!e)
        return;
    __atomic_store_n(&e->options,
                     __atomic_load_n(&parent->options, __ATOMIC_ACQUIRE),
                     __ATOMIC_RELAXED);
    e->seize = parent->seize;
    pt_link_attached(e, __atomic_load_n(&parent->tracer_tid, __ATOMIC_ACQUIRE));
    s32 zero = 0;
    __atomic_compare_exchange_n(&e->tracer, &zero,
                                __atomic_load_n(&parent->tracer, __ATOMIC_ACQUIRE),
                                0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

void cng_pt_report_event(struct cng_uregs *r, int event, u64 msg) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link || !event)
        return;
    /* The fork-family events arrive here already gated on their option (see
     * cng_pt_clone_event); VFORK_DONE's callers report it for every vfork and
     * it is gated here, as ptrace_event() gates every event on its option. A
     * tracer that asked only for PTRACE_O_TRACEVFORK used to get a second,
     * unasked-for stop after the vfork event. */
    if (event == CNG_PTRACE_EVENT_VFORK_DONE &&
        !(__atomic_load_n(&s->link->options, __ATOMIC_ACQUIRE) &
          CNG_PTRACE_O_TRACEVFORKDONE))
        return;
    if (event == CNG_PTRACE_EVENT_FORK || event == CNG_PTRACE_EVENT_VFORK ||
        event == CNG_PTRACE_EVENT_CLONE)
        pt_child_claim((s32)msg, s->link);
    s->link->eventmsg = msg;
    pt_stop(s, r, 5 /*SIGTRAP*/, event, 0, 0, 0);
}

/* The creator's PTRACE_EVENT_CLONE for a thread it made (cng_thread_clone),
 * whose link the thread claimed itself before its tid came back
 * (cng_pt_thread_claim): there for the tracer's wait on the tid, for the
 * same reason as a child's (pt_child_claim), and never for a thread that has
 * come and gone by now, as a claim made here could be. */
void cng_pt_report_thread(struct cng_uregs *r, int event, long tid) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link || !event || tid <= 0)
        return;
    s->link->eventmsg = (u64)tid;
    pt_stop(s, r, 5 /*SIGTRAP*/, event, 0, 0, 0);
}

/* What a followed child inherits from its creator. Captured in the parent (by
 * cng_pt_clone_event, which every clone path calls before cloning) because the
 * child cannot look it up: the per-task table is keyed by tid, and in the child
 * that key is new. Plain memory, so the fork carries it across. */
static struct {
    s32 tracer, tracer_tid;
    u32 options;
    u32 seize;
} g_fork_inherit;

/* This process's own birth: the thread of its parent's that is its parent, a
 * task, and so its tracer by a PTRACE_TRACEME; and its exit signal, SIGCHLD
 * but for a clone child, which the kernel's wait finds as one only. */
static s32 g_made_by;
static u32 g_exit_sig = PT_SIGCHLD;
static void pt_kids_none(void);

/* The kernel's rule, in order: CLONE_UNTRACED disables following; a clone
 * carrying an exit signal other than SIGCHLD is a "clone" event -- a thread's
 * among them, whose exit signal is none -- a vfork is a vfork event, anything
 * else a fork event. */
static int pt_clone_ev(u32 o, unsigned long flags) {
    if (flags & 0x00800000UL /*CLONE_UNTRACED*/)
        return 0;
    if (flags & CNG_CLONE_VFORK)
        return (o & CNG_PTRACE_O_TRACEVFORK) ? CNG_PTRACE_EVENT_VFORK : 0;
    if ((flags & 0xff) != 17 /*SIGCHLD*/)
        return (o & CNG_PTRACE_O_TRACECLONE) ? CNG_PTRACE_EVENT_CLONE : 0;
    return (o & CNG_PTRACE_O_TRACEFORK) ? CNG_PTRACE_EVENT_FORK : 0;
}

int cng_pt_clone_event(unsigned long flags) {
    if (!g_pt_local || !g_tab)
        return 0;
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return 0;
    u32 o = __atomic_load_n(&s->link->options, __ATOMIC_ACQUIRE);
    int ev = pt_clone_ev(o, flags);
    if (ev) {
        g_fork_inherit.tracer =
            __atomic_load_n(&s->link->tracer, __ATOMIC_ACQUIRE);
        g_fork_inherit.tracer_tid =
            __atomic_load_n(&s->link->tracer_tid, __ATOMIC_ACQUIRE);
        g_fork_inherit.options = o;
        g_fork_inherit.seize = s->link->seize;
    }
    return ev;
}

/* A thread this tracee makes (ptrace.h): followed as a process is, into the
 * new thread's start record rather than the process-wide g_fork_inherit,
 * which another thread's fork could be reading. */
int cng_pt_thread_follow(unsigned long flags, struct cng_pt_follow *f) {
    memset(f, 0, sizeof *f);
    if (!g_pt_local || !g_tab)
        return 0;
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return 0;
    u32 o = __atomic_load_n(&s->link->options, __ATOMIC_ACQUIRE);
    f->event = pt_clone_ev(o, flags);
    if (f->event) {
        f->tracer = __atomic_load_n(&s->link->tracer, __ATOMIC_ACQUIRE);
        f->tracer_tid = __atomic_load_n(&s->link->tracer_tid, __ATOMIC_ACQUIRE);
        f->options = o;
        f->seize = s->link->seize;
    }
    return f->event;
}

/* ...and the new thread's side: its link, claimed before its creator is
 * told the tid (thread.c), so that a tracer that has the event finds it; a
 * thread that cannot have one is not followed, and its creator reports no
 * event for it. */
int cng_pt_thread_claim(struct cng_pt_follow *f) {
    if (!g_tab || !f->event || f->tracer <= 0) {
        f->event = 0;
        return 0;
    }
    s32 tid = (s32)sys_gettid();
    struct pt_link *e = pt_claim(tid, (s32)sys_getpid());
    if (!e) {
        f->event = 0;
        return 0; /* registry full: degrade to untraced */
    }
    __atomic_store_n(&e->options, f->options, __ATOMIC_RELAXED);
    e->seize = f->seize;
    pt_link_attached(e, f->tracer_tid);
    s32 zero = 0;
    __atomic_compare_exchange_n(&e->tracer, &zero, (s32)f->tracer, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_tab->any_trace, 1, __ATOMIC_RELEASE);
    return 1;
}

/* ...then, before its first guest instruction, on the frame it enters the
 * guest with: the link adopted, and the first stop of an auto-attached task
 * -- SIGSTOP for an ATTACH'd tracer, PTRACE_EVENT_STOP for a SEIZE'd one --
 * as for a followed fork (cng_pt_fork_child). The thread inherited its
 * creator's filters, the trap-everything one among them (seccomp filters go
 * with a clone), and has no clone call of its own to end: the kernel's new
 * thread starts in ret_from_fork. The threads a tracee made used to go
 * unfollowed. */
void cng_pt_thread_child(struct cng_ucontext *uc, const struct cng_pt_follow *f) {
    if (!g_tab || !f->event)
        return;
    struct pt_link *e = pt_find((s32)sys_gettid());
    if (!e)
        return;
    struct pt_self *s = pt_self_get(1);
    if (!s) {
        pt_free(e);
        return;
    }
    s->link = e;
    s->active = 1;
    s->traceall = 1;
    g_pt_local = 1;
    pt_traced_inc();
    struct cng_uregs *r = cng_pt_uregs(uc);
    s->regs = r;
    s->uc = uc;
    if (f->seize)
        pt_stop(s, r, 5 /*SIGTRAP*/, CNG_PTRACE_EVENT_STOP, 0, 0, 0);
    else
        pt_stop(s, r, 19 /*SIGSTOP*/, 0, 0, 0, 0);
}

void cng_pt_fork_child(struct cng_uregs *r, int event, long by,
                       unsigned long flags) {
    /* A process of its own, with no child yet, and by CLONE_PARENT its
     * creator's sibling, the child of the thread that one is. */
    pt_kids_none();
    if (!(flags & CNG_CLONE_PARENT)) {
        g_made_by = (s32)by;
        g_exit_sig = (u32)(flags & 0xff);
    }
    /* A single-step breakpoint planted in the parent came across the fork in
     * our copy-on-write text, and the bookkeeping that would take it out again
     * (g_step_addr/g_step_orig, plain BSS) came with it. The parent unplants
     * its own copy when the step lands; nothing unplants ours. An unfollowed
     * child never reaches a stop that would, so it runs into a `brk` nobody is
     * expecting — a SIGTRAP with no tracer to report it to, at an instruction
     * that re-executes, forever.
     *
     * Cleared here, before the table wipe below, while the inherited addresses
     * still describe this process's own text. Ahead of the `!g_tab` return too:
     * an untraced child of a traced parent is exactly the case that has nobody
     * left to fix it up later. Every task's, not the forking one's alone: the
     * text is a copy of the whole process's, breakpoints of every stepping
     * thread included, and none of those threads exists here. */
    cng_pt_step_clear_all();
    if (!g_tab)
        return;
    /* The per-task table came across the fork describing the *parent's*
     * threads; only the forking thread exists here, and it has a new tid. Clear
     * it wholesale so a recycled tid can never match a stale entry. */
    {
        struct cng_tab_iter it;
        for (struct pt_self *s = cng_tab_first(&g_self, &it); s;
             s = cng_tab_next(&g_self, &it))
            memset(s, 0, sizeof *s);
    }
    __atomic_store_n(&g_pt_traced, 0, __ATOMIC_SEQ_CST);
    /* The parent's tracees are its own. */
    __atomic_store_n(&g_pt_tracer, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_polls_open, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_polls_shut, 0, __ATOMIC_SEQ_CST);
    s32 tracer = g_fork_inherit.tracer, tracer_tid = g_fork_inherit.tracer_tid;
    u32 opts = g_fork_inherit.options;
    u32 seize = g_fork_inherit.seize;
    if (!event || tracer <= 0) {
        /* Not followed: an ordinary untraced process. It still carries the
         * inherited trap-everything filter, which costs time and nothing else. */
        g_pt_local = 0;
        return;
    }
    s32 me = (s32)sys_getpid();
    struct pt_link *e = pt_claim(me, me);
    if (!e) {
        g_pt_local = 0;
        return; /* registry full: degrade to untraced */
    }
    __atomic_store_n(&e->options, opts, __ATOMIC_RELAXED);
    e->seize = seize;
    pt_link_attached(e, tracer_tid);
    __atomic_store_n(&e->tracer, tracer, __ATOMIC_RELEASE);
    __atomic_store_n(&g_tab->any_trace, 1, __ATOMIC_RELEASE);
    struct pt_self *s = pt_self_get(1);
    if (!s) {
        pt_free(e);
        g_pt_local = 0;
        return;
    }
    s->link = e;
    s->active = 1;
    g_pt_local = 1;
    cng_pt_arm_tracee();
    pt_traced_inc();
    /* The initial attach stop the kernel gives an auto-attached child: SIGSTOP
     * for a PTRACE_ATTACH'd tracer, PTRACE_EVENT_STOP for a SEIZE'd one. */
    if (seize)
        pt_stop(s, r, 5 /*SIGTRAP*/, CNG_PTRACE_EVENT_STOP, 0, 0, 0);
    else
        pt_stop(s, r, 19 /*SIGSTOP*/, 0, 0, 0, 0);
    /* The tracer has typically armed PTRACE_SYSCALL by now; suppress the
     * syscall-exit stop of the clone we were born from, which we never entered
     * at an entry stop and which would desync the tracer's entry/exit pairing:
     * a guest-context frame, a copy of the parent's, says its entry was seen.
     * Only that call's: the handler's frame owes this one nothing to begin with
     * (entry_seen is ours, and clear), and a skip that outlived it took the
     * exit stop of the child's first call of its own -- every child strace
     * -f followed was one stop out from there. */
    if (s->armed)
        s->skip_exit_stop = 1;
}

void cng_pt_exit_stop(struct cng_uregs *r, int wstatus) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return;
    if (!(__atomic_load_n(&s->link->options, __ATOMIC_ACQUIRE) &
          CNG_PTRACE_O_TRACEEXIT))
        return;
    s->link->eventmsg = (u64)(u32)wstatus;
    pt_stop(s, r, 5 /*SIGTRAP*/, CNG_PTRACE_EVENT_EXIT, 0, 0, 0);
}

void cng_pt_exit_report(int wstatus) {
    if (!g_tab)
        return;
    struct pt_self *s = pt_self_get(0);
    struct pt_link *e = s ? s->link : 0;
    if (s) {
        int was = s->active;
        s->link = 0;
        s->active = s->armed = s->step = s->skip_exit_stop = 0;
        if (was)
            pt_traced_dec(0); /* dying: no point putting dispositions back */
        /* The slot goes back with the task. A step it still had planted goes
         * first: nothing else accounts for the original word. */
        cng_pt_step_clear();
        pt_self_put(s);
    }
    if (!e) {
        cng_pt_wake_waiters();
        return;
    }
    /* Publish a synthetic exit whenever the tracer cannot reap this death
     * through its own wait4: a tracer that is not our parent (strace -p, an
     * auto-attached child) never sees the host notification. A direct child's
     * tracer IS its parent and reaps it for real, so just drop the link -- but
     * a clone child's, whose end a wait of any kind finds for its being a
     * tracee: the tracer has that to know it by (pt_passed_ready), and frees
     * the link once it has reaped us. */
    s32 tr = __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE);
    s32 me = (s32)sys_getpid();
    s32 tid = (s32)sys_gettid();
    long ppid = CNG_SYS(__NR_getppid, 0, 0, 0, 0, 0, 0);
    if (tr > 0 && tid == me && tr == (s32)ppid && g_exit_sig != PT_SIGCHLD) {
        cng_pt_wake_waiters();
        return;
    }
    if (tr > 0 && (tid != me || tr != (s32)ppid)) {
        e->exit_status = wstatus;
        e->pgid = (s32)CNG_SYS(__NR_getpgid, 0, 0, 0, 0, 0, 0);
        __atomic_store_n(&e->state, PT_ST_EXITED, __ATOMIC_RELEASE);
        pt_wake_tracer(tr);
        return; /* the tracer frees the link when it collects the exit */
    }
    pt_free(e);
    cng_pt_wake_waiters();
}

void cng_pt_group_exit(int wstatus) {
    if (!g_tab || !__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return;
    s32 me = (s32)sys_getpid(), self = (s32)sys_gettid();
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || t == self || e->tgid != me ||
            __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) <= 0)
            continue;
        __atomic_store_n(&e->group_exit, 0x10000u | ((u32)wstatus & 0xffff),
                         __ATOMIC_RELEASE);
    }
}

void cng_pt_wake_waiters(void) {
    if (!g_tab || !__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return;
    pt_bump_gen();
}

int cng_pt_report_signal(struct cng_uregs *r, int sig, const cng_siginfo_t *si) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link || sig == 9 /*SIGKILL*/)
        return sig;
    /* A signal-delivery-stop for every tracer, a stop signal's included: the
     * group stop it makes, if the tracer lets it through, is a stop of its
     * own after this one (cng_pt_group_stop), PTRACE_EVENT_STOP for a
     * SEIZE'd tracee. This used to be that EVENT_STOP already for one, and
     * the group stop a second. */
    /* si_addr of a fault siginfo, at offset 16 on arm64 (after signo, errno,
     * code and the pointer-alignment pad, where _pad starts). */
    int fault = sig == 4 || sig == 5 || sig == 7 || sig == 8 || sig == 11;
    /* A trap a SIGCONT or an INTERRUPT asked of a SEIZE'd tracee comes first:
     * the kernel takes it before it dequeues a signal (do_jobctl_trap) -- the
     * SIGCONT's own among them, which used to be reported ahead of it. */
    struct pt_link *e = s->link;
    if (e->seize &&
        __atomic_exchange_n(&e->interrupt_pending, 0, __ATOMIC_ACQ_REL)) {
        pt_stop(s, r, pt_trap_sig(e), CNG_PTRACE_EVENT_STOP, 0, 0, 0);
        if (!s->active || s->link != e)
            return sig; /* detached at the trap: the signal is its own */
    }
    s->stop_si = si;
    int inject = pt_stop(s, r, sig, 0, 0, si->si_code,
                         fault ? (u64)si->_u._pad[0] : 0);
    s->stop_si = 0;
    return inject;
}

int cng_pt_nostop(int sig) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    if (!s || !sig || s->nostop_sig != sig)
        return 0;
    s->nostop_sig = 0;
    return 1;
}

extern char cng_pt_deliver_ret[], cng_pt_unhold_ret[];

/* The guest's registers `f` into a signal frame, as the bounce's completion
 * would have installed them -- the frame's own
 * pstate kept but for NZCV, which is all `f` carries of it. */
static void pt_put_frame(struct cng_ucontext *uc, const struct cng_uregs *f) {
    struct cng_uregs *u = cng_pt_uregs(uc);
    u64 ps = u->pstate;
    *u = *f;
    u->pstate = (ps & ~0xF0000000ull) | (f->pstate & 0xF0000000ull);
}

/* ---- where a kick's stop finds the thread ----
 *
 * The kick is a signal, and its frame is wherever the thread was — which for a
 * stop has to be the guest's state, and is not always. The kernel shows a
 * thread blocked in a syscall at that syscall's svc, its arguments in x0..x5,
 * the call to be made again when the stop ends (it rewinds pc before the stop
 * for exactly this), and a thread between two instructions of its own exactly
 * as it is. A guest thread can be in two places of ours instead: one of the
 * bounce stubs (sigsys.c), or the dispatcher itself, run from guest context
 * by one. The first keeps the guest's registers in a record the frame can be
 * put back from, and is put back, as if the call were not yet made or
 * already over. The second cannot be
 * stepped out of: its stop reports the guest's registers from the dispatch's
 * record instead (pt_inflight_stop).
 *
 * A call whose entry stop its tracer saw owes it an exit stop first, as the
 * kernel gives one with the restart code in x0 before the stop that cut it
 * short. */

/* That owed exit stop, on the frame `uc` just put back, which `undone` says is
 * at the svc (x0 the argument) rather than after it (x0 the result); `rval` is
 * the x0 the tracer sees. A tracer that changes a restart code there takes the
 * restart away, as do_signal decides it from x0 after that stop: the thread
 * then resumes after the svc with what the tracer left. */
static void pt_owed_exit(struct pt_self *s, struct cng_ucontext *uc,
                         int undone, long rval) {
    struct cng_uregs *r = cng_pt_uregs(uc);
    struct cng_uregs v = *r;
    if (undone)
        v.pc += 4;
    v.x[0] = (u64)rval;
    s->entry_seen = 1;
    s->fpuc = uc;
    cng_pt_syscall_exit(&v);
    s->fpuc = 0;
    u64 pc = r->pc, x0 = r->x[0];
    *r = v;
    if (undone && (s64)v.x[0] == rval) {
        r->pc = pc;
        r->x[0] = x0;
    }
}

/* The stops a kick asks for — the attach's SIGSTOP, an INTERRUPT's event stop,
 * a routed stop signal — taken on `r`. */
static void pt_route_stops(s32 tgid, int sig, s32 skip);
static void pt_rearm_trap(struct pt_link *e);
static int pt_rcode_restarts(long c);

static int pt_is_stopsig(int sig) {
    return sig == 19 || sig == 20 || sig == 21 || sig == 22; /* STOP TSTP TTIN TTOU */
}

/* Tell the real parent that the group stopped, by the stop signal `sig` this
 * link's thread took: as do_notify_parent_cldstop does when the group stop is
 * complete, when the tracer is not that parent (ptrace_reparented; a tracer
 * that is the parent has the stop itself). The report waits in the link for
 * a wait of the parent's, which takes it with WUNTRACED (pt_jc_ready), and
 * the parent is woken as a tracer is: SIGCHLD, the poll's futex, the kick for
 * a wait the kernel is making for it, which never sees an emulated stop. A
 * guest parent only: the top guest's parent is not one. */
static void pt_jc_stop(struct pt_link *e, int sig) {
    s32 par = (s32)CNG_SYS(__NR_getppid, 0, 0, 0, 0, 0, 0);
    e->jc_parent = par;
    e->jc_sig = (u32)sig;
    __atomic_store_n(&e->jc_stopped, 1, __ATOMIC_RELEASE);
    if (par <= 1 || par == __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) ||
        !cng_procreg_has(par))
        return;
    __atomic_store_n(&e->jc_state, PT_JC_STOPPED, __ATOMIC_RELEASE);
    pt_wake_tracer(par);
}

/* A stop signal's default action, on a traced thread: the group stop, which
 * every other traced thread of the group takes too, and the real parent is
 * told of. Its tracer sees it as a plain stop of the signal for an ATTACH'd
 * tracee, as PTRACE_EVENT_STOP for a SEIZE'd one. */
static void pt_group_take(struct pt_self *s, struct cng_uregs *r, int sig) {
    struct pt_link *e = s->link;
    pt_route_stops(e->tgid, sig, (s32)sys_gettid());
    pt_jc_stop(e, sig);
    pt_stop(s, r, sig, e->seize ? CNG_PTRACE_EVENT_STOP : 0, 0, 0, 0);
}

/* A stop signal sent to this tracee (cng_pt_signal_route), taken as
 * get_signal takes one: its signal-delivery-stop, with the sender's siginfo,
 * and then what the tracer resumed it with. Nothing, and the signal is gone;
 * a stop signal whose disposition is the default (SIGSTOP's always is), and
 * that is the group stop, whose signal this returns; anything else -- the
 * signal itself to a handler, or a substitute -- is queued to this thread and
 * delivered by its disposition with no stop of its own (cng_pt_nostop), a
 * substitute with the siginfo the kernel gives one, SI_USER from the tracer.
 * It used to be the group stop at once, with no delivery stop to suppress it
 * at, and a stop signal the guest had a handler for stopped it all the
 * same. */
static int pt_send_stop(struct pt_self *s, struct cng_uregs *r, int sig) {
    struct pt_link *e = s->link;
    cng_siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = sig;
    si.si_code = e->sd_code;
    ((s32 *)&si._u)[0] = e->sd_pid;
    ((u32 *)&si._u)[1] = e->sd_uid;
    s->stop_si = &si;
    int inj = pt_stop(s, r, sig, 0, 0, si.si_code, 0);
    s->stop_si = 0;
    if (s->link != e || inj <= 0 || inj > 64)
        return 0;
    if (pt_is_stopsig(inj) && (inj == 19 || cng_pt_sig_default(inj)))
        return inj;
    if (inj != sig) {
        memset(&si, 0, sizeof si);
        si.si_signo = inj;
        si.si_code = 0; /* SI_USER */
        ((s32 *)&si._u)[0] = __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE);
        ((u32 *)&si._u)[1] = cng_remap_uid((unsigned)sys_getuid());
    }
    s->nostop_sig = inj;
    CNG_SYS(__NR_rt_tgsigqueueinfo, sys_getpid(), sys_gettid(), inj, &si, 0, 0);
    return 0;
}

static void pt_kick_take(struct pt_self *s, struct cng_uregs *r, int attach,
                         int intr, int ss, int sd) {
    struct pt_link *e = s->link;
    if (attach)
        pt_stop(s, r, 19 /*SIGSTOP*/, 0, 0, 0, 0);
    if (intr && s->link == e)
        pt_stop(s, r, pt_trap_sig(e), CNG_PTRACE_EVENT_STOP, 0, 0, 0);
    if (sd && s->link == e && (sd = pt_send_stop(s, r, sd)) && s->link == e)
        pt_group_take(s, r, sd);
    if (ss && s->link == e)
        pt_stop(s, r, ss, e->seize ? CNG_PTRACE_EVENT_STOP : 0, 0, 0, 0);
}

/* Is `pc` a gate svc the kernel has a restart pending at — a blocking call of
 * the dispatcher's, cut short by this kick? */
static int pt_gate_svc(u64 pc) {
    if (pc < (u64)__cng_gate_start || pc + 4 > (u64)__cng_gate_end || (pc & 3))
        return 0;
    return *(const u32 *)(unsigned long)pc == 0xD4000001u /* svc #0 */;
}

/* A stop inside a dispatch running from guest context (see cng_gframe). The
 * dispatcher's frames are live on its stack and cannot be stepped out of, so
 * the stop is taken on a copy of the guest's registers: at the svc while the
 * call is in flight, after it once it is done. The FP/SIMD state is the
 * kick's frame's, which the dispatcher (built without FP code) leaves the
 * guest's. A tracer that changes the copy abandons the call in flight: the
 * blocking call is cut short if it is the one the kick interrupted, the
 * dispatch's result is dropped when it returns, and the guest resumes with the
 * registers the tracer set — which at the svc means the call is made again,
 * with whatever the tracer put in them (cng_dispatch_bounced, gctx_body). */
static void pt_inflight_stop(struct pt_self *s, struct cng_ucontext *uc,
                             struct cng_gframe *gf, int attach, int intr,
                             int ss, int sd) {
    int done = gf->done;
    struct cng_uregs before = *gf->r;
    /* In flight: the call as do_signal shows the restart it sets up, at its
     * svc and from orig_x0, whatever the tracer changed at the entry stop. */
    if (!done) {
        before.pc -= 4;
        before.x[0] = gf->orig_x0;
    }
    struct cng_uregs v = before;
    s->fpuc = uc;
    if (!done && gf->owed) {
        /* The exit stop first, with the call's restart code (a relative
         * sleep's ERESTART_RESTARTBLOCK, a read's ERESTARTSYS: it used to be
         * ERESTARTSYS for all); the dispatch's own is then not given. A
         * tracer that answers it otherwise is answering the call, which is
         * then abandoned with that answer -- and so is a call the kernel
         * never makes again (EINTR), after the stops, which find it over. */
        gf->owed = 0;
        u64 a[6];
        for (int i = 0; i < 6; i++)
            a[i] = gf->r->x[i];
        a[0] = gf->orig_x0;
        long code = cng_pt_restart_code(s->call_nr, a);
        struct cng_uregs ev = *gf->r;
        ev.x[0] = (u64)code;
        s->entry_seen = 1;
        cng_pt_syscall_exit(&ev);
        if ((s64)ev.x[0] != code || !pt_rcode_restarts(code)) {
            if ((s64)ev.x[0] == code)
                pt_kick_take(s, &ev, attach, intr, ss, sd);
            s->fpuc = 0;
            *gf->r = ev;
            gf->abandon = 1;
            goto cut;
        }
        v = ev;
        v.x[0] = before.x[0];
        v.pc = before.pc;
    }
    pt_kick_take(s, &v, attach, intr, ss, sd);
    int changed = memcmp(&v, &before, sizeof v) != 0;
    if (done) {
        s->fpuc = 0;
        if (changed)
            *gf->r = v; /* over already: what the completion installs */
        return;
    }
    if (changed) {
        /* Made again from the svc, with its own entry stop, if the tracer
         * left it there (gctx_body); otherwise the thread goes where it was
         * sent. */
        s->fpuc = 0;
        *gf->r = v;
        gf->abandon = 1;
        goto cut;
    }
    /* Resumed into syscall tracing: the kernel's restart of the call is a
     * syscall like any other and stops at its entry, so this one does too, as
     * that restart — after the svc, where an entry stop is. The call goes on
     * as it was if the tracer lets it; one it changes there is made again as
     * the tracer left it, and one it cancels has its answer. */
    if (s->active && s->link && s->armed) {
        struct cng_uregs ev = v, eb;
        ev.pc += 4;
        eb = ev;
        long nr2 = (long)ev.x[8];
        int run = cng_pt_syscall_entry(&ev, &nr2);
        gf->owed = s->entry_seen;
        /* ...made again as it was made: a call the tracer changed at its
         * first entry stop is not the one in flight. */
        if (!run || nr2 != (long)(s32)(u32)eb.x[8] ||
            memcmp(&ev, &eb, sizeof ev) || gf->r->x[0] != gf->orig_x0) {
            s->fpuc = 0;
            *gf->r = ev;
            gf->abandon = 1;
            gf->entered = 1;
            gf->nr = run ? nr2 : -1;
            goto cut;
        }
    }
    s->fpuc = 0;
    return;
cut:
    if (pt_gate_svc(cng_pt_uregs(uc)->pc)) {
        cng_pt_uregs(uc)->pc += 4;
        cng_pt_uregs(uc)->x[0] = (u64)(s64)-EINTR;
    }
}

static long pt_at_svc_code(long nr, const u64 *a, int rst);
static int pt_call_back(const struct pt_link *e, const struct cng_uregs *r);
static void pt_back_set(struct pt_self *s, const struct cng_uregs *r);
static long pt_back_cut(struct pt_self *s, struct cng_uregs *r, int rst);
static void pt_again(struct cng_ucontext *uc, u64 svc, int how);

/* Take the stops, with the thread wherever the kick found it (see above). */
static void pt_kick_stops(struct pt_self *s, struct cng_ucontext *uc,
                          int attach, int intr, int ss, int sd) {
    /* Already parked in a stop (a stop in a dispatch from guest context runs
     * on the guest's mask, and a request carried by SIGSYS reaches a thread
     * in any handler of ours): a stop cannot be taken inside a stop, so
     * there is nothing to report, and nothing of the call underneath — the
     * exit stop it owes among it — is touched. */
    if (s->in_stop)
        return;
    struct cng_uregs *r = cng_pt_uregs(uc);
    /* At the end of a dispatch, letting its held signals go: the call is
     * over, and the frame is the guest's (cng_pt_dispatch_end). */
    if (s->deliver && r->pc == (u64)cng_pt_deliver_ret) {
        pt_put_frame(uc, s->deliver);
        s->deliver = 0;
        s->regs = r;
        s->uc = uc;
        pt_kick_take(s, r, attach, intr, ss, sd);
        return;
    }
    int owed = 0;
    long rval = 0, nr = 0;
    unsigned long long ox = 0;
    u64 svc = 0;
    int how = cng_bounce_unwind(uc, 1, &owed, &rval, &nr, &ox);
    if (how == CNG_UNWIND_NONE) {
        struct cng_gframe *gf;
        if (r->pc >= cng_image_lo() && r->pc < cng_image_hi() &&
            (gf = cng_gframe_cur())) {
            pt_inflight_stop(s, uc, gf, attach, intr, ss, sd);
            return;
        }
        pt_back_cut(s, r, 1);
    } else {
        /* A bounced call the kick cut short: undone, or come back EINTR --
         * what the kernel's restart code turns into with a handler (ours),
         * a relative sleep's whatever its flags. The kernel shows it with
         * that code and, a stop running no handler, makes it again from its
         * svc and orig_x0 -- the record's, which a thread attached in the
         * call has no other record of -- after the stop (cng_pt_signal_frame
         * does the same for a signal); a call it never makes again stays
         * EINTR. A sleep cut by a stop came back EINTR here, its tracee's
         * program with it. */
        if (how == CNG_UNWIND_UNDONE || rval == -EINTR) {
            u64 a[6];
            for (int i = 0; i < 6; i++)
                a[i] = r->x[i];
            a[0] = ox;
            svc = how == CNG_UNWIND_UNDONE ? r->pc : r->pc - 4;
            if (how == CNG_UNWIND_UNDONE && rval == -516)
                pt_again(uc, svc, 0); /* for what is left of it, after */
            long code = how == CNG_UNWIND_UNDONE && rval != -514 && rval != -516
                            ? pt_at_svc_code(nr, a, 1)
                            : cng_pt_restart_code(nr, a);
            if (pt_rcode_restarts(code)) {
                r->pc = svc;
                r->x[0] = ox;
                how = CNG_UNWIND_UNDONE;
            } else {
                r->pc = svc + 4;
                r->x[0] = (u64)(s64)-EINTR;
                how = CNG_UNWIND_DONE;
            }
            rval = code;
        }
        if (owed) {
            s->call_nr = (s32)nr;
            pt_owed_exit(s, uc, how == CNG_UNWIND_UNDONE, rval);
        }
    }
    s->regs = r;
    s->uc = uc;
    pt_kick_take(s, r, attach, intr, ss, sd);
    if (how == CNG_UNWIND_UNDONE && s->active && r->pc == svc)
        pt_back_set(s, r); /* for a signal sent it in the stop, say */
}

void cng_pt_service_kick(struct cng_ucontext *uc) {
    if (!g_tab)
        return;
    struct cng_uregs *r = cng_pt_uregs(uc);
    struct pt_self *s = pt_self_get(0);
    /* Parked in a stop already (a request carried by SIGSYS reaches a thread
     * in any handler of ours): no stop can be taken inside one. What is
     * pending stays so, for the next request to find. */
    if (s && s->active && s->in_stop)
        return;
    if (s && s->active && s->link && pt_is_let_go(s->link)) {
        pt_self_detach(s);
        return;
    }
    if (!s || !s->active) {
        /* A pending PTRACE_ATTACH/SEIZE keyed by this task's own tid. */
        struct pt_link *e = pt_find((s32)sys_gettid());
        if (!e || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) <= 0 ||
            __atomic_load_n(&e->attach_pending, __ATOMIC_ACQUIRE) != 1)
            return;
        /* The state first, the flag after: the tracer was told its attach
         * succeeded, so a slot that cannot be had (the host would not give
         * the page) leaves the attach pending for the next stop point rather
         * than consumed with nothing to show for it. The flag is claimed
         * (1 -> 2): a request carried by SIGSYS can be taken on this same
         * thread, nested over this one, and only one of the two may attach
         * (each would stop the thread, and the tracer collects one stop).
         * It is cleared only once we are adopted, below: the tracer's
         * ptrace() waits for that (pt_attach_adopted), and returned at the
         * claim -- before our catchers were in, so a sibling the tracer
         * then had raise a fatal signal died by the host's default action,
         * which tells nobody the group's status. */
        u32 one = 1;
        s = pt_self_get(1);
        if (!s || !__atomic_compare_exchange_n(&e->attach_pending, &one, 2, 0,
                                               __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return;
        s->link = e;
        s->active = 1;
        g_pt_local = 1;
        /* The frame the kick handler could not record: cng_pt_set_frame keeps
         * it only for a task that already has a slot, and this one got its
         * slot just now. Without it the attach stop had registers but no
         * signal frame, so it could not say where the FP/SIMD state was —
         * crashpad, which attaches to every thread of a crashed process and
         * reads NT_PRFPREG from each, got EINVAL for all of them. */
        s->regs = r;
        s->uc = uc;
        s->back_on = 0;
        if (__atomic_exchange_n(&e->bc_on, 0, __ATOMIC_ACQ_REL) &&
            pt_call_back(e, r))
            pt_back_set(s, r);
        cng_pt_arm_tracee();
        pt_traced_inc();
        /* Adopted, our catchers in: the tracer's ptrace() may return
         * (pt_attach_adopted). A signal sent from here on is held by this
         * handler's mask, and delivered to them. */
        __atomic_store_n(&e->attach_pending, 0, __ATOMIC_RELEASE);
        fx_wake(&e->attach_pending);
        /* Attached in a stop -- the host's, which the tracer woke us from,
         * or a traced sibling's group stop (pt_attach_stopped): the group
         * stop's trap, by its stop signal, as JOBCTL_TRAP_STOP makes it for
         * a task the attach found stopped. An ATTACH's own SIGSTOP stays
         * queued behind it, sent by the kernel (SEND_SIG_PRIV), for when the
         * tracer resumes us -- or for a SIGCONT to flush (pt_route_cont). */
        u32 as = __atomic_exchange_n(&e->attach_stopped, 0, __ATOMIC_ACQ_REL);
        if (as) {
            int gsig = (int)(as >> 8);
            e->jc_parent = (s32)CNG_SYS(__NR_getppid, 0, 0, 0, 0, 0, 0);
            e->jc_sig = (u32)gsig;
            e->jc_taken = (as & 2) != 0;
            __atomic_store_n(&e->jc_stopped, 1, __ATOMIC_RELEASE);
            /* The tracer's wake (pt_attach_settle), queued if the stop left
             * SIGCONT blocked -- raise() blocks everything around its tgkill
             * -- would be delivered once we unblock it, and reported now
             * that our catchers are in: a continue the kernel never made.
             * Taken back. A SIGCONT queued now can only be that one: the
             * stop signal flushed any before it, and a later one from
             * anyone else would have ended the stop the tracer found. */
            if (as & 4) {
                unsigned long cont = 1UL << (18 /*SIGCONT*/ - 1);
                struct cng_timespec z = {0, 0};
                CNG_SYS(__NR_rt_sigtimedwait, (long)&cont, 0, (long)&z, 8, 0,
                        0);
            }
            if (!e->seize) {
                e->sd_code = 0x80; /* SI_KERNEL */
                e->sd_pid = 0;
                e->sd_uid = 0;
                __atomic_store_n(&e->sendsig_pending, 19 /*SIGSTOP*/,
                                 __ATOMIC_RELEASE);
                /* The kick alone, which this handler holds blocked until the
                 * stop is over: a SIGSYS would take it inside this one. */
                cng_pt_kick(e->tgid, (s32)sys_gettid(), CNG_PT_KICK_ATTACH);
            }
            pt_kick_stops(s, uc, 0, 0, gsig, 0);
            return;
        }
        if (!e->seize) {
            pt_kick_stops(s, uc, 1, 0, 0, 0);
            return;
        }
        /* SEIZE attaches without a stop; fall through in case an INTERRUPT
         * kick coalesced with the attach kick. */
    }
    struct pt_link *e = s->link;
    if (!e)
        return;
    /* Claimed, for the same reason as the attach above. */
    int intr = __atomic_exchange_n(&e->interrupt_pending, 0, __ATOMIC_ACQ_REL) != 0;
    u32 ss = __atomic_exchange_n(&e->stopsig_pending, 0, __ATOMIC_ACQ_REL);
    u32 sd = __atomic_exchange_n(&e->sendsig_pending, 0, __ATOMIC_ACQ_REL);
    if (intr || ss || sd)
        pt_kick_stops(s, uc, 0, intr, (int)ss, (int)sd);
}

/* ---- a tracee's own signals, and where they find it ----
 *
 * The kernel stops a traced task for a signal on its way back to user space
 * (get_signal), and a call it is in either completes first or, blocked, is
 * cut short by the signal: its exit stop shows the restart code, and
 * do_signal rewinds pc to the svc and puts orig_x0 back before the signal's
 * stop, so the call is made again after it -- unless a handler without
 * SA_RESTART turns it into EINTR. A dispatch running from guest context (a
 * bounced one) is not on its way back to user space: a
 * signal of the guest's reaches it in the middle, at a point the kernel
 * never stops at, with the monitor's registers in the frame. Stopped for there
 * it was reported before the call's exit stop -- for a signal the call sent
 * itself (kill(getpid(), ...), raise, a write's SIGPIPE) and for one that
 * cut a blocked call short alike -- with our pc and registers, and the call
 * then went on as if nothing had happened, or restarted with x0 as the
 * tracer had left it.
 *
 * So such a signal is held back: put pending again with its own siginfo and
 * kept blocked (the frame's mask) until the call is over, then let go at a
 * point of our own (cng_pt_deliver) where its handler puts the frame back to
 * the guest's registers before anything is reported -- the stop, and the
 * guest's handler, run there as on the way back to user space. One that
 * interrupts the guest's own call, which the dispatch makes as it stands
 * (reissue_svc), cuts the call short as the kernel's would: the call's exit
 * stop shows its restart code (cng_pt_restart_code), and the frame is left at
 * the svc with orig_x0 for the signal's stop to find and the guest to make
 * again. One pending as that call is about to be made is let go just before
 * it (cng_pt_unhold), and the call is made after it, which is the order of a
 * signal that came a moment sooner. The bounce stubs are put back in place,
 * as for a kick (cng_bounce_unwind). */

/* What the kernel's call `nr`, with arguments `a`, comes back with when a
 * signal cuts it short (arm64emu's sc_restart_code has the same table):
 * ERESTARTSYS for the blocking file and socket calls, the waits and the
 * locks -- or EINTR on a socket with a timeout of its own, sock_intr_errno --
 * ERESTARTNOINTR for the PI futex ops, ERESTART_RESTARTBLOCK for a relative
 * sleep and a timed FUTEX_WAIT, EINTR for the calls never restarted
 * (epoll_pwait, sigtimedwait, semop), ERESTARTNOHAND for everything else. */
static int pt_sock_timeo(int fd, int opt) {
    struct pt_timespec tv = {0, 0}; /* a struct timeval's two longs */
    u32 len = sizeof tv;
    if (CNG_SYS(__NR_getsockopt, fd, 1 /*SOL_SOCKET*/, opt, &tv, &len, 0) != 0)
        return 0;
    return tv.tv_sec || tv.tv_nsec;
}

long cng_pt_restart_code(long nr, const u64 *a) {
    switch (nr) {
    case __NR_futex: {
        int op = (int)a[1] & 127;
        if (op == 6 || op == 13 || op == 11) /* LOCK_PI, LOCK_PI2, WAIT_REQUEUE_PI */
            return -513;
        if (op == 0 || op == 9) /* WAIT, WAIT_BITSET */
            return a[3] ? -516 : -512;
        return -514;
    }
    case __NR_read: case __NR_readv: case __NR_pread64:
    case __NR_preadv: case __NR_preadv2:
    case __NR_accept: case __NR_accept4: case __NR_recvfrom:
    case __NR_recvmsg: case __NR_recvmmsg:
        return pt_sock_timeo((int)a[0], 20 /*SO_RCVTIMEO*/) ? -EINTR : -512;
    case __NR_write: case __NR_writev: case __NR_pwrite64:
    case __NR_pwritev: case __NR_pwritev2:
    case __NR_connect: case __NR_sendto: case __NR_sendmsg: case __NR_sendmmsg:
    case __NR_sendfile:
        return pt_sock_timeo((int)a[0], 21 /*SO_SNDTIMEO*/) ? -EINTR : -512;
    case __NR_splice:
        return pt_sock_timeo((int)a[0], 20) || pt_sock_timeo((int)a[2], 21)
                   ? -EINTR
                   : -512;
    case __NR_openat: case __NR_openat2:
    case __NR_wait4: case __NR_waitid:
    case __NR_ioctl: case __NR_fcntl: case __NR_flock:
    case __NR_tee: case __NR_vmsplice: case __NR_getrandom:
        return -512;
    case __NR_epoll_pwait: case __NR_epoll_pwait2:
    case __NR_rt_sigtimedwait:
    case __NR_semop: case __NR_semtimedop:
        return -EINTR;
    case __NR_nanosleep: case __NR_restart_syscall:
        return -516;
    case __NR_clock_nanosleep:
        return (a[1] & 1 /*TIMER_ABSTIME*/) ? -514 : -516;
    default:
        return -514;
    }
}

/* Would the call come back at once, now? (Yes for a file that has no waiting
 * in it, and for a descriptor that has only an error to give.) */
static int pt_fd_ready(int fd, short events) {
    struct { s32 fd; s16 events, revents; } p = {fd, events, 0};
    struct pt_timespec now = {0, 0};
    long n = CNG_SYS(__NR_ppoll, &p, 1, &now, 0, 8, 0);
    return n != 0 && n != -EINTR;
}

/* ...and what it comes back with when a signal (or a stop) found it not made
 * yet, its svc the next instruction: one that arrived at the call's entry
 * stop, as a rule. The kernel goes on into the call with the signal pending:
 * a call that has no need to wait is made and has its result, one that would
 * wait is cut short there. The tier cannot make a call with a signal pending,
 * so the first kind is made after the signal (ERESTARTNOINTR), which is the
 * order of one that came a moment sooner, and the second gets its code from
 * the table. Every call used to get that: FUTEX_WAKE, which nothing
 * interrupts, came back EINTR -- a Go program under strace dies of it -- and
 * so did the read of a file under a handler without SA_RESTART. */
static long pt_unmade_code(long nr, const u64 *a) {
    switch (nr) {
    case __NR_read: case __NR_readv: case __NR_pread64:
    case __NR_preadv: case __NR_preadv2:
    case __NR_accept: case __NR_accept4: case __NR_recvfrom:
    case __NR_recvmsg: case __NR_recvmmsg:
    case __NR_epoll_pwait: case __NR_epoll_pwait2:
        if (pt_fd_ready((int)a[0], 1 /*POLLIN*/))
            return -513;
        break;
    case __NR_write: case __NR_writev: case __NR_pwrite64:
    case __NR_pwritev: case __NR_pwritev2:
    case __NR_sendto: case __NR_sendmsg: case __NR_sendmmsg:
    case __NR_sendfile:
        if (pt_fd_ready((int)a[0], 4 /*POLLOUT*/))
            return -513;
        break;
    case __NR_ppoll: {
        struct pt_timespec now = {0, 0};
        long n = CNG_SYS(__NR_ppoll, a[0], a[1], &now, 0, 8, 0);
        if (n != 0 && n != -EINTR)
            return -513;
        break;
    }
    case __NR_wait4:
        if (a[2] & 1 /*WNOHANG*/)
            return -513;
        break;
    case __NR_waitid:
        if (a[3] & 1)
            return -513;
        break;
    case __NR_fcntl:
        if (a[1] != 7 /*F_SETLKW*/ && a[1] != 38 /*F_OFD_SETLKW*/)
            return -513;
        break;
    case __NR_futex: {
        int op = (int)a[1] & 127;
        if (op != 0 && op != 9) /* WAIT, WAIT_BITSET */
            return -513;
        break;
    }
    case __NR_connect: case __NR_splice: case __NR_tee: case __NR_vmsplice:
    case __NR_flock: case __NR_pselect6: case __NR_rt_sigsuspend:
    case __NR_rt_sigtimedwait: case __NR_nanosleep: case __NR_clock_nanosleep:
    case __NR_semop: case __NR_semtimedop: case __NR_msgsnd: case __NR_msgrcv:
    case __NR_mq_timedsend: case __NR_mq_timedreceive:
    case __NR_io_getevents: case __NR_io_pgetevents: case __NR_io_uring_enter:
        break;
    default:
        /* Never waits, or (the open of a FIFO, a terminal's ioctl) so seldom
         * that its callers know of no EINTR. */
        return -513;
    }
    return cng_pt_restart_code(nr, a);
}

/* The code of a call whose pc is at its svc. With SA_RESTART on the handler of
 * ours that looks (`rst`) it may be the kernel that put it there, restarting a
 * call it cut short, and the code is that one; the rest the kernel leaves past
 * the svc with EINTR, so found at it they were not made. */
static long pt_at_svc_code(long nr, const u64 *a, int rst) {
    long code = cng_pt_restart_code(nr, a);
    return rst && code == -512 ? code : pt_unmade_code(nr, a);
}

static int pt_rcode_restarts(long c) {
    return c == -512 || c == -513 || c == -514 || c == -516;
}

/* The restart a stop is about to show: the frame at the svc `svc` with
 * orig_x0, settled after the stop (cng_pt_restart_settle). */
static void pt_restart_set(struct pt_self *s, u64 svc, long code) {
    s->rs_on = 1;
    s->rs_svc = svc;
    s->rs_code = code;
    s->rs_live = 0;
}

void cng_pt_restart_arm(u64 svc, long code) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    if (s && s->active)
        pt_restart_set(s, svc, code);
}

/* ---- a call put back, and not made again yet ----
 *
 * A call that is cut short and restarted is over for the kernel only once the
 * task is in user space again, and that is one pass through its signal code: a
 * signal that is there when a stop ends, or behind one that came to nothing,
 * still finds the task in the call. And a SEIZE stops nothing: it leaves the
 * task asleep in its call, for whatever comes next to find it there.
 *
 * Here each of these is a handler of its own. Between two of them the call is
 * at its svc, to be made again, and the second found no call to cut short: it
 * was made after that one's stop or handler, as if it had come a moment later.
 * An epoll_pwait that an INTERRUPT right behind the SEIZE was to end with
 * EINTR slept its whole time again, and a ppoll went on behind the signal that
 * was sent to end it, for good where it had no time. Right behind a SEIZE that
 * takes a busy machine: the tracer is told of the attach as the thread leaves
 * the handler.
 *
 * So the thread is taken to be in the call still, from where it is put back
 * until it enters the kernel again (cng_pt_syscall_entry: a tracee's every
 * call is trapped), for as long as the frame shows that call. */
static void pt_back_set(struct pt_self *s, const struct cng_uregs *r) {
    s->back_on = 1;
    s->back_nr = (s32)r->x[8];
    s->back_svc = r->pc;
    s->back_sp = r->sp;
    for (int i = 0; i < 6; i++)
        s->back_args[i] = r->x[i];
}

/* The call of an attach: the frame is at the svc of the one the tracer read
 * the task to be blocked in, with its arguments, whether we put it there
 * (cng_pt_attach_rewind) or the kernel did. The guest's own, that is, and none
 * of the host's code. */
static int pt_call_back(const struct pt_link *e, const struct cng_uregs *r) {
    if (r->pc + 4 != e->bc_pc || r->sp != e->bc_sp ||
        (s32)r->x[8] != e->bc_nr || cng_seccomp_host_pc((unsigned long)r->pc))
        return 0;
    for (int i = 0; i < 6; i++)
        if (r->x[i] != e->bc_args[i])
            return 0;
    return 1;
}

/* A stop or a signal finds it there: what the kernel's call comes back with,
 * 0 when there is no such call. One that is not to be made again is over with
 * EINTR, the frame past it; any other is left at its svc. `rst` as for
 * pt_at_svc_code. */
static long pt_back_cut(struct pt_self *s, struct cng_uregs *r, int rst) {
    if (!s->back_on || r->pc != s->back_svc || r->sp != s->back_sp ||
        (s32)r->x[8] != s->back_nr)
        return 0;
    for (int i = 0; i < 6; i++)
        if (r->x[i] != s->back_args[i])
            return 0;
    long code = pt_at_svc_code(s->back_nr, s->back_args, rst);
    if (!pt_rcode_restarts(code)) {
        s->back_on = 0;
        r->pc += 4;
        r->x[0] = (u64)(s64)-EINTR;
    }
    return code;
}

/* Held back: pending again, blocked by the frame's mask until it is let go. */
static void pt_hold(struct cng_gframe *gf, struct cng_ucontext *uc, int sig,
                    const cng_siginfo_t *si) {
    CNG_SYS(__NR_rt_tgsigqueueinfo, sys_getpid(), sys_gettid(), sig, si, 0, 0);
    unsigned long bit = 1UL << (sig - 1);
    uc->uc_sigmask.sig[0] |= bit;
    gf->held |= bit;
}

/* A fault of the thread's own, and no signal anybody sent. */
static int pt_sig_fault(int sig, const cng_siginfo_t *si) {
    return si->si_code > 0 && (sig == 4 || sig == 5 || sig == 7 || sig == 8 ||
                               sig == 11);
}

/* The guest's call cut short: dropped, its result never the guest's, with
 * the kernel's restart code for the exit stop gctx_body gives it
 * (cng_pt_cut_exit). */
static void pt_cut(struct cng_gframe *gf, long code) {
    if (gf->sigcut)
        return;
    gf->sigcut = 1;
    gf->abandon = 1;
    gf->cutcode = code;
}

int cng_pt_signal_frame(struct cng_ucontext *uc, int sig,
                        const cng_siginfo_t *si) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    if (!s || !s->active || !s->link)
        return 0;
    struct cng_uregs *r = cng_pt_uregs(uc);
    /* Let go at the end of a dispatch: the call is over, and the frame is
     * the guest's from here on. */
    if (s->deliver && r->pc == (u64)cng_pt_deliver_ret) {
        pt_put_frame(uc, s->deliver);
        s->deliver = 0;
        cng_pt_set_frame(r, uc);
        return 0;
    }
    /* A bounce stub: put back in place. The call there is the guest's own,
     * made from its own context: one the signal cut short (undone, or a
     * plain EINTR of a restartable call, which a handler without SA_RESTART
     * is what turns into one) owes its exit stop with the restart code and
     * is shown at its svc; one that was over owes the exit stop with its
     * result. */
    int owed = 0;
    long rval = 0, nr = 0;
    unsigned long long ox = 0;
    int how = cng_bounce_unwind(uc, 1, &owed, &rval, &nr, &ox);
    if (how != CNG_UNWIND_NONE) {
        /* Undone, or come back EINTR: the kernel's call came back with its
         * restart code -- shown at the svc, from orig_x0 -- or, a call never
         * restarted, with EINTR, shown past it. */
        u64 svc = how == CNG_UNWIND_UNDONE ? r->pc : r->pc - 4;
        int live = how == CNG_UNWIND_UNDONE && rval == -516;
        if (how == CNG_UNWIND_UNDONE || rval == -EINTR) {
            u64 a[6];
            for (int i = 0; i < 6; i++)
                a[i] = r->x[i];
            a[0] = ox;
            long code = how == CNG_UNWIND_UNDONE && rval != -514 && !live
                            ? pt_at_svc_code(nr, a, cng_pt_sig_sa_restart(sig))
                            : cng_pt_restart_code(nr, a);
            if (pt_rcode_restarts(code)) {
                r->pc = svc;
                r->x[0] = ox;
                how = CNG_UNWIND_UNDONE;
            } else {
                r->pc = svc + 4;
                r->x[0] = (u64)(s64)-EINTR;
                how = CNG_UNWIND_DONE;
            }
            rval = code;
        }
        if (owed) {
            s->call_nr = (s32)nr;
            pt_owed_exit(s, uc, how == CNG_UNWIND_UNDONE, rval);
        }
        if (how == CNG_UNWIND_UNDONE && r->pc == svc) {
            pt_restart_set(s, svc, rval);
            s->rs_live = live;
        }
        cng_pt_set_frame(r, uc);
        return 0;
    }
    struct cng_gframe *gf;
    if (r->pc < cng_image_lo() || r->pc >= cng_image_hi() ||
        !(gf = cng_gframe_cur())) {
        /* The guest's own code, which a fault is of; any other signal may
         * find it in a call that was put back. */
        long code = pt_sig_fault(sig, si)
                        ? 0
                        : pt_back_cut(s, r, cng_pt_sig_sa_restart(sig));
        if (pt_rcode_restarts(code))
            pt_restart_set(s, r->pc, code);
        return 0;
    }
    /* SIGSYS can be neither blocked nor held: a seccomp trap meeting it
     * masked force-kills. Nor can a fault of our own, which would only
     * fault again. Taken where they land, as before. */
    if (sig == CNG_SIGSYS || pt_sig_fault(sig, si))
        return 0;
    int at_svc = pt_gate_svc(r->pc);
    if (r->pc == (u64)cng_pt_unhold_ret) {
        /* Pending as the guest's call was to be made: made after it. */
        pt_cut(gf, -513 /*ERESTARTNOINTR*/);
    } else if (gf->reissuing && !s->in_stop &&
               (at_svc || (pt_gate_svc(r->pc - 4) && (s64)r->x[0] == -EINTR))) {
        /* The guest's call, interrupted: what the kernel's comes back with,
         * and the restart the kernel set up at our svc dropped. Or not made
         * yet (pt_at_svc_code). */
        pt_cut(gf, at_svc ? pt_at_svc_code(s->call_nr, gf->r->x,
                                           cng_pt_sig_sa_restart(sig))
                          : cng_pt_restart_code(s->call_nr, gf->r->x));
        if (at_svc) {
            r->pc += 4;
            r->x[0] = (u64)(s64)-EINTR;
        }
    } else if (at_svc && !s->in_stop && !gf->reissuing) {
        /* A wait of the dispatcher's own (a broker's, a tracer's poll),
         * which holding the signal would leave waiting for it: taken here,
         * as before. */
        return 0;
    }
    pt_hold(gf, uc, sig, si);
    return 1;
}

void cng_pt_cut_exit(struct cng_uregs *r, struct cng_gframe *gf) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    long code = gf->cutcode;
    u64 svc = r->pc - 4;
    struct cng_uregs ev = *r;
    ev.x[0] = (u64)code;
    if (s && s->active && s->link) {
        cng_pt_call_set(gf->owed, s->call_nr);
        cng_pt_syscall_exit(&ev);
    }
    *r = ev;
    /* The tracer left the code: the restart do_signal sets up, from
     * orig_x0, for the signal's stop to show. Anything else answered the
     * call -- a plain EINTR among them -- and the guest gets that. */
    if ((s64)ev.x[0] == code && pt_rcode_restarts(code)) {
        r->pc = svc;
        r->x[0] = gf->orig_x0;
        if (s)
            pt_restart_set(s, svc, code);
    }
}

int cng_pt_dispatch_end(struct cng_uregs *r, struct cng_gframe *gf) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    unsigned long held = gf->held;
    gf->held = 0;
    if (s && s->active && s->link &&
        (s->kick_sd || s->kick_intr || s->kick_attach)) {
        /* A stop the call itself asked for (a stop signal it sent its own
         * thread, with its delivery stop first), taken on the way back from
         * it: before any signal, as get_signal takes it. Everything else
         * blocked meanwhile, as at every stop. */
        unsigned long all = ~0UL & ~(1UL << (CNG_SIGSYS - 1)), old = 0;
        CNG_SYS(__NR_rt_sigprocmask, 0 /*SIG_BLOCK*/, &all, &old, 8, 0, 0);
        int at = s->kick_attach, in = s->kick_intr;
        int sd = (int)s->kick_sd;
        s->kick_attach = s->kick_intr = 0;
        s->kick_sd = 0;
        cng_pt_set_frame(r, 0);
        pt_kick_take(s, r, at, in, 0, sd);
        CNG_SYS(__NR_rt_sigprocmask, 2 /*SIG_SETMASK*/, &old, 0, 8, 0, 0);
    }
    if (held) {
        /* A signal delivered here does not come back: its handler resumes
         * the guest from `r` (cng_pt_signal_frame). */
        if (s)
            s->deliver = r;
        cng_pt_deliver_fp(&held, gf->fpsave);
        if (s)
            s->deliver = 0;
    }
    /* Cut short, and nothing took the signal after all: the restart is the
     * caller's to make. */
    return s && s->rs_on && r->pc == s->rs_svc;
}

void cng_pt_restart_settle(struct cng_ucontext *uc, int handler,
                           unsigned long flags) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    /* A thread nobody traces, whose process has one that is: our handler is
     * in for a signal that runs none of the guest's, which the kernel would
     * not have interrupted it for. */
    if (!handler && (!s || !s->active))
        cng_pt_sleep_cut(uc);
    if (!s || !s->rs_on)
        return;
    s->rs_on = 0;
    struct cng_uregs *r = cng_pt_uregs(uc);
    if (r->pc != s->rs_svc)
        return; /* "a debugger has chosen to restart at a different PC" */
    long c = s->rs_code;
    int restart = handler ? (c == -513 || (c == -512 && (flags & CNG_SA_RESTART)))
                          : pt_rcode_restarts(c);
    if (!restart) {
        r->pc += 4;
        r->x[0] = (u64)(s64)-EINTR;
        return;
    }
    if (!handler)
        pt_back_set(s, r); /* for the next signal, if there is one */
    if (s->rs_live)
        pt_again(uc, r->pc, 0);
}

/* A stop signal's default action, taken by a traced thread through its
 * disposition (pt_group_take). */
void cng_pt_group_stop(struct cng_ucontext *uc, int sig) {
    struct pt_self *s = pt_self_get(0);
    if (!s || !s->active || !s->link)
        return;
    pt_group_take(s, cng_pt_uregs(uc), sig);
}

s32 cng_pt_tracer_pid(void) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    s32 tr = s && s->link ? __atomic_load_n(&s->link->tracer, __ATOMIC_ACQUIRE)
                          : 0;
    return tr > 0 ? tr : 0;
}

/* Did the request this SIGSYS carries displace a trap? A thread takes the
 * request at the first return to user mode after it was sent, and a trap
 * taken while it was pending is merged into it: the kernel skips the call,
 * puts back its first argument (x0 = orig_x0), and delivers our siginfo
 * instead. That leaves the frame just past the svc — and so does a call that
 * was made, native or answered by a handler of ours that has just returned.
 * The first is told apart by asking the filters whether the call traps at
 * all, the second because the frame is the one that handler returned with. */
/* Does this task carry the tracee's filter? Its record knows one it stacked,
 * and one a tagged trap has shown it (cng_pt_note_trap), and failing that the
 * kernel is asked, by a call only that filter traps (cng_sig_traceall_stacked).
 * The record does not know one a task inherited and has not trapped through
 * yet, and the trap this is asked about carried no tag — ours replaced its
 * siginfo. */
static int pt_traceall_stacked(void) {
    struct pt_self *s = g_pt_local ? pt_self_get(0) : 0;
    if (s && s->traceall)
        return 1;
    if (!cng_sig_traceall_stacked())
        return 0;
    cng_pt_note_trap(CNG_TRAP_TAG_TRACEALL);
    return 1;
}

static int pt_trap_displaced(const struct cng_ucontext *uc) {
    const struct cng_uregs *r =
        (const struct cng_uregs *)&uc->uc_mcontext.regs[0];
    u32 w;
    if ((r->pc & 3) || r->pc < 4 ||
        cng_user_copyin(&w, (const void *)(unsigned long)(r->pc - 4), 4) < 0 ||
        w != 0xD4000001u /* svc #0 */)
        return 0;
    if (cng_sig_returned_to(uc))
        return 0;
    /* The base filter first, then the tracee's only where it would make the
     * difference, so the kernel is asked only then. */
    long nr = (long)(s32)r->x[8];
    unsigned long pc = (unsigned long)r->pc;
    return cng_seccomp_traps(nr, r->x, pc, 0) ||
           (cng_seccomp_traps(nr, r->x, pc, 1) && pt_traceall_stacked());
}

/* ---- a sleep a handler of ours cut short ----
 *
 * A relative sleep and a timed FUTEX_WAIT come back to the kernel's signal
 * code with ERESTART_RESTARTBLOCK: what is left of them is in the task's
 * restart block, and a task that runs no handler has the call it was in
 * changed into restart_syscall, which goes on with it. Once a handler has run
 * it is EINTR, and so it was for a sleep a tracer attached to, interrupted or
 * sent a signal to that it then suppressed: the tracee woke up at once, unless
 * it had asked for the time that was left, and a timed futex wait always did.
 *
 * But the restart block is there until rt_sigreturn puts an end to it, and
 * so a handler of ours that cut a sleep short leaves without one (sigsys.c,
 * "the rest of a sleep"), and makes restart_syscall itself, as the kernel
 * does for a stop: with pc past the guest's svc, 128 in x8, and an entry stop
 * of its own for a tracer that follows system calls. The kernel has the last
 * word: where the block is gone -- a handler of the guest's came back before
 * us, or another of ours ran on top of this one -- restart_syscall is EINTR,
 * which is the guest's answer as well.
 *
 * pt_again asks for it, for the sleep whose svc is at `svc`: it is gone on
 * with when the handler is over if the frame is there still, and not for a
 * tracer that sent the thread elsewhere, or a signal a handler of the guest's
 * ran for. `how` is CNG_AGAIN_QUIET for one nobody was shown a stop in, whose
 * call goes on as it is. */
static void pt_again(struct cng_ucontext *uc, u64 svc, int how) {
    /* (Not: then the svc it is at makes the whole of it again.) */
    if (cng_sig_again(uc, (unsigned long)svc, how))
        cng_pt_hold_requests();
}

/* The sleep is about to be gone on with, by a handler that has put the frame
 * at its svc, as the trap of a restart_syscall made there: 0 when its tracer
 * answered or redirected that call at its entry stop, and the frame is to be
 * returned to. */
int cng_pt_again_entry(struct cng_ucontext *uc) {
    struct cng_uregs *r = cng_pt_uregs(uc);
    r->pc += 4;
    if (!cng_pt_active())
        return 1; /* the kernel would not have interrupted it: as it was */
    r->x[8] = __NR_restart_syscall;
    cng_pt_set_frame(r, uc);
    long nr = __NR_restart_syscall;
    if (!cng_pt_syscall_entry(r, &nr)) {
        cng_pt_syscall_exit(r);
        cng_pt_step_report(r);
        return 0;
    }
    if (nr == __NR_restart_syscall)
        return 1;
    r->x[8] = (u64)nr; /* another call, which is made, and stopped at, there */
    r->pc -= 4;
    return 0;
}

/* A handler of ours that takes requests, or stops for a signal, holds off those
 * that come by SIGSYS from its start: one that landed in it would be left for
 * it anyway (sigsys.c, sigsys_kick), and the sigreturn it comes back by would
 * have cost the guest the rest of its sleep. 1 when there is a link to hold
 * them by. A sender is waited for a moment; one that died of it is not. */
int cng_pt_hold_requests(void) {
    struct pt_link *e =
        g_tab && __atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE)
            ? pt_find((s32)sys_gettid())
            : 0;
    if (!e || !cng_sig_note_hold(1))
        return 0;
    __atomic_store_n(&e->hold, 1, __ATOMIC_SEQ_CST);
    for (int i = 0; __atomic_load_n(&e->sending, __ATOMIC_SEQ_CST); i++) {
        if (i == 1000) {
            __atomic_store_n(&e->sending, 0, __ATOMIC_SEQ_CST);
            break;
        }
        CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    return 1;
}

/* ...and no longer, `uc` being the guest's again, or a guest's handler about
 * to run on it. A request made meanwhile of a thread whose own mask (`uc`'s)
 * keeps the kick, or one left for the handler (`deferred`), is sent by SIGSYS
 * now: with that blocked, to come once the handler is left. Not in front of a
 * guest's (`deferred` -1), where its tracer sends it again. */
void cng_pt_take_requests(const struct cng_ucontext *uc, int deferred) {
    cng_sig_note_hold(0);
    struct pt_link *e = g_tab ? pt_find((s32)sys_gettid()) : 0;
    if (!e)
        return;
    __atomic_store_n(&e->hold, 0, __ATOMIC_SEQ_CST);
    if (deferred < 0)
        return;
    if (((uc->uc_sigmask.sig[0] >> (cng_g_kicksig - 1)) & 1) &&
        (__atomic_load_n(&e->attach_pending, __ATOMIC_SEQ_CST) == 1 ||
         __atomic_load_n(&e->interrupt_pending, __ATOMIC_SEQ_CST) ||
         __atomic_load_n(&e->stopsig_pending, __ATOMIC_SEQ_CST) ||
         __atomic_load_n(&e->sendsig_pending, __ATOMIC_SEQ_CST)))
        deferred = 1;
    if (deferred)
        pt_sigsys_kick(e->tgid, (s32)sys_gettid());
}

/* Is the frame just past a guest svc -- not the host's, ours or the libc's
 * under ours -- that came back EINTR? */
static int pt_cut_at_svc(const struct cng_uregs *r) {
    u32 w;
    return (s64)r->x[0] == -EINTR && !(r->pc & 3) && r->pc >= 4 &&
           !cng_seccomp_host_pc((unsigned long)r->pc - 4) &&
           cng_user_copyin(&w, (const void *)(unsigned long)(r->pc - 4), 4) ==
               0 &&
           w == 0xD4000001u /* svc #0 */;
}

/* The call the frame came back from is the one the tracer read the task to be
 * blocked in before its kick (pt_attach_blocked): number, arguments, stack and
 * place. Asked once: the record is that attach's. */
static int pt_blocked_in(struct pt_link *e, const struct cng_uregs *r) {
    u32 one = 1;
    if (!e ||
        !__atomic_compare_exchange_n(&e->bc_on, &one, 2, 0, __ATOMIC_ACQ_REL,
                                     __ATOMIC_RELAXED) ||
        r->pc != e->bc_pc || r->sp != e->bc_sp || (s32)r->x[8] != e->bc_nr)
        return 0;
    for (int i = 1; i < 6; i++)
        if (r->x[i] != e->bc_args[i])
            return 0;
    return 1;
}

int cng_pt_sleep_cut(struct cng_ucontext *uc) {
    struct cng_uregs *r = cng_pt_uregs(uc);
    /* The registers say which call it was, less its first argument, which the
     * answer is in the place of, and which no sleep is told by. */
    if (!pt_cut_at_svc(r) ||
        cng_pt_restart_code((s32)r->x[8], r->x) != -516 ||
        !cng_sig_can_again(uc))
        return 0;
    struct pt_link *e = g_tab ? pt_find((s32)sys_gettid()) : 0;
    if (pt_blocked_in(e, r)) /* for a tracer to see it, as orig_x0 */
        r->x[0] = e->bc_args[0];
    r->pc -= 4;
    pt_again(uc, r->pc, 0);
    return 1;
}

/* The guest's own call that the attach's kick cut short, put back at its svc
 * to be made again, as the kernel's attach would have left it: only where the
 * frame shows it, and where making it again is what the kernel does. A sleep
 * is not one that is, but for what the kernel wrote to its remaining-time
 * argument, and with none not at all (it would sleep its whole time again);
 * nor is a timed FUTEX_WAIT. Those come here only where they cannot be gone on
 * with (cng_pt_sleep_cut). FUTEX_WAIT_BITSET's time is absolute. epoll_pwait's
 * is not, and it is made again for the whole of it: what was left is nowhere
 * to be read, and a wait that ends late is one the program can have had. A
 * call an SA_RESTART handler restarts is at its svc already, with orig_x0. */
int cng_pt_attach_rewind(struct cng_ucontext *uc) {
    struct pt_link *e = pt_find((s32)sys_gettid());
    struct cng_uregs *r = cng_pt_uregs(uc);
    if (!pt_blocked_in(e, r) || !pt_cut_at_svc(r))
        return 0;
    s32 nr = e->bc_nr;
    u64 a[6];
    for (int i = 0; i < 6; i++)
        a[i] = e->bc_args[i];
    long code = cng_pt_restart_code(nr, a);
    if (code == -516) {
        if (nr == __NR_nanosleep && a[1])
            a[0] = a[1];
        else if (nr == __NR_clock_nanosleep && a[3])
            a[2] = a[3];
        else if (!(nr == __NR_futex && ((int)a[1] & 127) == 9))
            return 0;
    } else if (code != -514 && !(code == -EINTR && e->seize)) {
        return 0; /* an ATTACH's SIGSTOP ends what is never restarted */
    }
    for (int i = 0; i < 6; i++)
        r->x[i] = e->bc_args[i] = a[i]; /* (for pt_call_back) */
    r->pc -= 4;
    return 1;
}

void cng_pt_sigsys_kick(struct cng_ucontext *uc, int direct) {
    struct cng_uregs *r = cng_pt_uregs(uc);
    /* A native call of the guest's the request cut short: made again. */
    if (direct && (cng_pt_sleep_cut(uc) || cng_pt_attach_rewind(uc)))
        direct = 0;
    /* The displaced call is made again once the stops are over, from its svc,
     * which is also where the kernel shows a call it is about to make. Only a
     * request delivered straight onto the guest's frame can have displaced
     * one: taken later, on the frame of the handler it was left for, the
     * frame is that handler's, and whatever call it shows was made — with the
     * filters as they were then, which an attach since may have added to. */
    if (direct && pt_trap_displaced(uc))
        r->pc -= 4;
    cng_pt_set_frame(r, uc);
    cng_pt_service_kick(uc);
    cng_pt_kick_unwind(uc);
}

/* A kick no stop was taken for, which left the thread in a bounce stub: a wait
 * for children is put back at the guest's svc, to ask who makes it now
 * (cng_pt_wait_route); a call the kick alone cut short, which the kernel would
 * not have, goes on where it is, a sleep for what is left of it, and nobody is
 * shown anything of that (cng_bounce_unwind). */
void cng_pt_kick_unwind(struct cng_ucontext *uc) {
    int owed = 0;
    long rval = 0;
    if (cng_bounce_unwind(uc, 0, &owed, &rval, 0, 0) == CNG_UNWIND_UNDONE &&
        rval == -516)
        pt_again(uc, cng_pt_uregs(uc)->pc,
                 CNG_AGAIN_QUIET | (owed ? CNG_AGAIN_OWED : 0));
}

/* ---- tracer: mailbox round-trip ---- */

/* Has tracee `e`, asked `slices` waits ago, died in its stop? A zombie, or no
 * task at all. One /proc does not show while the kernel still finds it is
 * either of those under a hidepid that hides a task without its mm, or one
 * the host will not let us look at (pt_task_dead): it is dead once it has
 * left the request lying for a second. */
static int pt_died_stopped(const struct pt_link *e, int slices) {
    s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE), par = 0;
    if (t <= 0 || !pt_task_dead(t, &par))
        return t <= 0;
    return par > 0 || slices >= 50 ||
           CNG_SYS(__NR_tgkill, e->tgid, t, 0, 0, 0, 0) == -ESRCH;
}

/* 0 once the tracee has answered (e->result), or -ESRCH: it is gone, and the
 * kernel's ptrace_check_attach finds no stopped task either. A stop does not
 * keep a tracee alive -- a SIGKILL ends it, and so does the exit_group of a
 * thread of its own process, traced or not: strace's request to a Go
 * program's main thread, stopped as another thread ended the program, waited
 * for its answer for good. */
static long pt_cmd(struct pt_link *e, u32 cmd, u64 addr, u64 arg) {
    e->cmd = cmd;
    e->addr = addr;
    e->arg = arg;
    u32 d = __atomic_load_n(&e->done_seq, __ATOMIC_ACQUIRE);
    __atomic_add_fetch(&e->cmd_seq, 1, __ATOMIC_RELEASE);
    fx_wake(&e->cmd_seq);
    for (int i = 0; __atomic_load_n(&e->done_seq, __ATOMIC_ACQUIRE) == d; i++) {
        /* Asked before done_seq is looked at again, so that an answer that
         * did land is never discarded. */
        if (i && pt_died_stopped(e, i)) {
            if (__atomic_load_n(&e->done_seq, __ATOMIC_ACQUIRE) != d)
                break;
            return -ESRCH;
        }
        fx_wait(&e->done_seq, d, 20);
    }
    return 0;
}

/* ---- tracer: PTRACE_TRACEME ---- */

static long pt_traceme(void) {
    if (!g_tab)
        return -EPERM;
    struct pt_self *s = pt_self_get(1);
    if (!s)
        return -ENOMEM;
    if (s->link && pt_is_let_go(s->link))
        pt_self_detach(s);
    if (s->link)
        return -EPERM; /* already traced */
    s32 me = (s32)sys_getpid();
    struct pt_link *e = pt_claim((s32)sys_gettid(), me);
    if (!e)
        return -ENOMEM;
    long ppid = CNG_SYS(__NR_getppid, 0, 0, 0, 0, 0, 0);
    /* The tracer is real_parent, a task: the parent's thread that forked us,
     * or, that one gone, the first there is (cng_thread_walk). */
    pt_link_attached(e, g_made_by);
    __atomic_store_n(&e->tracer, (s32)ppid, __ATOMIC_RELEASE);
    __atomic_store_n(&g_tab->any_trace, 1, __ATOMIC_RELEASE);
    s->link = e;
    s->active = 1;
    g_pt_local = 1;
    cng_pt_arm_tracee();
    pt_traced_inc();
    /* Our parent is now a tracer, but it has not called ptrace yet — the whole
     * point of TRACEME — so nothing has told it. Its next wait finds our link
     * (cng_pt_wait_route); one it is in already, which the kernel makes for
     * it, is made to look again, and becomes the one that can see our stops.
     * Whatever else the parent is in is left alone: a signal to say so cut
     * its sleep or its poll short. */
    pt_kick_waiters((s32)ppid);
    return 0;
}

/* ---- tracer: the guest's ptrace(2) ---- */

/* Does the host kernel know PTRACE_O_SUSPEND_SECCOMP at all? It exists only in
 * a kernel built with CONFIG_CHECKPOINT_RESTORE (and seccomp), and one built
 * without answers EINVAL to the option ahead of every privilege question —
 * Android's GKI kernels are, so there the option is not a privilege a guest
 * lacks but a request nothing understands. A kernel before 4.3 has no such
 * bit at all: it is outside that kernel's PTRACE_O_MASK, and SEIZE refuses it
 * EIO with any other bit it does not know (Android 8's 3.18, measured). Asked
 * of the kernel itself, once: a SEIZE of our own pid carrying the option is
 * refused whichever way it goes (the option is judged before the
 * same-thread-group refusal, which is what keeps this from ever attaching to
 * anything), and only EINVAL and EIO say "no such option". A host that cannot
 * be asked — ptrace refused by its filter, or an emulator with none — is taken
 * to have it, as every kernel with the config does. */
#define PT_SUSP_UNASKED 0
#define PT_SUSP_HAVE    1
#define PT_SUSP_NOCFG   2 /* EINVAL: built without it */
#define PT_SUSP_NOBIT   3 /* EIO: predates it */
static int g_susp_host;

static int host_suspend_seccomp(void) {
    int k = __atomic_load_n(&g_susp_host, __ATOMIC_ACQUIRE);
    if (k != PT_SUSP_UNASKED)
        return k;
    long r = -ENOSYS;
    if (!cng_blocked[__NR_ptrace])
        r = CNG_SYS(__NR_ptrace, CNG_PTRACE_SEIZE, sys_getpid(), 0,
                    CNG_PTRACE_O_SUSPEND_SECCOMP, 0, 0);
    k = r == -EINVAL ? PT_SUSP_NOCFG
        : r == -EIO  ? PT_SUSP_NOBIT
                     : PT_SUSP_HAVE;
    __atomic_store_n(&g_susp_host, k, __ATOMIC_RELEASE);
    return k;
}

/* The option word as the host kernel knows it: PTRACE_O_MASK, less the
 * SUSPEND_SECCOMP bit on a kernel that predates it, where SEIZE refuses the
 * bit EIO and SETOPTIONS EINVAL like any other unknown one. The host is asked
 * only by a request that carries the bit. */
static u64 pt_o_mask(u64 data) {
    if ((data & CNG_PTRACE_O_SUSPEND_SECCOMP) &&
        host_suspend_seccomp() == PT_SUSP_NOBIT)
        return CNG_PTRACE_O_MASK & ~(u64)CNG_PTRACE_O_SUSPEND_SECCOMP;
    return CNG_PTRACE_O_MASK;
}

/* check_ptrace_options(): the one option with a privilege attached.
 * PTRACE_O_SUSPEND_SECCOMP wants CAP_SYS_ADMIN and a tracer that is not itself
 * under seccomp, else EPERM (measured) — or is EINVAL outright where the host
 * kernel was built without the option (host_suspend_seccomp; one that predates
 * it never gets here, pt_o_mask having refused the bit). Both are judged as the
 * guest sees itself: fake-root holds every capability, and no guest sees a
 * filter on itself (PR_GET_SECCOMP answers 0), so it comes down to the
 * identity. What the option would suspend is the tracee's own filters, of which
 * it has none it can see, so accepting it has nothing further to do. */
static long pt_check_options(u32 data) {
    if (data & CNG_PTRACE_O_SUSPEND_SECCOMP) {
        if (host_suspend_seccomp() == PT_SUSP_NOCFG)
            return -EINVAL;
        if (!cng_fake_root())
            return -EPERM;
    }
    return 0;
}

/* ---- tracer: an attach to a stopped process ----
 *
 * The kernel's attach to a stopped task makes it a traced one still in its
 * group stop (ptrace_attach's JOBCTL_TRAP_STOP): it traps at once, before
 * ptrace() returns, and its tracer's wait reports that stop -- by the signal
 * the group stopped with, as PTRACE_EVENT_STOP for a SEIZE -- with a
 * CLD_STOPPED notice. A SIGCONT ends the group stop, a tracer's resume lets
 * the task run without one, and a detach before any SIGCONT leaves it
 * stopped again (__ptrace_unlink).
 *
 * A process the host has stopped runs nothing that could take an attach, so
 * it used to be attached only when something continued it: no first stop to
 * report, and the tracer's next request found it running (ESRCH) -- strace's
 * own start, which stops its child before the SEIZE, among them. So the tracer
 * wakes it with a SIGCONT of the host's, and it adopts the attach into the
 * group stop it was in (cng_pt_service_kick) before it runs a guest
 * instruction; a thread attached while a traced sibling holds its group in a
 * stop of ours adopts into that one, with no wake. The stop signal is the one
 * the real parent's wait would report, asked without taking it, where the
 * tracer is that parent (strace's case); a report it took, or another
 * parent's, cannot be asked, and says SIGSTOP. The SIGCONT is the host's to
 * report: a tracer that is the real parent takes its WCONTINUED report back at
 * once (the SIGCHLD is sent all the same), another parent sees the process
 * continued -- and its threads not traced run on, as in every group stop of
 * ours. A process that catches SIGCONT would run its handler for a continue
 * the kernel never makes, and is left to be attached when it is next
 * continued, as before.
 *
 * Sets `e`'s attach_stopped, and says whether the process is to be woken;
 * the tracee's parent goes to `par_out`. */
static int pt_attach_stopped(struct pt_link *e, s32 tid, s32 tgid, s32 me,
                             s32 *par_out) {
    __atomic_store_n(&e->attach_stopped, 0, __ATOMIC_RELEASE);
    s32 par = 0;
    char st = pt_task_stat(tid, &par);
    *par_out = par;
    if (st != 'T') {
        int gsig = pt_group_sig(tgid);
        if (gsig)
            __atomic_store_n(&e->attach_stopped, (u32)gsig << 8 | 3u,
                             __ATOMIC_RELEASE);
        return 0;
    }
    if ((pt_status_mask(tgid, tgid, "\nSigCgt:") >> (18 /*SIGCONT*/ - 1)) & 1)
        return 0;
    int sig = 19 /*SIGSTOP*/, taken = 1;
    if (par == me) {
        s32 w[32]; /* a siginfo: code at [2], and SIGCHLD's pid, status */
        memset(w, 0, sizeof w);
        long r = CNG_SYS(__NR_waitid, 1 /*P_PID*/, tgid, w,
                         2 /*WSTOPPED*/ | 1 /*WNOHANG*/ | 0x01000000 /*WNOWAIT*/,
                         0, 0);
        if (r == 0 && w[4] == tgid && w[2] == 5 /*CLD_STOPPED*/ && w[6] > 0 &&
            w[6] < 65) {
            sig = w[6];
            taken = 0;
        }
    }
    __atomic_store_n(&e->attach_stopped,
                     (u32)sig << 8 | 1u | (taken ? 2u : 0u) | 4u /*woken*/,
                     __ATOMIC_RELEASE);
    return 1;
}

/* ...the wake, and the adoption waited for: ptrace() returns once the tracee
 * is in its stop, as ptrace_attach waits for the transition -- a little: one
 * that cannot take the kick yet adopts when it can. */
static void pt_attach_settle(struct pt_link *e, s32 tgid, int wake,
                             int parent) {
    if (wake) {
        CNG_SYS(__NR_kill, tgid, 18 /*SIGCONT*/, 0, 0, 0, 0);
        if (parent) {
            u8 si[128];
            CNG_SYS(__NR_waitid, 1 /*P_PID*/, tgid, si,
                    8 /*WCONTINUED*/ | 1 /*WNOHANG*/, 0, 0);
        }
    }
    for (int i = 0; i < 100; i++) {
        u32 g = __atomic_load_n(&g_tab->global_gen, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_STOPPED ||
            __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE) <= 0)
            return;
        fx_wait(&g_tab->global_gen, g, 20);
    }
}

/* An attach to a running task, waited for: the kernel's ptrace_attach makes
 * the task a tracee before it returns, and from then on a signal it is sent
 * reaches its tracer, an ignored one too (sig_ignored) -- strace's SEIZE and
 * SIGCONT of the child it stopped, for one. Ours is adopted when the tracee
 * takes the kick (cng_pt_service_kick), and a signal sent before that met
 * the untraced task's disposition: a default SIGCONT was dropped, its stop
 * never reported, and the tracer waited for it for good. So ptrace() returns
 * once the attach is adopted -- a little while, for a task that can take the
 * kick: not one the host keeps stopped, nor one on its way out, which adopts
 * it when it can, as before. */
static void pt_attach_adopted(struct pt_link *e, s32 tid) {
    for (int i = 0; i < 50; i++) {
        /* 0 once adopted; 2 while the tracee adopts it, which is not yet */
        u32 v = __atomic_load_n(&e->attach_pending, __ATOMIC_ACQUIRE);
        if (!v)
            return;
        s32 par = 0;
        char st = pt_task_stat(tid, &par);
        if (!st || st == 'T' || st == 't' || st == 'Z' || st == 'X' ||
            st == 'x')
            return;
        /* The kick came to a task that had just blocked it (pt_kick_attach). */
        if (i && v == 1 && pt_sigsys_kickable() && pt_kick_blocked(e->tgid, tid))
            pt_sigsys_request(e, e->tgid, tid);
        fx_wait(&e->attach_pending, v, 20);
    }
}

/* A detached tracee's stop again (pt_detach_restop), the report of which a
 * tracer that is its real parent takes back: once the stop is there -- a
 * little while; the tracee makes it as it leaves -- a wait that takes it. */
static void pt_restop_absorb(s32 tgid, s32 me) {
    s32 par = 0;
    for (int i = 0; i < 50; i++) {
        char st = pt_task_stat(tgid, &par);
        if (par != me || !st || st == 'Z')
            return;
        if (st == 'T') {
            u8 si[128];
            CNG_SYS(__NR_waitid, 1 /*P_PID*/, tgid, si,
                    2 /*WSTOPPED*/ | 1 /*WNOHANG*/, 0, 0);
            return;
        }
        u32 z = 0;
        fx_wait(&z, 0, 10);
    }
}

static long pt_request(long req, long pid, u64 addr, u64 data) {
    if (req == CNG_PTRACE_TRACEME)
        return pt_traceme();
    if (!g_tab)
        return -EPERM;
    cng_pt_arm_tracer();

    s32 me = (s32)sys_getpid();
    if (req == CNG_PTRACE_ATTACH || req == CNG_PTRACE_SEIZE) {
        /* In the kernel's order (measured): the task is looked up first, so a
         * pid nothing owns is ESRCH whatever else is wrong with the call — a
         * non-positive one included, which used to be EPERM here; then SEIZE
         * validates its arguments, addr and the option word both EIO rather
         * than the SETOPTIONS EINVAL, and the word's privilege check; only
         * then does the caller's own thread group draw EPERM. The option
         * word used to be masked to the known bits instead, so a tracer
         * asking for a bit this kernel does not have was told it was set. */
        if (pid <= 0)
            return -ESRCH;
        s32 tgid = (s32)pid;
        int zombie = cng_procreg_hidden_zombie((int)pid);
        if (!zombie && !cng_procreg_has((int)pid)) {
            /* Not a guest pid: it may be a secondary thread's tid, whose thread
             * group must itself be a live guest process. */
            tgid = (s32)cng_proc_tgid((int)pid);
            if (tgid <= 0 || !cng_procreg_has((int)tgid))
                return -ESRCH;
        }
        if (req == CNG_PTRACE_SEIZE) {
            if (addr != 0 || (data & ~pt_o_mask(data)))
                return -EIO;
            long bad = pt_check_options((u32)data);
            if (bad)
                return bad;
        }
        if (tgid == me)
            return -EPERM; /* our own thread group: the kernel's rule */
        if (zombie || cng_proc_zombie((int)pid))
            return -EPERM; /* it has ended, whether others of its group have */
        /* One its last tracer has let go of by ending is free at once: here,
         * once it has seen so. */
        struct pt_link *e;
        for (int i = 0; i < 200 && (e = pt_find((s32)pid)) != 0 &&
                        __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) == PT_LET_GO;
             i++) {
            struct pt_timespec ts = {0, 1000000L};
            CNG_SYS(__NR_nanosleep, &ts, 0, 0, 0, 0, 0);
        }
        e = pt_claim((s32)pid, tgid);
        if (!e)
            return -ENOMEM;
        s32 zero = 0;
        if (!__atomic_compare_exchange_n(&e->tracer, &zero, me, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return -EPERM; /* already traced by someone */
        pt_link_attached(e, (s32)sys_gettid());
        e->seize = (req == CNG_PTRACE_SEIZE);
        __atomic_store_n(&e->options, e->seize ? (u32)data : 0,
                         __ATOMIC_RELAXED);
        s32 par = 0;
        int wake = pt_attach_stopped(e, (s32)pid, tgid, me, &par);
        pt_attach_blocked(e, tgid, (s32)pid);
        __atomic_store_n(&e->attach_pending, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_tab->any_trace, 1, __ATOMIC_RELEASE);
        g_pt_local = 1;
        pt_kick_attach(tgid, (s32)pid);
        if (__atomic_load_n(&e->attach_stopped, __ATOMIC_ACQUIRE))
            pt_attach_settle(e, tgid, wake, par == me);
        else
            pt_attach_adopted(e, (s32)pid);
        return 0;
    }

    /* The tracer is the thread that attached, and no other of its process
     * (ptrace_check_attach). */
    struct pt_link *e = pt_find((s32)pid);
    if (!e || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) != me ||
        cng_thread_walk(sys_gettid(),
                        __atomic_load_n(&e->tracer_tid, __ATOMIC_ACQUIRE)))
        return -ESRCH;

    if (req == CNG_PTRACE_INTERRUPT) {
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_STOPPED)
            return 0; /* already stopped */
        __atomic_store_n(&e->interrupt_pending, 1, __ATOMIC_RELEASE);
        pt_kick_attach(e->tgid, (s32)pid);
        return 0;
    }

    /* PTRACE_KILL is the one request besides INTERRUPT that the kernel takes
     * on a tracee in any state (ptrace_check_attach's ignore_state). */
    if (req == CNG_PTRACE_KILL) {
        CNG_SYS(__NR_kill, e->tgid, 9 /*SIGKILL*/, 0, 0, 0, 0);
        cng_pt_killed(pid);
        return 0;
    }

    /* Everything else needs the tracee parked, which one sent a SIGKILL is
     * not any more. */
    if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != PT_ST_STOPPED ||
        __atomic_load_n(&e->killed, __ATOMIC_ACQUIRE) == (s32)pid)
        return -ESRCH;

    /* A listening tracee (post-LISTEN, parked awaiting SIGCONT) is stopped but
     * counts as running to data operations, exactly as the kernel treats it. */
    if (__atomic_load_n(&e->listening, __ATOMIC_ACQUIRE)) {
        switch (req) {
        case CNG_PTRACE_CONT:
        case CNG_PTRACE_SYSCALL:
        case CNG_PTRACE_SINGLESTEP:
        case CNG_PTRACE_DETACH:
            __atomic_store_n(&e->listening, 0, __ATOMIC_RELEASE);
            break;
        case CNG_PTRACE_LISTEN:
            return 0;
        default:
            return -ESRCH;
        }
    }

    switch (req) {
    /* Answered from the link, but only for a parked tracee: the kernel's
     * ptrace_check_attach() refuses every request but KILL and INTERRUPT with
     * ESRCH while the tracee runs (measured for SETOPTIONS on a freshly SEIZE'd,
     * still-running child), and these used to be answered regardless. */
    case CNG_PTRACE_SETOPTIONS: {
        if (data & ~pt_o_mask(data))
            return -EINVAL;
        long bad = pt_check_options((u32)data);
        if (bad)
            return bad;
        __atomic_store_n(&e->options, (u32)data, __ATOMIC_RELEASE);
        return 0;
    }
    case CNG_PTRACE_GETEVENTMSG: {
        u64 msg = e->eventmsg;
        if (cng_user_copyout((void *)data, &msg, sizeof msg) < 0)
            return -EFAULT;
        return 0;
    }
    case CNG_PTRACE_GETSIGINFO: {
        u8 si[128];
        memset(si, 0, sizeof si);
        s32 *w = (s32 *)si;
        /* A signal's stop has its whole siginfo: who sent it (si_pid, si_uid)
         * and the rest of the union -- a SIGCHLD's status, a queued value. It
         * used to be signo, errno and code alone, and strace showed every
         * sender as pid 0. */
        if (e->si_full)
            memcpy(si, e->si_raw, sizeof si);
        w[0] = e->si_signo;
        w[1] = e->si_errno;
        w[2] = e->si_code;
        /* si_addr lives in the _sigfault member, at offset 16 on arm64 (after
         * signo/errno/code and the pointer-alignment pad). gdb reads it for
         * SIGSEGV/SIGBUS, and for the TRAP_BRKPT of a breakpoint. */
        switch (e->si_signo) {
        case 4: case 5: case 7: case 8: case 11: /* ILL TRAP BUS FPE SEGV */
            memcpy(si + 16, &e->fault_addr, 8);
            break;
        }
        if (cng_user_copyout((void *)data, si, sizeof si) < 0)
            return -EFAULT;
        return 0;
    }
    case CNG_PTRACE_GET_SYSCALL_INFO: {
        /* struct ptrace_syscall_info: op, pad[3], arch, ip, sp, then the
         * per-op union. Modern strace prefers this over pairing entry and exit
         * stops itself, and it is exact here — the tracee published it at the
         * stop. The kernel keys the op off the stop's si_code, which only
         * carries the syscall marker when PTRACE_O_TRACESYSGOOD is set, so
         * without that option even a syscall stop answers "none"; strace always
         * sets it, and a tracer that does not must not be told otherwise. */
        u8 info[88];
        memset(info, 0, sizeof info);
        u32 op = e->sc_op;
        if (!(__atomic_load_n(&e->options, __ATOMIC_ACQUIRE) &
              CNG_PTRACE_O_TRACESYSGOOD))
            op = PT_SCI_NONE;
        info[0] = (u8)op;
        *(u32 *)(info + 4) = 0xC00000B7u; /* AUDIT_ARCH_AARCH64 */
        *(u64 *)(info + 8) = e->sc_pc;
        *(u64 *)(info + 16) = e->sc_sp;
        /* The size the kernel reports (and copies up to) is the end of the
         * member the op actually fills, not the whole struct. */
        u64 actual = 24;
        if (op == PT_SCI_ENTRY) {
            *(u64 *)(info + 24) = (u64)e->sc_nr;
            for (int i = 0; i < 6; i++)
                *(u64 *)(info + 32 + 8 * i) = e->sc_args[i];
            actual = 80;
        } else if (op == PT_SCI_EXIT) {
            *(s64 *)(info + 24) = e->sc_rval;
            info[32] = (u8)(e->sc_rval < 0 && e->sc_rval >= -4095);
            actual = 33;
        }
        u64 n = addr < actual ? addr : actual;
        if (n && cng_user_copyout((void *)data, info, (unsigned long)n) < 0)
            return -EFAULT;
        return (long)actual;
    }
    case CNG_PTRACE_PEEKTEXT:
    case CNG_PTRACE_PEEKDATA:
        if (pt_cmd(e, PT_CMD_PEEK, addr, 0) < 0)
            return -ESRCH;
        if (e->result < 0)
            return -EIO;
        if (cng_user_copyout((void *)data, e->data, 8) < 0)
            return -EFAULT;
        return 0;
    case CNG_PTRACE_POKETEXT:
    case CNG_PTRACE_POKEDATA:
        if (pt_cmd(e, PT_CMD_POKE, addr, data) < 0)
            return -ESRCH;
        return e->result < 0 ? -EIO : 0;
    case CNG_PTRACE_PEEKUSR:
    case CNG_PTRACE_POKEUSR:
        return -EIO; /* arm64 has no user area; the kernel answers this too */
    case CNG_PTRACE_GETREGSET: {
        u64 iov[2]; /* {base, len} */
        if (cng_user_copyin(iov, (void *)data, sizeof iov) < 0)
            return -EFAULT;
        u32 size, unit = pt_regset_geom(addr, &size);
        if (!unit || iov[1] % unit)
            return -EINVAL;
        if (pt_cmd(e, PT_CMD_GETREGS, addr, 0) < 0)
            return -ESRCH;
        if (e->result < 0)
            return -EINVAL;
        u32 n = e->rlen;
        if (iov[1] < n)
            n = (u32)iov[1];
        if (n && cng_user_copyout((void *)iov[0], e->data, n) < 0)
            return -EFAULT;
        iov[1] = n;
        if (cng_user_copyout((void *)data, iov, sizeof iov) < 0)
            return -EFAULT;
        return 0;
    }
    case CNG_PTRACE_SETREGSET: {
        u64 iov[2];
        if (cng_user_copyin(iov, (void *)data, sizeof iov) < 0)
            return -EFAULT;
        u32 size, unit = pt_regset_geom(addr, &size);
        if (!unit || iov[1] % unit)
            return -EINVAL;
        u32 n = (u32)(iov[1] > size ? size : iov[1]);
        if (n && cng_user_copyin(e->data, (void *)iov[0], n) < 0)
            return -EFAULT;
        if (n) {
            e->rlen = n;
            if (pt_cmd(e, PT_CMD_SETREGS, addr, 0) < 0)
                return -ESRCH;
            if (e->result < 0)
                return (long)e->result;
        }
        iov[1] = n;
        if (cng_user_copyout((void *)data, iov, sizeof iov) < 0)
            return -EFAULT;
        return 0;
    }
    case CNG_PTRACE_CONT:
        return pt_cmd(e, PT_CMD_RESUME, data, PT_RES_CONT);
    case CNG_PTRACE_SYSCALL:
        return pt_cmd(e, PT_CMD_RESUME, data, PT_RES_SYSCALL);
    case CNG_PTRACE_SINGLESTEP:
        return pt_cmd(e, PT_CMD_RESUME, data, PT_RES_SINGLESTEP);
    case CNG_PTRACE_DETACH: {
        int restop = pt_detach_restop(e), taken = (int)e->jc_taken;
        s32 tg = e->tgid;
        long rc = pt_cmd(e, PT_CMD_DETACH, data, (u64)restop);
        if (!rc && restop && taken)
            pt_restop_absorb(tg, me);
        return rc;
    }
    case CNG_PTRACE_LISTEN:
        /* Only for a SEIZE'd tracee in a group/INTERRUPT stop. It stays parked
         * but "listening": a later SIGCONT ends the group-stop with a fresh
         * PTRACE_EVENT_STOP (cng_pt_signal_route). */
        if (!e->seize || e->event != CNG_PTRACE_EVENT_STOP)
            return -EIO;
        /* A trap asked for already -- a SIGCONT, an INTERRUPT since the
         * stop began -- is taken at once, as ptrace_listen wakes the tracee
         * for a JOBCTL_TRAP_NOTIFY it finds. */
        if (__atomic_load_n(&e->interrupt_pending, __ATOMIC_ACQUIRE)) {
            pt_rearm_trap(e);
            return 0;
        }
        __atomic_store_n(&e->listening, 1, __ATOMIC_RELEASE);
        return 0;
    default:
        return -EIO;
    }
}

static unsigned long pt_poll_open(const struct cng_ucontext *uc);
static void pt_poll_shut(unsigned long in);

long cng_pt_syscall(long req, long pid, u64 addr, u64 data) {
    unsigned long in = 0;
    /* What lets a tracee run may see it stop again, or end, before this is
     * over: the tracer's SIGCHLD then, as in a wait. */
    switch (req) {
    case CNG_PTRACE_CONT:
    case CNG_PTRACE_SYSCALL:
    case CNG_PTRACE_SINGLESTEP:
    case CNG_PTRACE_LISTEN:
    case CNG_PTRACE_DETACH:
    case CNG_PTRACE_INTERRUPT:
    case CNG_PTRACE_KILL:
        in = pt_poll_open(cng_pt_cur_uc());
    }
    long r = pt_request(req, pid, addr, data);
    if (in)
        pt_poll_shut(in);
    return r;
}

/* ---- the children this process has made ----
 *
 * Which thread's each is, and which of that thread's children came before it:
 * what a tracer's wait goes by (below, "whose turn it is in a wait"), and what
 * the kernel knows and does not say. (/proc/<pid>/task/<tid>/children is an
 * option's, CONFIG_PROC_CHILDREN's, and in no order of ours.) Every fork's is
 * noted, a process being free to become a tracer at any time.
 *
 * A child reaped by the kernel's own wait -- which a program that traces
 * nothing makes without us -- leaves its entry here. Those are looked for when
 * there is no other room, and an entry of ours is believed of a pid only once
 * the kernel says that is a child (pt_child_found). A child there is no entry
 * for -- an orphan that came to a subreaper, one forked before arm64emu was
 * its process's program -- is taken for the youngest. */
struct pt_kid {
    s32 pid; /* 0: free, -1: being filled in */
    s32 by;  /* the thread whose child it is */
    u32 nth; /* when it became that, among the children there have been */
    u32 sig; /* its exit signal: SIGCHLD, or another a clone child has */
};
static struct cng_tab g_kids = CNG_TAB_INIT(struct pt_kid);
static u32 g_kids_made; /* pt_kid.nth */

/* A fork child's copy is its parent's. */
static void pt_kids_none(void) {
    struct cng_tab_iter it;
    for (struct pt_kid *k = cng_tab_first(&g_kids, &it); k;
         k = cng_tab_next(&g_kids, &it))
        k->pid = 0;
}

/* Does the kernel's waitid take this, or refuse it with EINVAL as one older
 * than it does? Asked once, with a look that takes nothing. */
static int pt_waitid_takes(int *known, long type, long id, u32 opts) {
    int k = __atomic_load_n(known, __ATOMIC_RELAXED); /* 1: yes, 2: no */
    if (!k) {
        opts |= PT_WEXITED | PT_WNOHANG | PT_WNOWAIT;
        k = CNG_SYS(__NR_waitid, type, id, 0, opts, 0, 0) == -EINVAL ? 2 : 1;
        __atomic_store_n(known, k, __ATOMIC_RELAXED);
    }
    return k == 1;
}

/* __WALL, __WCLONE and __WNOTHREAD: from 4.7 on. No process is its own child. */
int cng_pt_waitid_kinds(void) {
    static int known;
    return pt_waitid_takes(&known, 1 /*P_PID*/, sys_getpid(), PT_WALL);
}

/* P_PGID 0, for the caller's own process group: from 5.4 on. */
int cng_pt_waitid_own_group(void) {
    static int known;
    return pt_waitid_takes(&known, CNG_P_PGID, 0, 0);
}

static struct pt_kid *pt_kid_find(s32 pid) {
    struct cng_tab_iter it;
    struct pt_kid *k;
    for (k = cng_tab_first(&g_kids, &it); k; k = cng_tab_next(&g_kids, &it))
        if (__atomic_load_n(&k->pid, __ATOMIC_ACQUIRE) == pid)
            return k;
    return 0;
}

/* Is the child of entry `k`, under the number `pid`, none any more? */
static int pt_kid_gone(const struct pt_kid *k, s32 pid) {
    return k->sig == PT_SIGCHLD || cng_pt_waitid_kinds()
               ? !pt_our_child(pid)
               : CNG_SYS(__NR_kill, pid, 0, 0, 0, 0, 0) == -ESRCH;
}

/* An entry to fill in: a free one, or one of a child that is none any more.
 * Those take a call each to tell, so they are looked for only where nothing is
 * free, and the table is given another page where they were few. */
static struct pt_kid *pt_kid_slot(void) {
    for (int swept = 0;;) {
        struct cng_tab_iter it;
        struct pt_kid *k;
        unsigned long n = 0, gone = 0;
        for (k = cng_tab_first(&g_kids, &it); k; k = cng_tab_next(&g_kids, &it)) {
            s32 none = 0;
            if (!__atomic_load_n(&k->pid, __ATOMIC_RELAXED) &&
                __atomic_compare_exchange_n(&k->pid, &none, -1, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return k;
            n++;
        }
        for (k = swept ? 0 : cng_tab_first(&g_kids, &it); k;
             k = cng_tab_next(&g_kids, &it)) {
            s32 p = __atomic_load_n(&k->pid, __ATOMIC_ACQUIRE);
            if (p > 0 && pt_kid_gone(k, p))
                gone += __atomic_compare_exchange_n(&k->pid, &p, 0, 0,
                                                    __ATOMIC_ACQ_REL,
                                                    __ATOMIC_RELAXED);
        }
        swept = 1;
        if ((!gone || gone * 4 < n) && !cng_tab_at(&g_kids, n))
            return 0; /* no page for it: an unknown one */
    }
}

void cng_pt_child_made(long pid, unsigned long flags) {
    if (pid <= 0 || (flags & CNG_CLONE_PARENT))
        return; /* the latter is its creator's sibling, not its child */
    struct pt_kid *k = pt_kid_find((s32)pid); /* of one gone, by its number */
    if (!k && !(k = pt_kid_slot()))
        return;
    k->sig = (u32)(flags & 0xff);
    k->by = (s32)sys_gettid();
    k->nth = __atomic_add_fetch(&g_kids_made, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&k->pid, (s32)pid, __ATOMIC_RELEASE);
}

/* The children of every thread but `not`, or those of `from` alone, become
 * thread `to`'s, as its youngest, in the order they were in. */
static void pt_kids_hand_on(s32 from, s32 not, s32 to) {
    u32 upto = __atomic_load_n(&g_kids_made, __ATOMIC_RELAXED);
    for (;;) {
        struct cng_tab_iter it;
        struct pt_kid *k, *first = 0;
        for (k = cng_tab_first(&g_kids, &it); k; k = cng_tab_next(&g_kids, &it))
            if (__atomic_load_n(&k->pid, __ATOMIC_ACQUIRE) > 0 &&
                (from ? k->by == from : k->by != not) &&
                (s32)(k->nth - upto) <= 0 &&
                (!first || (s32)(k->nth - first->nth) < 0))
                first = k;
        if (!first)
            return;
        first->nth = __atomic_add_fetch(&g_kids_made, 1, __ATOMIC_RELAXED);
        first->by = to;
    }
}

/* ---- a tracing thread's end ----
 *
 * A tracer is a thread, not its process: its tracees are let go as it ends
 * (exit_ptrace), whoever of its process goes on, and killed with
 * PTRACE_O_EXITKILL. They used to be the process's here for as long as it
 * lived, and a wait of another thread's was told of them.
 *
 * A tracee that lives gives its link back itself, being the one that uses it:
 * in the stop it is in, at its next, or at the kick sent it here. Until then
 * the link names PT_LET_GO for its tracer, which nobody is, and an attach waits
 * it out. */
static void pt_let_go(struct pt_link *e, s32 t) {
    u32 pending = 1, seq;
    s32 tgid = e->tgid;
    int kill = (__atomic_load_n(&e->options, __ATOMIC_ACQUIRE) &
                CNG_PTRACE_O_EXITKILL) != 0;
    if (kill)
        CNG_SYS(__NR_kill, tgid, 9 /*SIGKILL*/, 0, 0, 0, 0);
    /* Killed, it runs no more. Nor does one that has ended, whose end is
     * nobody's to hear of now; and one that has not taken its attach yet will
     * not. */
    if (kill || __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_EXITED ||
        pt_task_dead(t, 0) ||
        __atomic_compare_exchange_n(&e->attach_pending, &pending, 0, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        pt_free(e);
        return;
    }
    int stopped = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_STOPPED;
    seq = __atomic_load_n(&e->cmd_seq, __ATOMIC_ACQUIRE) + 1;
    e->cmd = PT_CMD_LET_GO;
    e->arg = seq;
    __atomic_store_n(&e->tracer, PT_LET_GO, __ATOMIC_RELEASE);
    __atomic_store_n(&e->cmd_seq, seq, __ATOMIC_SEQ_CST); /* the last we write */
    fx_wake(&e->cmd_seq);
    if (!stopped)
        pt_kick_attach(tgid, t);
}

void cng_pt_thread_ends(void) {
    s32 me = (s32)sys_getpid(), self = (s32)sys_gettid();
    s32 heir = (s32)cng_thread_first(self);
    if (heir)
        pt_kids_hand_on(self, 0, heir);
    if (!g_tab || !__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return;
    int any = 0;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) != me ||
            cng_thread_walk(self,
                            __atomic_load_n(&e->tracer_tid, __ATOMIC_ACQUIRE)))
            continue;
        pt_let_go(e, t);
        any = 1;
    }
    if (any)
        pt_bump_gen(); /* a sibling's wait may have nobody to wait for now */
}

void cng_pt_exec_alone(long from) {
    s32 me = (s32)sys_getpid(), self = (s32)sys_gettid();
    pt_kids_hand_on(0, (s32)from, (s32)from);
    struct cng_tab_iter it;
    for (struct pt_kid *k = cng_tab_first(&g_kids, &it); k;
         k = cng_tab_next(&g_kids, &it))
        if (k->by == (s32)from)
            k->by = self;
    if (!g_tab || !__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) != me)
            continue;
        /* Those the others' own end did not let go of. */
        if (__atomic_load_n(&e->tracer_tid, __ATOMIC_ACQUIRE) != (s32)from)
            pt_let_go(e, t);
        else
            __atomic_store_n(&e->tracer_tid, self, __ATOMIC_RELEASE);
    }
}

/* ---- tracer: wait4 / waitid ---- */

/* Where a wait comes to one it asks about (below, "whose turn it is in a
 * wait"): how many threads on from the calling one, among that one's children
 * or its tracees, and before which of them. */
struct pt_place {
    u32 thr, list, nth;
};

/* What a wait asks for: waitid's idtype and id, a pidfd's being the pid it
 * names for the registry, and what the guest gave for the kernel; and the
 * options, waitid's, which wait4's are as well but for WEXITED. And whose wait
 * it is, asked once: a look at the tracees asks for each of them. */
#define PT_P_ALL   0
#define PT_P_PID   1
#define PT_P_PGID  CNG_P_PGID
#define PT_P_PIDFD 3
struct pt_sel {
    int type;
    s32 id;
    u32 opts;
    s32 me, self; /* the process, the thread */
    long htype, hid;
    /* Of the children that have to be waited for to be looked at
     * (pt_passed_ready): those up to here had nothing. */
    int tried;
    struct pt_place tried_at;
    unsigned long in; /* the signals let in meanwhile (pt_poll_open) */
};

/* Does the wait ask about process `pid`, a child of ours? */
static int pt_sel_child(const struct pt_sel *w, s32 pid) {
    return w->type == PT_P_PID    ? pid == w->id
           : w->type == PT_P_PGID ? CNG_SYS(__NR_getpgid, pid, 0, 0, 0, 0,
                                            0) == w->id
                                  : 1;
}

/* The process group a tracee is in: the kernel's word while it is there, a
 * zombie's included, and what its link was left with once it is gone. */
static s32 pt_link_pgid(const struct pt_link *e) {
    long g = CNG_SYS(__NR_getpgid, e->tgid, 0, 0, 0, 0, 0);
    return g > 0 && __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != PT_ST_EXITED
               ? (s32)g
               : e->pgid;
}

/* ---- whose turn it is in a wait ----
 *
 * A wait for any child, or for a group's, is answered by the first it comes to
 * that has something to report, and the kernel's (__do_wait) goes to the
 * calling thread's children, the oldest first, whoever traces them; then to
 * the tracees it attached, the latest first; and then to the same of every
 * other thread of the process, those made after it first and round to those
 * made before it (not under __WNOTHREAD).
 *
 * Here what there is to report is known in two places: to the kernel, the
 * children's ends and what becomes of those that are not traced, and to the
 * registry, the tracees' stops, the ends of those that are not our children
 * and a traced child's group stop (pt_jc_stop). Each is asked for its own
 * first, nothing being taken, and the one the wait comes to before the others
 * is then taken. The registry used to be gone through as it lies, which is no
 * order at all, and the kernel asked only once that had nothing: two tracees
 * in their system calls were each back in the next stop before their tracer,
 * having resumed the other, asked again, and whoever lay behind them was never
 * heard -- a tracer's own child, dead, included.
 *
 * For one task a death goes before a stop, which it has made nothing of, and
 * that before a continue (wait_consider_task). */
static int pt_before(const struct pt_place *a, const struct pt_place *b) {
    if (a->thr != b->thr)
        return a->thr < b->thr;
    if (a->list != b->list)
        return a->list < b->list;
    return a->nth < b->nth;
}

/* Is a child with exit signal `sig` one that a wait with `opts` finds among the
 * children (eligible_child)? __WALL: any; __WCLONE: a clone child; neither: any
 * other. As a tracee it finds one of any kind. */
static int pt_kind_ok(u32 sig, u32 opts) {
    return (opts & PT_WALL) ||
           (sig != PT_SIGCHLD) == ((opts & PT_WCLONE) != 0);
}

/* Does the kernel's wait find `pid`, whose entry `k` is or is not there, among
 * the children, under the kinds the wait names? Dead or alive: nothing is
 * taken. */
static int pt_child_found(s32 pid, const struct pt_kid *k,
                          const struct pt_sel *w) {
    u32 ask = PT_WEXITED | PT_WNOHANG | PT_WNOWAIT;
    if (cng_pt_waitid_kinds())
        return CNG_SYS(__NR_waitid, PT_P_PID, pid, 0,
                       ask | (w->opts & PT_WKINDS), 0, 0) == 0;
    u32 sig = k ? k->sig : PT_SIGCHLD;
    if (!pt_kind_ok(sig, w->opts) ||
        ((w->opts & PT_WNOTHREAD) && k && cng_thread_walk(w->self, k->by)))
        return 0;
    return sig != PT_SIGCHLD ||
           CNG_SYS(__NR_waitid, PT_P_PID, pid, 0, ask, 0, 0) == 0;
}

/* Where the wait comes to `pid`, of entry `k` or none, among the children, if
 * it is one of them. */
static struct pt_place pt_kid_at(const struct pt_kid *k,
                                 const struct pt_sel *w) {
    struct pt_place at = {k ? cng_thread_walk(w->self, k->by) : 0, 0,
                          k ? k->nth : ~0u};
    return at;
}

/* ...and that it is: 0 when the wait does not find it there. */
static int pt_kid_place(s32 pid, const struct pt_sel *w, struct pt_place *at) {
    const struct pt_kid *k = pt_kid_find(pid);
    if (!pt_child_found(pid, k, w))
        return 0;
    *at = pt_kid_at(k, w);
    return 1;
}

/* ...and to link `e` among the tracees. */
static struct pt_place pt_traced_place(const struct pt_link *e,
                                       const struct pt_sel *w) {
    struct pt_place at = {
        cng_thread_walk(w->self,
                        __atomic_load_n(&e->tracer_tid, __ATOMIC_ACQUIRE)),
        1, ~__atomic_load_n(&e->nth, __ATOMIC_ACQUIRE)};
    return at;
}

/* Does the wait ask about tracee `t` of link `e`? __WNOTHREAD: the calling
 * thread's own, its children among them whoever of us traces those. */
static int pt_selects(const struct pt_link *e, s32 t, const struct pt_sel *w) {
    if (w->type == PT_P_PID ? t != w->id
                            : w->type == PT_P_PGID && pt_link_pgid(e) != w->id)
        return 0;
    struct pt_place kid;
    return !(w->opts & PT_WNOTHREAD) ||
           !cng_thread_walk(w->self,
                            __atomic_load_n(&e->tracer_tid, __ATOMIC_ACQUIRE)) ||
           (t == e->tgid && pt_kid_place(t, w, &kid));
}

/* The tracee of link `e` where we are its tracer, else 0. */
static s32 pt_tracee_of_ours(const struct pt_link *e, s32 me) {
    s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
    return t > 0 && __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) == me ? t : 0;
}

/* Do we trace a task the wait asks about, or any (`w` 0)? One that has ended
 * is nothing to wait for where stops alone are asked for. */
static int pt_have_tracee(const struct pt_sel *w) {
    if (!g_tab)
        return 0;
    s32 me = w ? w->me : (s32)sys_getpid();
    for (int i = 0; i < PT_MAX; i++) {
        const struct pt_link *e = &g_tab->links[i];
        s32 t = pt_tracee_of_ours(e, me);
        if (t &&
            (!w || (pt_selects(e, t, w) &&
                    ((w->opts & (PT_WEXITED | PT_WCONTINUED)) ||
                     __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) !=
                         PT_ST_EXITED))))
            return 1;
    }
    return 0;
}

/* What tracee `t` of link `e` has to tell a wait with `opts`: a stop no wait
 * has had, whatever it asks for (wait_task_stopped); or its end, where that is
 * the registry's to report, for one that asks for ends. A listening stop is
 * none to a wait, nor is one its tracee is being killed in. */
enum { PT_TELLS_NOTHING, PT_TELLS_STOP, PT_TELLS_END };
static int pt_tells(const struct pt_link *e, s32 t, u32 opts) {
    u32 st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
    if (st == PT_ST_EXITED)
        return (opts & PT_WEXITED) &&
                       !__atomic_load_n(&e->collected, __ATOMIC_ACQUIRE)
                   ? PT_TELLS_END
                   : PT_TELLS_NOTHING;
    return st == PT_ST_STOPPED &&
                   !__atomic_load_n(&e->reported, __ATOMIC_ACQUIRE) &&
                   !__atomic_load_n(&e->listening, __ATOMIC_ACQUIRE) &&
                   __atomic_load_n(&e->killed, __ATOMIC_ACQUIRE) != t
               ? PT_TELLS_STOP
               : PT_TELLS_NOTHING;
}

/* Is link `e` that of a thread of process `pid`, not its main one, which we
 * trace and whose end no wait has had yet? */
static int pt_thread_left(const struct pt_link *e, s32 pid, s32 me) {
    s32 t = pt_tracee_of_ours(e, me);
    return t && t != pid && e->tgid == pid &&
           !__atomic_load_n(&e->collected, __ATOMIC_ACQUIRE);
}

/* An end published for a tracee that could not (`status` where nobody of its
 * group left one): killed outright, or with its group. */
static void pt_end_found(struct pt_link *e, int status) {
    u32 ge = __atomic_load_n(&e->group_exit, __ATOMIC_ACQUIRE);
    e->exit_status = ge ? (int)(ge & 0xffff) : status;
    e->pgid = pt_link_pgid(e);
    __atomic_store_n(&e->state, PT_ST_EXITED, __ATOMIC_RELEASE);
}

/* Has child `pid`, dead by the kernel's word (its wait status `status`),
 * threads that we trace and whose ends no wait has had? They come first: a
 * kernel has no leader waited for before the last of its group's other threads
 * is gone, and one that is traced goes when its tracer has waited for it
 * (delay_group_leader). They have ended with it, and are found to have here
 * where they could not say so. */
static int pt_threads_due(s32 pid, int status) {
    if (!g_tab || !__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return 0;
    s32 me = (s32)sys_getpid();
    int due = 0;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        if (!pt_thread_left(e, pid, me))
            continue;
        due = 1;
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != PT_ST_EXITED)
            pt_end_found(e, status);
    }
    return due;
}

/* A siginfo's words, as waitid leaves them, and as it is given to a guest. */
enum { PT_SI_SIGNO, PT_SI_ERRNO, PT_SI_CODE, PT_SI_PID = 4, PT_SI_UID,
       PT_SI_STATUS, PT_SI_WORDS = 32 };
#define PT_CLD_EXITED    1
#define PT_CLD_KILLED    2
#define PT_CLD_DUMPED    3
#define PT_CLD_TRAPPED   4
#define PT_CLD_STOPPED   5
#define PT_CLD_CONTINUED 6

static int pt_si_dead(const s32 *si) {
    return si[PT_SI_CODE] >= PT_CLD_EXITED && si[PT_SI_CODE] <= PT_CLD_DUMPED;
}

/* A death's wait status, from its siginfo; and the code that says in one what a
 * wait status does. */
static int pt_si_wstatus(const s32 *si) {
    int st = si[PT_SI_STATUS];
    return si[PT_SI_CODE] == PT_CLD_EXITED
               ? (st & 0xff) << 8
               : (st & 0x7f) | (si[PT_SI_CODE] == PT_CLD_DUMPED ? 0x80 : 0);
}

static int pt_wstatus_code(int st) {
    return st == 0xffff           ? PT_CLD_CONTINUED
           : (st & 0xff) == 0x7f  ? PT_CLD_STOPPED
           : (st & 0x7f) == 0     ? PT_CLD_EXITED
           : (st & 0x80)          ? PT_CLD_DUMPED
                                  : PT_CLD_KILLED;
}

/* A look at one child, or the wait's own at all of them: its siginfo into
 * `si`, whose pid is 0 where nothing is ready. */
static long pt_host_look(long type, long id, u32 opts, s32 *si) {
    memset(si, 0, PT_SI_WORDS * sizeof *si);
    return CNG_SYS(__NR_waitid, type, id, si, opts | PT_WNOHANG | PT_WNOWAIT, 0,
                   0);
}

/* The first child of those this process has made that the kernel has something
 * of to report to the wait, asked for one at a time: past one whose threads'
 * ends are due first, and, before 4.7, for one thread's. */
static s32 pt_kids_first(const struct pt_sel *w, u32 ask, s32 *si) {
    u32 wall = cng_pt_waitid_kinds() ? PT_WALL : 0;
    struct pt_place done = {0, 0, 0}, at = {0, 0, 0};
    for (int any = 0;; any = 1, done = at) {
        struct cng_tab_iter it;
        s32 pid = 0;
        for (const struct pt_kid *k = cng_tab_first(&g_kids, &it); k;
             k = cng_tab_next(&g_kids, &it)) {
            s32 p = __atomic_load_n(&k->pid, __ATOMIC_ACQUIRE);
            if (p <= 0 || !pt_kind_ok(k->sig, w->opts) ||
                (!wall && k->sig != PT_SIGCHLD))
                continue;
            struct pt_place pl = {cng_thread_walk(w->self, k->by), 0, k->nth};
            if (((w->opts & PT_WNOTHREAD) && pl.thr) ||
                (any && !pt_before(&done, &pl)) || (pid && !pt_before(&pl, &at)))
                continue;
            pid = p;
            at = pl;
        }
        if (!pid)
            return 0;
        if (pt_sel_child(w, pid) &&
            pt_host_look(PT_P_PID, pid, ask | wall, si) == 0 &&
            si[PT_SI_PID] &&
            !(pt_si_dead(si) && pt_threads_due(pid, pt_si_wstatus(si))))
            return pid;
    }
}

/* Is there a child the wait asks about at all, of those this process has made?
 * For one that names kinds the kernel's waitid does not take. One that has
 * ended is there only for its end (wait_consider_task). */
static int pt_kids_there(const struct pt_sel *w) {
    struct cng_tab_iter it;
    for (struct pt_kid *k = cng_tab_first(&g_kids, &it); k;
         k = cng_tab_next(&g_kids, &it)) {
        s32 p = __atomic_load_n(&k->pid, __ATOMIC_ACQUIRE);
        if (p > 0 && pt_kind_ok(k->sig, w->opts) &&
            !((w->opts & PT_WNOTHREAD) && cng_thread_walk(w->self, k->by)) &&
            pt_sel_child(w, p) && !pt_kid_gone(k, p) &&
            ((w->opts & PT_WEXITED) || !pt_task_dead(p, 0)))
            return 1;
    }
    return 0;
}

/* Before 4.7 no look finds a clone child: wait4 alone does, which takes what it
 * finds, an end among it, and so is not asked for a wait that is to take
 * nothing (WNOWAIT), or no end. May child `p`, of entry `k`, have something for
 * such a one all the same? An end is seen, but not how it came; and of a stop
 * or a continue it is not known whether it has been told already. */
static int pt_kid_unseen(const struct pt_kid *k, s32 p, u32 opts) {
    char st = pt_task_stat(p, 0);
    int dead = !st || st == 'Z' || st == 'X' || st == 'x';
    return ((dead && (opts & PT_WEXITED)) ||
            (st == 'T' && (opts & PT_WSTOPPED)) ||
            (!dead && (opts & PT_WCONTINUED))) &&
           !pt_kid_gone(k, p);
}

/* The first child the kernel has something of to report to the wait, and that
 * into `si`; 0 for none, with what the kernel's wait fails with in `*err`. */
static s32 pt_host_first(const struct pt_sel *w, s32 *si, long *err) {
    u32 ask = w->opts & (PT_WSTOPPED | PT_WCONTINUED | PT_WEXITED);
    if ((w->opts & PT_WKINDS) && !cng_pt_waitid_kinds()) {
        /* Asked without them, it finds the ordinary children, whoever's: the
         * others are pt_passed_ready's to find. */
        *err = pt_host_look(w->htype, w->hid, ask, si);
        s32 pid = si[PT_SI_PID];
        if (*err && *err != -ECHILD)
            return 0; /* no such id, or none a wait takes */
        if (!pt_kind_ok(PT_SIGCHLD, w->opts)) {
            pid = 0;
            *err = -ECHILD;
        }
        const struct pt_kid *k = pid ? pt_kid_find(pid) : 0;
        if (pid &&
            !((w->opts & PT_WNOTHREAD) && k && cng_thread_walk(w->self, k->by)) &&
            !(pt_si_dead(si) && pt_threads_due(pid, pt_si_wstatus(si))))
            return pid;
        if (*err == -ECHILD || (w->opts & PT_WNOTHREAD))
            *err = pt_kids_there(w) ? 0 : -ECHILD;
        return pid ? pt_kids_first(w, ask, si) : 0;
    }
    *err = pt_host_look(w->htype, w->hid, w->opts, si);
    s32 pid = si[PT_SI_PID];
    if (*err < 0 || !pid ||
        !(pt_si_dead(si) && pt_threads_due(pid, pt_si_wstatus(si))))
        return *err < 0 ? 0 : pid;
    return pt_kids_first(w, ask, si);
}

/* Whose turn it is: the kernel's to report of child `pid`, a tracee's (`e` its
 * link), or a traced child's of another's, for its group stop. */
struct pt_turn {
    enum { PT_NOBODY, PT_HOST, PT_JC, PT_TRACEE } who;
    s32 pid;
    struct pt_link *e;
    int dead;
    int unsure; /* PT_HOST: asked for, it may have nothing */
    struct pt_place at;
};

/* The first of the children that the kernel's look at all of them passes by, not
 * asked for by the options the wait has -- a clone child, for one that names no
 * kind, or another thread's, for one with __WNOTHREAD -- but found among the
 * tracees, whichever they are, which the kernel does not know it is one of: its
 * stops are the registry's, its end the kernel's to report, once asked for it by
 * name. And before 4.7, any clone child: wait4 is asked when its turn comes, or
 * it cannot be asked (pt_kid_unseen), and 1 is returned for one that may have
 * something. */
static int pt_passed_ready(const struct pt_sel *w, struct pt_turn *t) {
    s32 si[PT_SI_WORDS];
    int kinds = cng_pt_waitid_kinds(), unseen = 0;
    int ends = (w->opts & PT_WEXITED) != 0;
    struct cng_tab_iter it;
    t->who = PT_NOBODY;
    if (kinds && !ends)
        return 0;
    for (const struct pt_kid *k = cng_tab_first(&g_kids, &it); k;
         k = cng_tab_next(&g_kids, &it)) {
        s32 p = __atomic_load_n(&k->pid, __ATOMIC_ACQUIRE);
        /* The usual child, whose every wait finds it. */
        if (p <= 0 || (k->sig == PT_SIGCHLD &&
                       !(w->opts & (PT_WNOTHREAD | PT_WCLONE))))
            continue;
        struct pt_place at = {cng_thread_walk(w->self, k->by), 0, k->nth};
        int look = kinds || k->sig == PT_SIGCHLD;
        if (look && !ends)
            continue;
        if (pt_kind_ok(k->sig, w->opts) &&
            !((w->opts & PT_WNOTHREAD) && at.thr)) {
            if (look)
                continue;
        } else {
            const struct pt_link *e = pt_find(p);
            if (!e || pt_tracee_of_ours(e, w->me) != p)
                continue;
            at = pt_traced_place(e, w);
            if ((w->opts & PT_WNOTHREAD) && at.thr)
                continue;
        }
        if (!pt_sel_child(w, p))
            continue;
        if (!look && (!ends || (w->opts & PT_WNOWAIT))) {
            unseen = unseen || pt_kid_unseen(k, p, w->opts);
            continue;
        }
        if ((t->who != PT_NOBODY && !pt_before(&at, &t->at)) ||
            (!look && w->tried && !pt_before(&w->tried_at, &at)))
            continue;
        if (look && (pt_host_look(PT_P_PID, p,
                                  PT_WEXITED | (kinds ? PT_WALL : 0), si) != 0 ||
                     !si[PT_SI_PID] || pt_threads_due(p, pt_si_wstatus(si))))
            continue;
        t->who = PT_HOST;
        t->pid = p;
        t->dead = 1;
        t->unsure = !look;
        t->at = at;
    }
    return unseen;
}

/* A job-control report of a traced child's (pt_jc_stop, pt_route_cont), for its
 * real parent: its group stopped, for a wait with WUNTRACED (WSTOPPED), or
 * continued, for one with WCONTINUED, which the kernel's own wait cannot see,
 * the child never having stopped in the kernel. The first the wait comes to. */
static int pt_jc_ready(const struct pt_sel *w, struct pt_turn *t) {
    t->who = PT_NOBODY;
    if (!(w->opts & (PT_WSTOPPED | PT_WCONTINUED)))
        return 0;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        u32 jc = __atomic_load_n(&e->jc_state, __ATOMIC_ACQUIRE);
        if (!jc || e->jc_parent != w->me ||
            !(w->opts & (jc == PT_JC_STOPPED ? PT_WSTOPPED : PT_WCONTINUED)))
            continue;
        s32 c = e->tgid;
        struct pt_place at;
        if (!pt_sel_child(w, c) || !pt_kid_place(c, w, &at) ||
            (t->who != PT_NOBODY && !pt_before(&at, &t->at)))
            continue;
        t->who = PT_JC;
        t->pid = c;
        t->e = e;
        t->at = at;
    }
    return t->who != PT_NOBODY;
}

/* The first tracee the wait comes to with something to tell it. Its place is
 * left out where it is the only one and there is nobody else (`alone`). Each is
 * taken for a child of ours at first, which would put it before the place it
 * has as a tracee, and the kernel is asked of the one that is first so: there
 * may be many. */
static int pt_tracee_ready(const struct pt_sel *w, int alone,
                           struct pt_turn *t) {
    u8 cand[PT_MAX], child[PT_MAX];
    int n = 0;
    t->who = PT_NOBODY;
    for (int i = 0; i < PT_MAX; i++) {
        const struct pt_link *e = &g_tab->links[i];
        s32 p = pt_tracee_of_ours(e, w->me);
        int tells = p ? pt_tells(e, p, w->opts) : PT_TELLS_NOTHING;
        if (tells == PT_TELLS_NOTHING || !pt_selects(e, p, w))
            continue;
        /* A leader ends after the last of its group's other threads (see
         * pt_threads_due). */
        if (tells == PT_TELLS_END && p == e->tgid) {
            int k = 0;
            while (k < PT_MAX && !pt_thread_left(&g_tab->links[k], p, w->me))
                k++;
            if (k < PT_MAX)
                continue;
        }
        child[n] = p == e->tgid;
        cand[n++] = (u8)i;
    }
    for (;;) {
        int first = -1;
        t->who = PT_NOBODY;
        for (int i = 0; i < n; i++) {
            struct pt_link *e = &g_tab->links[cand[i]];
            s32 p = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
            struct pt_place at = {0, 0, 0}, kid;
            if (n > 1 || !alone) {
                at = pt_traced_place(e, w);
                if (child[i] && p > 0) {
                    kid = pt_kid_at(pt_kid_find(p), w);
                    if (pt_before(&kid, &at))
                        at = kid;
                }
            }
            if (t->who != PT_NOBODY && !pt_before(&at, &t->at))
                continue;
            first = i;
            t->who = PT_TRACEE;
            t->pid = p;
            t->e = e;
            t->at = at;
        }
        if (first < 0 || t->at.list || (n == 1 && alone) ||
            pt_child_found(t->pid, pt_kid_find(t->pid), w))
            return t->who != PT_NOBODY;
        child[first] = 0;
    }
}

/* Whose turn it is, of all of them. Returns what the kernel's wait fails with,
 * which with a tracee to wait for is no failure of this one's. With nobody's
 * but maybe that of one it cannot be told of, it is refused as that kernel
 * refuses the options (EINVAL), rather than answered wrong or left to wait for
 * good. */
static long pt_wait_turn(const struct pt_sel *w, struct pt_turn *t) {
    struct pt_turn o;
    long err;
    s32 si[PT_SI_WORDS];
    memset(t, 0, sizeof *t);
    memset(&o, 0, sizeof o);
    /* The kernel before the registry: a leader it has dead says that the
     * threads of its we trace are, which have their turn then. */
    s32 h = pt_host_first(w, si, &err);
    if (err && err != -ECHILD)
        return err;
    int unseen = pt_passed_ready(w, t);
    if (g_tab && __atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE)) {
        if (pt_jc_ready(w, &o) &&
            (t->who == PT_NOBODY || pt_before(&o.at, &t->at)))
            *t = o;
        memset(&o, 0, sizeof o);
        if (pt_tracee_ready(w, !h && t->who == PT_NOBODY, &o) &&
            (t->who == PT_NOBODY || pt_before(&o.at, &t->at) ||
             (o.pid == t->pid && !t->dead)))
            *t = o;
    }
    if (!h)
        return unseen && t->who == PT_NOBODY ? -EINVAL : err;
    memset(&o, 0, sizeof o);
    o.who = PT_HOST;
    o.pid = h;
    o.dead = pt_si_dead(si);
    if (t->who != PT_NOBODY && !pt_kid_place(h, w, &o.at))
        o.at.nth = ~0u; /* reaped meanwhile: the take will tell */
    if (t->who == PT_NOBODY || pt_before(&o.at, &t->at) ||
        (h == t->pid && o.dead))
        *t = o;
    return err;
}

/* What tracee or child `t` has to report, given to the wait, or only shown it
 * (`keep`, WNOWAIT): the wait status, and waitid's code. 0 when another wait
 * had it first. */
static int pt_take(const struct pt_turn *t, u32 opts, int *status, int *code) {
    struct pt_link *e = t->e;
    int keep = (opts & PT_WNOWAIT) != 0;
    if (t->who == PT_JC) {
        u32 jc = __atomic_load_n(&e->jc_state, __ATOMIC_ACQUIRE);
        if (!jc || e->tgid != t->pid ||
            !(opts & (jc == PT_JC_STOPPED ? PT_WSTOPPED : PT_WCONTINUED)) ||
            (!keep && !__atomic_compare_exchange_n(&e->jc_state, &jc, 0, 0,
                                                   __ATOMIC_ACQ_REL,
                                                   __ATOMIC_RELAXED)))
            return 0;
        *status = jc == PT_JC_STOPPED ? ((int)e->jc_sig << 8) | 0x7f : 0xffff;
        *code = pt_wstatus_code(*status);
        return 1;
    }
    if (__atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE) != t->pid)
        return 0;
    int tells = pt_tells(e, t->pid, opts);
    if (tells == PT_TELLS_NOTHING)
        return 0;
    u32 none = 0;
    if (tells == PT_TELLS_END) {
        int st = e->exit_status;
        if (!keep && !__atomic_compare_exchange_n(&e->collected, &none, 1, 0,
                                                  __ATOMIC_ACQ_REL,
                                                  __ATOMIC_RELAXED))
            return 0;
        *status = st;
        *code = pt_wstatus_code(st);
        if (!keep)
            pt_free(e);
        return 1;
    }
    int sig = (int)e->stop_sig;
    if (e->event) {
        /* A group-stop reports its own stop signal with EVENT_STOP in the
         * high bits; every other event reports SIGTRAP. */
        if (e->event == CNG_PTRACE_EVENT_STOP && sig != 5)
            *status = (CNG_PTRACE_EVENT_STOP << 16) | ((sig & 0xff) << 8) | 0x7f;
        else
            *status = (((int)e->event << 8) | 5 /*SIGTRAP*/) << 8 | 0x7f;
    } else {
        if (e->syscall_stop && (__atomic_load_n(&e->options, __ATOMIC_ACQUIRE) &
                                CNG_PTRACE_O_TRACESYSGOOD))
            sig |= 0x80;
        *status = (sig << 8) | 0x7f;
    }
    *code = PT_CLD_TRAPPED;
    /* One wait has it, and a stop only shown is there for the next, as the
     * kernel leaves a child's state in place for that flag (measured: a
     * WNOWAIT'd ptrace stop is handed over by the next WNOHANG wait, and only
     * then consumed). */
    return keep || __atomic_compare_exchange_n(&e->reported, &none, 1, 0,
                                               __ATOMIC_ACQ_REL,
                                               __ATOMIC_RELAXED);
}

/* A job-control report there is for this process, of whichever child. */
static int pt_have_jc(void) {
    if (!g_tab)
        return 0;
    s32 me = (s32)sys_getpid();
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        if (__atomic_load_n(&e->jc_state, __ATOMIC_ACQUIRE) && e->jc_parent == me)
            return 1;
    }
    return 0;
}

/* A tracee that vanished without publishing an exit was killed by an
 * uncatchable SIGKILL (every catchable death is mediated), or died with its
 * process, at another thread's exit_group. Publish the exit it could not, a
 * synthetic WIFSIGNALED(SIGKILL), so that a tracer waiting for it does not hang
 * forever. A stop it died in, collected or not, is no more: so it is with one
 * killed from outside, which nobody has marked (cng_pt_killed). 1 when there
 * is an exit for a wait to find that was not there before. */
static int pt_mark_dead(s32 me) {
    if (!g_tab)
        return 0;
    int found = 0;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = pt_tracee_of_ours(e, me);
        if (!t || __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_EXITED)
            continue;
        s32 par = 0;
        if (!pt_task_dead(t, &par))
            continue;
        /* "Dead" here includes a zombie, and a zombie child of ours is not ours
         * to invent a death for: the kernel's wait reports the real one, this
         * turn or the next. Under qemu-user that takes a few
         * more turns — /proc says Z long before its wait4 will hand the child
         * over, in 89% of zombie sightings (measured; a real kernel never
         * disagrees with itself that way) — and inventing one in the gap
         * reported an ordinary exit(12) to the tracer as killed by SIGKILL.
         * What this exists for is a tracee that is NOT our child: PTRACE_ATTACH'd
         * or auto-attached through a fork, whose death nothing else tells us
         * about. A task with no /proc entry left has no parent to read, and was
         * taken to be no child of ours, since the host wait would have freed
         * the link of one already — but /proc hides more than the reaped (see
         * pt_task_dead): on Android 8's 3.18 every child of ours that left as
         * a tracee was reported killed by SIGKILL, the window between its mm
         * going and wait4 finding a zombie being the one this runs in. Where
         * there is no parent to read, the kernel's own wait is asked -- and,
         * of a clone child, which it does not name before 4.7, our table. */
        const struct pt_kid *k;
        if (t == e->tgid &&
            (par == me ||
             (par == 0 && (pt_our_child(t) ||
                           ((k = pt_kid_find(t)) != 0 && !pt_kid_gone(k, t))))))
            continue;
        /* It may also have published an exit of its own while /proc was being
         * read — every check above is on state sampled before that. It is dead
         * by now and publishes nothing more, so what the link says now is
         * what it says: a real status, for the next look, or none. Killed with
         * its group, by a sibling's exit_group or fatal signal, it has the
         * group's status, as do_group_exit gives every thread of it: SIGKILL
         * only where nobody left one. */
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != PT_ST_EXITED)
            pt_end_found(e, 9 /* WIFSIGNALED(SIGKILL) */);
        found = 1;
    }
    return found;
}

void cng_pt_killed(long pid) {
    if (!g_tab || pid <= 1 ||
        !__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return;
    const struct pt_link *of = pt_find((s32)pid);
    s32 tgid = of ? of->tgid : (s32)pid;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t > 0 && e->tgid == tgid)
            __atomic_store_n(&e->killed, t, __ATOMIC_RELEASE);
    }
}

void cng_pt_note_reaped(long pid) {
    struct pt_link *e = pt_find((s32)pid);
    if (e && __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) == (s32)sys_getpid())
        pt_free(e);
    struct pt_kid *k = pt_kid_find((s32)pid);
    if (k)
        __atomic_store_n(&k->pid, 0, __ATOMIC_RELEASE);
}

/* Is a signal pending that the guest would have taken delivery of? Our handler
 * runs with everything but SIGSYS masked, so a signal that arrives while we
 * poll here cannot interrupt the poll by itself — but the guest's wait4 must
 * still be cut short by it (CNG_ESIGCUT: the kernel's do_wait answers
 * ERESTARTSYS, which only a handler without SA_RESTART turns into EINTR; it
 * used to be EINTR every time), or a tracer becomes unkillable while waiting. The
 * guest's own mask is the one the signal frame will restore, and a signal the
 * guest would not have been interrupted by — one it ignores, or SIGCHLD and its
 * kind still at the default — is no interruption: a tracee's own stop raises
 * SIGCHLD at its tracer (pt_wake_tracer), which sits pending here for as long
 * as the tracer is inside the handler, and a real waitid is not cut short by it;
 * nor by the kick (measured: the first wait after a PTRACE_SYSCALL answered
 * EINTR on one run in seven). */
static int pt_signal_pending(const struct cng_ucontext *uc) {
    return cng_sig_deliverable_in(uc);
}
/* Every request of this tracer's that has not been taken, sent again by SIGSYS
 * where its task holds the kick blocked now: one sent while the task had the
 * kick open can find it blocked by the time it arrives, and a SIGSYS sent
 * while the task's own trap was pending was absorbed by that trap's. Asked
 * once per slice of a wait, and of the status file only for a request still
 * outstanding. */
static void pt_rekick_blocked(s32 me) {
    if (!g_tab || !pt_sigsys_kickable())
        return;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) != me)
            continue;
        /* An attach claimed already is being adopted: no kick for it. */
        if (__atomic_load_n(&e->attach_pending, __ATOMIC_ACQUIRE) != 1 &&
            !__atomic_load_n(&e->interrupt_pending, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&e->stopsig_pending, __ATOMIC_ACQUIRE))
            continue;
        if (pt_kick_blocked(e->tgid, t))
            pt_sigsys_request(e, e->tgid, t);
    }
}

/* A ptrace kick is not a signal of the guest's, and must not end its wait the
 * way one does. But masked in the handler, it could not land while the wait
 * lasted, and a tracer attaching to this task (or interrupting it) would hang
 * for as long as that: so the wait is made again from its svc instead
 * (CNG_ERESTART), which is where the kernel shows a wait it is going to
 * restart, and the kick lands there on the way. */
static int pt_kick_waiting(const struct cng_ucontext *uc) {
    return cng_sig_kick_pending(uc);
}

/* ---- a wait, and who makes it ----
 *
 * Every wait4 and waitid is trapped, since any process can be a tracer by what
 * its child does (PTRACE_TRACEME), and the first it then hears of it is its
 * next wait. Nearly none is owed an emulated stop, and those are the kernel's:
 * one that only looks is made where it is, in the handler, and one that can
 * block is made from the guest's own context (sigsys.c, the bounce), on the
 * guest's own mask and stack, where a signal of the guest's ends or restarts
 * it by the kernel's rules. A process that traces, or whose traced child has a
 * job-control report for it, asks the registry (cng_pt_wait4), and so does a
 * tracee, whose stops a wait polled in the handler knows how to end for.
 *
 * A wait the kernel makes cannot see a stop of ours, so its thread puts itself
 * down here for as long as it lasts, and whoever makes its process a tracer,
 * or has something to report to it, tells just those threads to look again
 * (pt_kick_waiters): the kick's handler puts the frame back to the guest's
 * svc, and the wait traps anew. The entry is made before the registry is
 * asked, and the registry written before the entries are read, so one side
 * always sees the other; a kick that comes before the kernel's wait has begun
 * finds the thread on its way to it and does the same.
 *
 * It used to be the whole process that was kicked, at every stop of a tracee,
 * whatever its threads were in: a handler that runs is one the kernel answers
 * a sleep, a poll, an epoll_wait or a sigtimedwait with EINTR for, and a
 * parent that slept while its child asked to be traced woke up at once.
 *
 * Waits nest, one made by a guest's handler that ran on top of another: the
 * entry holds the innermost one's record, and that the one before. A wait a
 * handler left by siglongjmp never comes back to take itself off, so one that
 * starts drops those recorded at or below where it stands, on the same stack:
 * nothing live is there. */

/* May a wait be left to the kernel? Only while it cannot be owed an emulated
 * stop: this process has never been a tracer, nothing in the registry names it
 * as one, and no traced child of its has a job-control report for it. Without
 * a registry there are no emulated stops at all. */
static int pt_wait_untraced(void) {
    if (!g_tab)
        return 1;
    if (__atomic_load_n(&g_pt_tracer, __ATOMIC_SEQ_CST))
        return 0;
    if (!__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return 1;
    return !pt_have_tracee(0) && !pt_have_jc();
}

static u32 pt_waiters_hi(void) {
    u32 hi = __atomic_load_n(&g_tab->waiters_hi, __ATOMIC_ACQUIRE);
    return hi < PT_WAITERS ? hi : PT_WAITERS;
}

static struct pt_waiter *pt_waiter_find(s32 tid) {
    u32 hi = pt_waiters_hi();
    for (u32 i = 0; i < hi; i++)
        if (__atomic_load_n(&g_tab->waiters[i].tid, __ATOMIC_ACQUIRE) == tid)
            return &g_tab->waiters[i];
    return 0;
}

/* A free entry, reserved. One whose thread died in its wait is free too: they
 * are looked for before the table grows past a size that no longer fits a
 * glance. */
static struct pt_waiter *pt_waiter_dead(void) {
    u32 hi = pt_waiters_hi();
    for (u32 i = 0; i < hi; i++) {
        struct pt_waiter *w = &g_tab->waiters[i];
        s32 t = __atomic_load_n(&w->tid, __ATOMIC_ACQUIRE);
        if (t > 0 && CNG_SYS(__NR_tgkill, w->tgid, t, 0, 0, 0, 0) == -ESRCH &&
            __atomic_compare_exchange_n(&w->tid, &t, -1, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
            return w;
    }
    return 0;
}

static struct pt_waiter *pt_waiter_claim(void) {
    struct pt_waiter *w;
    for (u32 i = 0; i < PT_WAITERS; i++) {
        u32 hi = pt_waiters_hi();
        if (i >= hi && hi >= 64 && (w = pt_waiter_dead()))
            return w;
        w = &g_tab->waiters[i];
        s32 none = 0;
        if (!__atomic_compare_exchange_n(&w->tid, &none, -1, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        while (hi <= i && !__atomic_compare_exchange_n(
                              &g_tab->waiters_hi, &hi, i + 1, 0,
                              __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            ;
        return w;
    }
    return pt_waiter_dead();
}

/* This thread's wait, whose record goes at `rec`, put down; the one it is made
 * inside of to `prev`. 0 when there is no entry to be had. */
static int pt_wait_join(const struct cng_ucontext *uc, unsigned long rec,
                        unsigned long *prev) {
    s32 tid = (s32)sys_gettid();
    struct pt_waiter *w = pt_waiter_find(tid);
    u64 top = 0;
    *prev = 0;
    if (w) {
        /* (An entry of a thread that had this tid before is no wait of ours.) */
        top = w->tgid == (s32)sys_getpid() ? w->rec : 0;
        if (!cng_on_altstack(&uc->uc_stack, uc->uc_mcontext.sp))
            for (int i = 0; top && top <= rec; i++)
                top = i < 64 ? cng_bounce_outer((unsigned long)top) : 0;
        __atomic_store_n(&w->tid, -1, __ATOMIC_RELEASE);
    } else if (!(w = pt_waiter_claim())) {
        return 0;
    }
    w->tgid = (s32)sys_getpid();
    w->sigsys = !cng_g_kick_live ||
                ((uc->uc_sigmask.sig[0] >> (cng_g_kicksig - 1)) & 1);
    w->rec = rec;
    *prev = (unsigned long)top;
    __atomic_store_n(&w->tid, tid, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return 1;
}

void cng_pt_wait_left(unsigned long prev) {
    struct pt_waiter *w = g_tab ? pt_waiter_find((s32)sys_gettid()) : 0;
    if (!w)
        return;
    if (prev)
        w->rec = prev;
    else
        __atomic_store_n(&w->tid, 0, __ATOMIC_RELEASE);
}

/* No thread of this process is in a wait any more: an exec, whose program
 * starts with none, or the process's end. */
void cng_pt_waits_over(void) {
    __atomic_store_n(&g_polls_open, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_polls_shut, 0, __ATOMIC_SEQ_CST);
    if (!g_tab)
        return;
    s32 me = (s32)sys_getpid();
    u32 hi = pt_waiters_hi();
    for (u32 i = 0; i < hi; i++) {
        struct pt_waiter *w = &g_tab->waiters[i];
        s32 t = __atomic_load_n(&w->tid, __ATOMIC_ACQUIRE);
        if (t > 0 && w->tgid == me)
            __atomic_compare_exchange_n(&w->tid, &t, 0, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED);
    }
}

/* Every thread of process `tgid` in a wait the kernel makes looks at the
 * registry again. Not the calling one, which is not asleep in it. */
static void pt_kick_waiters(s32 tgid) {
    if (!g_tab || tgid <= 0)
        return;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    s32 self = (s32)sys_gettid();
    u32 hi = pt_waiters_hi();
    for (u32 i = 0; i < hi; i++) {
        struct pt_waiter *w = &g_tab->waiters[i];
        s32 t = __atomic_load_n(&w->tid, __ATOMIC_SEQ_CST);
        if (t <= 0 || t == self || w->tgid != tgid)
            continue;
        if (w->sigsys)
            pt_sigsys_kick(tgid, t);
        else if (cng_pt_kick(tgid, t, CNG_PT_KICK_WAKE) == -ESRCH)
            __atomic_compare_exchange_n(&w->tid, &t, 0, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED); /* died in it */
    }
}

/* A child the kernel's wait has reaped may have been traced, by a
 * PTRACE_TRACEME this process never heard of: its link goes with it, as it
 * does in the registry's own wait. One it was told a stop or a continue of is
 * a child still. */
void cng_pt_wait_done(long nr, long r) {
    if (nr == __NR_wait4 && r > 0 && g_tab &&
        __atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE) &&
        !pt_our_child((s32)r))
        cng_pt_note_reaped(r);
}

int cng_pt_wait_route(struct cng_ucontext *uc, long nr, unsigned long rec,
                      unsigned long *prev, long *res) {
    const unsigned long long *r = uc->uc_mcontext.regs;
    long options = (long)(nr == __NR_wait4 ? r[2] : r[3]);
    *prev = 0;
    if (cng_pt_active())
        return CNG_PT_WAIT_ASK;
    /* What an older kernel's waitid refuses, and the one the guest is told of
     * takes: whose children it is for by __WALL and its like (4.7), and its
     * own process group by 0 (5.4). Answered as a tracer's is. */
    int ours = nr == __NR_waitid &&
               (((options & PT_WKINDS) && !cng_pt_waitid_kinds()) ||
                ((s32)r[0] == PT_P_PGID && !(s32)r[1] &&
                 !cng_pt_waitid_own_group()));
    if (!ours && pt_wait_untraced()) {
        if (options & PT_WNOHANG) {
            *res = CNG_SYS(nr, r[0], r[1], r[2], r[3], r[4], 0);
            cng_pt_wait_done(nr, *res);
            return CNG_PT_WAIT_DONE;
        }
        if (!g_tab)
            return CNG_PT_WAIT_BLOCK;
        if (pt_wait_join(uc, rec, prev)) {
            if (pt_wait_untraced())
                return CNG_PT_WAIT_BLOCK;
            cng_pt_wait_left(*prev);
        }
    }
    if (g_tab && pt_have_tracee(0))
        cng_pt_arm_tracer();
    cng_pt_wait_polls(uc);
    return CNG_PT_WAIT_ASK;
}

/* The registry's wait polls in this handler, and ends for a signal the guest
 * would take, which it tells by the frame. */
void cng_pt_wait_polls(struct cng_ucontext *uc) {
    if (pt_self_get(1))
        g_pt_local = 1;
    cng_pt_set_frame(cng_pt_uregs(uc), uc);
}

/* ---- the registry's wait, and the signals it holds up ---- */

/* A wait polled in the handler has every signal blocked -- and a process whose
 * first thread blocks a signal is sent it even if it ignores it: it goes to
 * another thread of it then, and ends what that one is in, an epoll_wait or a
 * sigtimedwait, with EINTR. So a child's SIGCHLD did, in a tracer that waits in
 * one thread and works in others, where the kernel drops the signal as it is
 * sent. The four signals that are ignored by default are let in for the length
 * of the wait, and of a request that lets a tracee run, where nothing would run
 * for them, the guest's mask permitting.
 *
 * Nothing must run for them for as long as they are, this being the middle of
 * a handler: whoever gives one of them a handler keeps the waits shut
 * meanwhile, and sees those that are open shut first (cng_pt_polls_shut). */
#define PT_IDLE_SIGS                                                           \
    (1UL << (17 - 1) /*CHLD*/ | 1UL << (18 - 1) /*CONT*/ |                     \
     1UL << (23 - 1) /*URG*/ | 1UL << (28 - 1) /*WINCH*/)

static void pt_poll_shut(unsigned long in) {
    CNG_SYS(__NR_rt_sigprocmask, 0 /*SIG_BLOCK*/, &in, 0, 8, 0, 0);
    __atomic_sub_fetch(&g_polls_open, 1, __ATOMIC_SEQ_CST);
}

/* The set let in, which pt_poll_shut takes back; 0 for none. */
static unsigned long pt_poll_open(const struct cng_ucontext *uc) {
    unsigned long in = uc ? PT_IDLE_SIGS & ~uc->uc_sigmask.sig[0] : 0;
    if (!in || cng_thread_count() < 2) /* alone, it has none to disturb */
        return 0;
    __atomic_add_fetch(&g_polls_open, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&g_polls_shut, __ATOMIC_SEQ_CST))
        in = 0;
    for (int s = 17; in && s <= 28; s++) {
        unsigned long act[4];
        if (((in >> (s - 1)) & 1) &&
            (CNG_SYS(__NR_rt_sigaction, s, 0, act, 8, 0, 0) < 0 || act[0] > 1))
            in &= ~(1UL << (s - 1));
    }
    if (!in) {
        __atomic_sub_fetch(&g_polls_open, 1, __ATOMIC_SEQ_CST);
        return 0;
    }
    CNG_SYS(__NR_rt_sigprocmask, 1 /*SIG_UNBLOCK*/, &in, 0, 8, 0, 0);
    return in;
}

void cng_pt_polls_shut(void) {
    __atomic_add_fetch(&g_polls_shut, 1, __ATOMIC_SEQ_CST);
    /* (A thread killed in its sleep, by an exec, is not waited for forever:
     * that exec starts the count over, cng_pt_waits_over.) */
    for (int i = 0; i < 1000 && g_tab &&
                    __atomic_load_n(&g_polls_open, __ATOMIC_SEQ_CST);
         i++) {
        struct pt_timespec ts = {0, 50000};
        pt_bump_gen();
        CNG_SYS(__NR_nanosleep, &ts, 0, 0, 0, 0, 0);
    }
}

void cng_pt_polls_open(void) {
    __atomic_sub_fetch(&g_polls_shut, 1, __ATOMIC_SEQ_CST);
}

/* A wait's next turn (pt_wait_turn), slept for as it asks to: 1 with `t` filled
 * in, for the caller to take -- where another thread's wait had it first, this
 * is asked again --, 0 for one that only looks (WNOHANG) and found nothing, or
 * what the wait fails with. */
static long pt_wait_next(struct pt_sel *w, struct pt_turn *t,
                         const struct cng_ucontext *uc) {
    long since = 0;
    for (;;) {
        if (w->in && __atomic_load_n(&g_polls_shut, __ATOMIC_SEQ_CST)) {
            pt_poll_shut(w->in);
            w->in = 0;
        }
        if (!w->in)
            w->in = pt_poll_open(uc);
        u32 gen = g_tab ? __atomic_load_n(&g_tab->global_gen, __ATOMIC_ACQUIRE) : 0;
        long err = pt_wait_turn(w, t);
        if (t->who != PT_NOBODY)
            return 1;
        w->tried = 0;
        /* ECHILD is not terminal while we trace something: a tracee attached to
         * with PTRACE_ATTACH is not our child, so its stops arrive through the
         * registry and never through the host wait. */
        if (err && !(err == -ECHILD && pt_have_tracee(w)))
            return err;
        if (pt_mark_dead(w->me))
            continue;
        if (w->opts & PT_WNOHANG)
            return 0; /* a tracee that is no child of ours included: no ECHILD */
        if (pt_signal_pending(uc))
            return -CNG_ESIGCUT;
        if (pt_kick_waiting(uc))
            return -CNG_ERESTART;
        /* One that is taking its request holds everything blocked as well: it
         * is given the time to. */
        struct cng_timespec now = {0, 0};
        sys_clock_gettime(1 /*CLOCK_MONOTONIC*/, &now);
        long ms = now.tv_sec * 1000 + now.tv_nsec / 1000000;
        if (!since)
            since = ms;
        if (ms - since >= 20) {
            since = ms;
            pt_rekick_blocked(w->me);
        }
        if (g_tab) {
            fx_wait(&g_tab->global_gen, gen, PT_WPOLL_MS);
        } else {
            struct pt_timespec ts = {0, PT_WPOLL_MS * 1000000L};
            CNG_SYS(__NR_nanosleep, &ts, 0, 0, 0, 0, 0);
        }
    }
}

/* The child whose turn it is, by wait4, of whatever kind and whoever's: the
 * look found it for this wait. 0 when another wait had it first, or it had
 * nothing (`unsure`), which is gone on from. */
static long pt_host_wait4(struct pt_sel *w, const struct pt_turn *t, int *status,
                          u64 rusage) {
    long r = CNG_SYS(__NR_wait4, t->pid, status,
                     (w->opts & (PT_WSTOPPED | PT_WCONTINUED)) | PT_WNOHANG |
                         PT_WALL,
                     rusage, 0, 0);
    if (r == -ECHILD || r == 0) {
        if (r)
            cng_pt_note_reaped(t->pid);
        w->tried = t->unsure;
        w->tried_at = t->at;
        return 0;
    }
    /* A bad `rusage` is told of once the child is reaped. */
    if ((*status & 0xff) != 0x7f && *status != 0xffff)
        cng_pt_note_reaped(t->pid);
    return r;
}

static long pt_wait4(struct pt_sel *w, long pid, u64 status, long options,
                     u64 rusage, const struct cng_ucontext *uc) {
    s32 p = (s32)pid;
    if ((u32)options & ~(PT_WNOHANG | PT_WSTOPPED | PT_WCONTINUED | PT_WKINDS))
        return -EINVAL;
    if (p == -0x7fffffff - 1)
        return -ESRCH; /* there is no such group (kernel_wait4) */
    w->opts = (u32)options | PT_WEXITED;
    w->type = p > 0 ? PT_P_PID : p == -1 ? PT_P_ALL : PT_P_PGID;
    w->id = p > 0 ? p : p ? -p : (s32)CNG_SYS(__NR_getpgid, 0, 0, 0, 0, 0, 0);
    w->htype = w->type;
    w->hid = w->id;
    for (;;) {
        struct pt_turn t;
        int st = 0, code;
        long r = pt_wait_next(w, &t, uc);
        if (r <= 0)
            return r;
        r = t.who == PT_HOST                 ? pt_host_wait4(w, &t, &st, rusage)
            : pt_take(&t, w->opts, &st, &code) ? t.pid
                                             : 0;
        if (!r)
            continue;
        if (status && cng_user_copyout((void *)status, &st, sizeof st) < 0)
            return -EFAULT;
        return r;
    }
}

/* A wait of the registry's, polled: what it waits for, and the signals it let
 * in meanwhile taken back. */
static void pt_sel_init(struct pt_sel *w) {
    memset(w, 0, sizeof *w);
    w->me = (s32)sys_getpid();
    w->self = (s32)sys_gettid();
}

static long pt_sel_done(struct pt_sel *w, long r) {
    if (w->in)
        pt_poll_shut(w->in);
    return r;
}

long cng_pt_wait4(long pid, u64 status, long options, u64 rusage,
                  const struct cng_ucontext *uc) {
    struct pt_sel w;
    pt_sel_init(&w);
    return pt_sel_done(&w, pt_wait4(&w, pid, status, options, rusage, uc));
}

/* The process a pidfd names, and whether a wait for it is not to block
 * (PIDFD_NONBLOCK): its fdinfo's, in the calling thread's table. 0 for what is
 * no pidfd, or one of a process that is gone, which the kernel answers for. */
static s32 pt_pidfd_pid(long fd, int *nonblock) {
    char path[64], buf[512];
    *nonblock = 0;
    cng_snprintf(path, sizeof path, "/proc/self/task/%d/fdinfo/%d",
                 (int)sys_gettid(), (int)fd);
    long f = sys_openat(CNG_AT_FDCWD, path, CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (f < 0)
        return 0;
    long n = sys_read((int)f, buf, sizeof buf - 1);
    sys_close((int)f);
    buf[n > 0 ? n : 0] = 0;
    const char *p = pt_strfind(buf, "\nPid:"), *fl = pt_strfind(buf, "flags:");
    long pid = 0, flags = 0;
    if (!p)
        return 0;
    for (p += 5; *p == ' ' || *p == '\t'; p++)
        ;
    for (; *p >= '0' && *p <= '9'; p++)
        pid = pid * 10 + (*p - '0');
    if (fl) {
        for (fl += 6; *fl == ' ' || *fl == '\t'; fl++)
            ;
        for (; *fl >= '0' && *fl <= '7'; fl++)
            flags = flags * 8 + (*fl - '0');
    }
    *nonblock = (flags & CNG_O_NONBLOCK) != 0;
    return (s32)pid;
}

long cng_pt_pidfd(long fd) {
    int nb;
    return g_tab && __atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE)
               ? pt_pidfd_pid(fd, &nb)
               : 0;
}

/* What a waitid tells, as far as the kernel writes it: zeros when there is
 * nothing, or it fails. */
static long pt_si_give(u64 infop, const s32 *si) {
    return infop && (cng_user_copyout((void *)infop, si, 3 * sizeof *si) < 0 ||
                     cng_user_copyout((void *)(infop + PT_SI_PID * sizeof *si),
                                      si + PT_SI_PID, 3 * sizeof *si) < 0)
               ? -EFAULT
               : 0;
}

static long pt_waitid(struct pt_sel *w, long idtype, long id, u64 infop,
                      long options, u64 rusage, const struct cng_ucontext *uc) {
    s32 si[PT_SI_WORDS];
    int nonblock = 0;
    memset(si, 0, sizeof si);
    /* Judged first (kernel_waitid_prepare): the kernel is not always given
     * them as they are. */
    if (((u32)options & ~(PT_WNOHANG | PT_WNOWAIT | PT_WEXITED | PT_WSTOPPED |
                          PT_WCONTINUED | PT_WKINDS)) ||
        !((u32)options & (PT_WEXITED | PT_WSTOPPED | PT_WCONTINUED)))
        return pt_si_give(infop, si) ? -EFAULT : -EINVAL;
    w->opts = (u32)options;
    w->htype = (s32)idtype;
    w->hid = (s32)id;
    w->type = (int)w->htype;
    w->id = (s32)id;
    if (w->type == PT_P_PGID && !w->id) /* to an older kernel too, by the number */
        w->hid = w->id = (s32)CNG_SYS(__NR_getpgid, 0, 0, 0, 0, 0, 0);
    if (w->type == PT_P_PIDFD) {
        w->type = PT_P_PID;
        w->id = pt_pidfd_pid(w->hid, &nonblock);
        nonblock &= !(w->opts & PT_WNOHANG);
        w->opts |= nonblock ? PT_WNOHANG : 0;
    }
    for (;;) {
        struct pt_turn t;
        int st = 0, code = 0;
        long r = pt_wait_next(w, &t, uc);
        memset(si, 0, sizeof si);
        if (r <= 0) {
            if (!r && nonblock)
                r = -EAGAIN;
            return r != -CNG_ERESTART && pt_si_give(infop, si) ? -EFAULT : r;
        }
        if (t.who == PT_HOST && !t.unsure) {
            r = CNG_SYS(__NR_waitid, PT_P_PID, t.pid, si,
                        (w->opts & ~PT_WKINDS) | PT_WNOHANG |
                            (cng_pt_waitid_kinds() ? PT_WALL : 0),
                        rusage, 0);
            if (r == -ECHILD || (!r && !si[PT_SI_PID]))
                continue; /* another wait had it */
            if ((t.dead || pt_si_dead(si)) && !(w->opts & PT_WNOWAIT))
                cng_pt_note_reaped(t.pid);
            if (r)
                return r; /* the rusage's EFAULT */
            si[PT_SI_UID] = (s32)cng_remap_uid((unsigned)si[PT_SI_UID]);
            return pt_si_give(infop, si);
        }
        if (t.who == PT_HOST) {
            r = pt_host_wait4(w, &t, &st, rusage);
            if (!r)
                continue;
            if (r < 0)
                return r;
            code = pt_wstatus_code(st);
        } else if (!pt_take(&t, w->opts, &st, &code)) {
            continue;
        }
        /* The siginfo the kernel's wait_task_stopped/zombie fill in. For a
         * stop, si_status is the whole exit code the wait status
         * carries above the 0x7f — (event << 8) | SIGTRAP for a ptrace
         * event, sig | 0x80 for a TRACESYSGOOD syscall stop — not its
         * low byte, which dropped the event and the marker (measured:
         * 0x605 for EVENT_EXIT, 0x85 for a syscall stop). A death by
         * signal is CLD_DUMPED when the status carries the core bit.
         * si_uid is the tracee's, which here is the same user as its
         * tracer, shown through the fake identity like every other
         * uid the guest is told. */
        si[PT_SI_SIGNO] = PT_SIGCHLD;
        si[PT_SI_CODE] = code;
        si[PT_SI_PID] = t.pid;
        si[PT_SI_UID] = (s32)cng_remap_uid((unsigned)sys_getuid());
        si[PT_SI_STATUS] = code == PT_CLD_TRAPPED     ? (st >> 8) & 0xffff
                           : code == PT_CLD_CONTINUED ? 18 /*SIGCONT*/
                           : code == PT_CLD_EXITED ||
                                   code == PT_CLD_STOPPED
                               ? (st >> 8) & 0xff
                               : st & 0x7f;
        return pt_si_give(infop, si);
    }
}

long cng_pt_waitid(long idtype, long id, u64 infop, long options, u64 rusage,
                   const struct cng_ucontext *uc) {
    struct pt_sel w;
    pt_sel_init(&w);
    return pt_sel_done(
        &w, pt_waitid(&w, idtype, id, infop, options, rusage, uc));
}

/* ---- tracer: process_vm_readv/writev against a stopped tracee ---- */

int cng_pt_vm_rw(long nr, long pid, u64 lvec, u64 lcnt, u64 rvec, u64 rcnt,
                 u64 flags, long *out) {
    if (!g_tab || !g_pt_local)
        return 0;
    struct pt_link *e = pt_find((s32)pid);
    if (!e || __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) != (s32)sys_getpid())
        return 0; /* not our tracee: let the host answer */
    /* The flags word is reserved and must be 0: process_vm_rw() refuses
     * anything else with EINVAL before it so much as looks the pid up
     * (measured: a nonexistent pid with flags=1 is EINVAL, with flags=0
     * ESRCH). The emulated path dropped the argument on the floor, so a
     * tracer probing for the refusal was told the call worked. */
    if (flags) {
        *out = -EINVAL;
        return 1;
    }
    if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != PT_ST_STOPPED) {
        *out = -ESRCH;
        return 1;
    }
    int write = (nr == __NR_process_vm_writev);
    u64 *lv = (u64 *)lvec, *rv = (u64 *)rvec;
    /* Narrow the counts the way the kernel does before anything else looks at
     * them: import_iovec takes nr_segs as an `unsigned`, so the top half of a
     * 64-bit count is simply dropped, and only then is what is left refused
     * above UIO_MAXIOV. Both halves of that matter here.
     *
     * The bound is what keeps `count * 16` from being a 64-bit multiply that
     * wraps. A count whose low 60 bits are small wrapped the product to almost
     * nothing — 1<<60 gives exactly 0, and cng_user_readable answers 1 for a
     * zero-length range — so the validation passed having probed nothing, and
     * the walk below then indexed lv[]/rv[] for as many entries as the count
     * claimed, off the end of whatever the guest had mapped. In the handler
     * that is an unblockable SIGSEGV.
     *
     * The truncation is what keeps the answer the kernel's: a guest passing
     * 1<<60 is not refused there, it is read as *zero* segments and gets back
     * 0, and (1<<60)+1 transfers one. Rejecting those with -EINVAL would have
     * been a divergence of its own. */
    unsigned lc = (unsigned)lcnt, rc = (unsigned)rcnt;
    if (lc > CNG_UIO_MAXIOV || rc > CNG_UIO_MAXIOV) {
        *out = -EINVAL;
        return 1;
    }
    if (!cng_user_readable(lv, (unsigned long)lc * 16) ||
        !cng_user_readable(rv, (unsigned long)rc * 16)) {
        *out = -EFAULT;
        return 1;
    }
    /* Walk the two iovec lists in lockstep, as the kernel does — but out of our
     * own copy of each entry, taken the first time that entry is used.
     *
     * The probe above says the arrays were readable when it ran, which is
     * neither a promise that they stay readable nor that they stay what they
     * were: the guest owns this memory for the whole walk. A thread of it that
     * unmaps a page the probe just blessed turns the -EFAULT this returns into
     * a fault inside the handler, where SIGSEGV is masked and the fault is
     * fatal; one that rewrites a slot the walk has not reached yet has the
     * transfer running on a base and a length nothing ever checked. The kernel
     * has no such gap — import_iovec copies both arrays before anything looks
     * at them — and this closes it the same way. Cached by index, so it costs
     * one copy per entry rather than one per PT_MBOX chunk. */
    unsigned long li = 0, ri = 0, loff = 0, roff = 0, total = 0;
    u64 lent[2] = {0, 0}, rent[2] = {0, 0};
    unsigned long lhave = ~0UL, rhave = ~0UL; /* which entry each copy holds */
    int bad = 1, dead = 0; /* unless the walk comes to the end of a list */
    while (li < lc && ri < rc) {
        if (lhave != li) {
            if (cng_user_copyin(lent, lv + li * 2, sizeof lent) < 0)
                goto out;
            lhave = li;
        }
        if (rhave != ri) {
            if (cng_user_copyin(rent, rv + ri * 2, sizeof rent) < 0)
                goto out;
            rhave = ri;
        }
        u64 lbase = lent[0] + loff, llen = lent[1] - loff;
        u64 rbase = rent[0] + roff, rlen = rent[1] - roff;
        if (!llen) { li++, loff = 0; continue; }
        if (!rlen) { ri++, roff = 0; continue; }
        u64 n = llen < rlen ? llen : rlen;
        if (n > PT_MBOX)
            n = PT_MBOX;
        if (write) {
            if (cng_user_copyin(e->data, (void *)lbase, (unsigned long)n) < 0)
                goto out;
            dead = pt_cmd(e, PT_CMD_WRITE, rbase, n) < 0;
        } else {
            dead = pt_cmd(e, PT_CMD_READ, rbase, n) < 0;
        }
        if (dead || e->result < 0)
            goto out;
        u64 got = (u64)e->result;
        if (!write && got &&
            cng_user_copyout((void *)lbase, e->data, (unsigned long)got) < 0)
            goto out;
        total += got;
        loff += got;
        roff += got;
        if (got < n)
            goto out; /* a fault on the tracee's side */
    }
    bad = 0;
out:
    /* A fault on either side, or in an array that went away under the walk,
     * is the count of what had crossed before it, and -EFAULT where nothing
     * had: an answer of 0 is for nothing asked. */
    *out = total || !bad ? (long)total : dead ? -ESRCH : -EFAULT;
    return 1;
}

/* ---- signal routing: cooperative group-stops ---- */

/* A parked tracee's PTRACE_EVENT_STOP trap, published in place of the stop
 * it is in -- a listening one's, or the trap a LISTEN finds asked for
 * already (ptrace_listen's wake): the tracee never leaves its service loop,
 * so only the link is re-armed and the tracer woken. */
static void pt_rearm_trap(struct pt_link *e) {
    __atomic_store_n(&e->interrupt_pending, 0, __ATOMIC_RELEASE);
    int sig = pt_trap_sig(e);
    e->stop_sig = (u32)sig;
    e->event = CNG_PTRACE_EVENT_STOP;
    e->syscall_stop = 0;
    e->sc_op = PT_SCI_NONE;
    e->si_signo = sig;
    e->si_code = (CNG_PTRACE_EVENT_STOP << 8) | sig;
    e->si_full = 0;
    __atomic_store_n(&e->reported, 0, __ATOMIC_RELEASE);
    pt_wake_tracer(__atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE));
}

/* SIGCONT to a traced group, as prepare_signal takes it for every thread:
 * the stop signals queued for it are flushed -- one routed to a tracee and
 * not yet taken, the group stop a sibling's stop signal asked it to take part
 * in, an ATTACH's own SIGSTOP -- and a group a stop signal stopped is
 * continued for its real parent, SIGNAL_CLD_CONTINUED: CLD_CONTINUED for a
 * wait with WCONTINUED, in place of a stop report not yet collected, whether
 * or not the parent is the tracer. A SEIZE'd tracee is asked for a
 * PTRACE_EVENT_STOP trap, JOBCTL_TRAP_NOTIFY: at once if it is listening --
 * the tracee never left its service loop, so only the link is re-armed and
 * the tracer woken -- else on its way back to user space, ahead of the
 * SIGCONT's own stop (interrupt_pending: kicked to it where it runs, taken as
 * its stop ends where it is stopped, pt_stop). That trap used to be the
 * listening tracee's alone. */
static void pt_route_cont(s32 tgid) {
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || e->tgid != tgid ||
            __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) <= 0 ||
            __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_EXITED)
            continue;
        __atomic_store_n(&e->sendsig_pending, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&e->stopsig_pending, 0, __ATOMIC_RELEASE);
        if (__atomic_exchange_n(&e->jc_stopped, 0, __ATOMIC_ACQ_REL)) {
            s32 par = e->jc_parent;
            u32 jc = 0;
            if (par > 1 && cng_procreg_has(par)) {
                e->jc_sig = 18;
                jc = PT_JC_CONTINUED;
            }
            __atomic_store_n(&e->jc_state, jc, __ATOMIC_RELEASE);
            if (jc) {
                pt_wake_tracer(par);
            }
        }
        if (!e->seize)
            continue;
        if (!__atomic_load_n(&e->listening, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&e->interrupt_pending, 1, __ATOMIC_RELEASE);
            pt_kick_attach(e->tgid, t);
            continue;
        }
        __atomic_store_n(&e->listening, 0, __ATOMIC_RELEASE);
        pt_rearm_trap(e);
    }
}

int cng_pt_signal_route(long pid, int sig, int thread) {
    if (!g_tab || pid <= 0)
        return 0;
    if (!__atomic_load_n(&g_tab->any_trace, __ATOMIC_ACQUIRE))
        return 0;
    if (!pt_is_stopsig(sig) && sig != 18 /*SIGCONT*/)
        return 0;
    /* Resolve to a thread group: an exact link match maps a tid to its group,
     * otherwise treat the argument as a tgid (whose main thread may be
     * untraced). */
    struct pt_link *hit = pt_find((s32)pid);
    s32 tgid = hit ? hit->tgid : (s32)pid;
    /* SIGCONT does its job-control work here and is sent all the same: it is
     * a signal like any other to the tracee, stopped for and delivered by its
     * disposition, a guest handler's included. It used to be consumed, and
     * the guest's SIGCONT handler never ran. */
    if (sig == 18) {
        pt_route_cont(tgid);
        return 0;
    }
    /* A real SIGSTOP would freeze the tracee inside its service loop, and
     * every later tracer request would deadlock, so a stop signal aimed at a
     * tracee is taken cooperatively: as the kernel delivers one, to a single
     * thread -- the one named, for tkill and tgkill; for a process, its main
     * thread, or another traced one -- which reports its signal-delivery-stop
     * with the sender's siginfo and makes the group stop only if the tracer
     * lets the signal through (pt_send_stop, pt_group_take). It used to kick
     * every traced thread straight into the group stop. */
    struct pt_link *to = 0;
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || e->tgid != tgid ||
            __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) <= 0 ||
            __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_EXITED)
            continue;
        if (t == (s32)pid && (thread || t == tgid)) {
            to = e;
            break;
        }
        if (!to || t == tgid)
            to = e;
    }
    if (!to)
        return 0;
    s32 t = to->tracee;
    to->sd_code = thread ? -6 /*SI_TKILL*/ : 0 /*SI_USER*/;
    to->sd_pid = (s32)sys_getpid();
    to->sd_uid = cng_remap_uid((unsigned)sys_getuid());
    /* The caller's own thread, sending from a dispatch in guest context,
     * takes it once the call is over, after its exit stop, as the kernel's
     * does on its way back to user space: a kick to itself would land in the
     * middle of the dispatch (cng_pt_dispatch_end). */
    struct pt_self *self_s = g_pt_local ? pt_self_get(0) : 0;
    if (t == (s32)sys_gettid() && self_s && self_s->link == to &&
        cng_gframe_cur()) {
        self_s->kick_sd = (u32)sig;
        return 1;
    }
    __atomic_store_n(&to->sendsig_pending, (u32)sig, __ATOMIC_RELEASE);
    pt_kick_attach(to->tgid, t);
    return 1;
}

/* The group stop a traced thread's own stop signal makes, for the other
 * traced threads of its group (cng_pt_group_stop). */
static void pt_route_stops(s32 tgid, int sig, s32 skip) {
    for (int i = 0; i < PT_MAX; i++) {
        struct pt_link *e = &g_tab->links[i];
        s32 t = __atomic_load_n(&e->tracee, __ATOMIC_ACQUIRE);
        if (t <= 0 || t == skip || e->tgid != tgid ||
            __atomic_load_n(&e->tracer, __ATOMIC_ACQUIRE) <= 0 ||
            __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == PT_ST_EXITED)
            continue;
        __atomic_store_n(&e->stopsig_pending, (u32)sig, __ATOMIC_RELEASE);
        pt_kick_attach(e->tgid, t);
    }
}

/* ---- arming ---- */

void cng_pt_arm_tracee(void) {
    struct pt_self *s = pt_self_get(1);
    if (!s || s->traceall)
        return;
    s->traceall = 1;
    g_pt_local = 1;
    if (!cng_g_sigsys_ready)
        return;
    /* Our base filter traps only the path-bearing set; a tracee must stop on
     * every syscall, so stack a filter that traps everything. Filters cannot be
     * removed, so this outlives a later detach — a cost, never a correctness
     * problem (the dispatcher re-issues what it does not handle). */
    cng_install_seccomp_traceall();
}

void cng_pt_arm_tracer(void) {
    if (pt_self_get(1))
        g_pt_local = 1;
    /* What a wait reads to decide it may no longer go straight to the kernel:
     * a sibling in one already made that decision before this store, so it is
     * told to look again. A multithreaded tracer (gdb) may wait on a thread
     * other than the one that attached. */
    if (!__atomic_exchange_n(&g_pt_tracer, 1, __ATOMIC_SEQ_CST))
        pt_kick_waiters((s32)sys_getpid());
}
