/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Guest ptrace(2) emulation.
 *
 * The native tier runs the guest natively and in-process, so a guest tracer cannot be
 * given the host kernel's ptrace: the host would show it *our* re-issued
 * syscalls, host paths with the rootfs prefix attached, and no post-execve
 * SIGTRAP at all (our execve never enters the kernel's exec path). ptrace is
 * therefore emulated the same way every other kernel service here is —
 * by the monitor, from inside the processes involved.
 *
 * Model (ported from arm64emu's ptracetab.c, which owns the guest register
 * file; here the register file is the one the kernel handed us at a stop):
 *
 *   - A MAP_SHARED anonymous registry, created before the guest's first fork
 *     and therefore mapped at the same address in every guest process, holds
 *     one link per traced *task*, keyed by tid (a main thread's tid is its
 *     pid). Tracing is per-task, as in the kernel.
 *   - A tracee reaches monitor code at exactly the points a ptrace stop is
 *     defined: a seccomp SIGSYS trap (syscall stops), one of our signal
 *     handlers (signal/fault stops), the emulated execve, clone and exit. At
 *     those points the full register file is addressable — the AArch64
 *     sigcontext's regs/sp/pc/pstate tail IS a `struct user_pt_regs` — so the
 *     tracee publishes the stop and then parks in a service loop, answering
 *     PEEK/POKE/GETREGSET/SETREGSET/CONT/... about *itself* over a futex
 *     mailbox in its own link.
 *   - The tracer posts commands into that mailbox and discovers stops by
 *     scanning the registry from its wait4/waitid.
 *
 * Nothing here needs host ptrace permission, /proc/pid/mem or
 * process_vm_readv — all of which Android's SELinux policy can and does deny.
 *
 * Seeing every syscall needs one more thing: our base filter only traps the
 * path-bearing set, so a task that becomes a tracee stacks a second filter
 * that traps everything (see cng_pt_arm_tracee / seccomp.c). The waits and the
 * calls that send a signal are in the base filter: any process can become a
 * tracer, or the parent of a traced child, by what its child does. An ordinary
 * guest's wait goes on to the kernel after the trap, made from its own context,
 * where a signal reaches it, and that is all it pays for this file.
 */
#ifndef CNG_PTRACE_H
#define CNG_PTRACE_H

#include "cng/rt.h"
#include "cng/ucontext.h"

/* The AArch64 user register file, in the kernel's `struct user_pt_regs` layout
 * — which is also the tail of `struct sigcontext`, so a pointer to the
 * sigcontext's regs[0] is a valid one of these (cng_pt_uregs). */
struct cng_uregs {
    u64 x[31]; /* x0..x30 */
    u64 sp;
    u64 pc;
    u64 pstate;
};

static inline struct cng_uregs *cng_pt_uregs(struct cng_ucontext *uc) {
    return (struct cng_uregs *)&uc->uc_mcontext.regs[0];
}

/* ---- ptrace(2) requests (arch-generic values) ---- */
#define CNG_PTRACE_TRACEME          0
#define CNG_PTRACE_PEEKTEXT         1
#define CNG_PTRACE_PEEKDATA         2
#define CNG_PTRACE_PEEKUSR          3
#define CNG_PTRACE_POKETEXT         4
#define CNG_PTRACE_POKEDATA         5
#define CNG_PTRACE_POKEUSR          6
#define CNG_PTRACE_CONT             7
#define CNG_PTRACE_KILL             8
#define CNG_PTRACE_SINGLESTEP       9
#define CNG_PTRACE_ATTACH           16
#define CNG_PTRACE_DETACH           17
#define CNG_PTRACE_SYSCALL          24
#define CNG_PTRACE_SETOPTIONS       0x4200
#define CNG_PTRACE_GETEVENTMSG      0x4201
#define CNG_PTRACE_GETSIGINFO       0x4202
#define CNG_PTRACE_SETSIGINFO       0x4203
#define CNG_PTRACE_GETREGSET        0x4204
#define CNG_PTRACE_SETREGSET        0x4205
#define CNG_PTRACE_SEIZE            0x4206
#define CNG_PTRACE_INTERRUPT        0x4207
#define CNG_PTRACE_LISTEN           0x4208
#define CNG_PTRACE_GETSIGMASK       0x420a
#define CNG_PTRACE_SETSIGMASK       0x420b
#define CNG_PTRACE_GET_SYSCALL_INFO 0x420e

/* PTRACE_SETOPTIONS bits: the kernel's PTRACE_O_MASK, every one of which is
 * accepted where the kernel accepts it. TRACESECCOMP is honored vacuously — the
 * event fires for a filter answering SECCOMP_RET_TRACE, and a guest cannot
 * install one (seccomp(2) and PR_SET_SECCOMP are refused), so a tracer that
 * asks for it gets exactly the events it would get: none. SUSPEND_SECCOMP needs
 * CAP_SYS_ADMIN, which the guest holds under fake-root; it suspends the
 * tracee's own filters, of which it has none it can see. A host kernel built
 * without checkpoint/restore support does not know the option at all, and the
 * emulation then answers it EINVAL as that kernel does; one before 4.3 has no
 * such bit, and the emulation refuses it as that kernel refuses a bit outside
 * its mask (EIO from SEIZE, EINVAL from SETOPTIONS). */
#define CNG_PTRACE_O_TRACESYSGOOD    0x0001
#define CNG_PTRACE_O_TRACEFORK       0x0002
#define CNG_PTRACE_O_TRACEVFORK      0x0004
#define CNG_PTRACE_O_TRACECLONE      0x0008
#define CNG_PTRACE_O_TRACEEXEC       0x0010
#define CNG_PTRACE_O_TRACEVFORKDONE  0x0020
#define CNG_PTRACE_O_TRACEEXIT       0x0040
#define CNG_PTRACE_O_TRACESECCOMP    0x0080
#define CNG_PTRACE_O_EXITKILL        0x00100000
#define CNG_PTRACE_O_SUSPEND_SECCOMP 0x00200000
#define CNG_PTRACE_O_MASK            0x003000ff

/* PTRACE_EVENT_* (the wait status' high byte). */
#define CNG_PTRACE_EVENT_FORK        1
#define CNG_PTRACE_EVENT_VFORK       2
#define CNG_PTRACE_EVENT_CLONE       3
#define CNG_PTRACE_EVENT_EXEC        4
#define CNG_PTRACE_EVENT_VFORK_DONE  5
#define CNG_PTRACE_EVENT_EXIT        6
#define CNG_PTRACE_EVENT_STOP        128

/* NT_* regsets GETREGSET/SETREGSET understand. Everything else answers -EINVAL,
 * which is what the kernel answers for a regset the machine does not have —
 * and what gdb expects for the ones it merely probes (NT_ARM_SVE,
 * NT_ARM_HW_BREAK/WATCH). The two below it does *not* merely probe are here for
 * that reason: it asks for them whenever AT_HWCAP says the CPU has the feature,
 * and treats a failure as fatal. */
#define CNG_NT_PRSTATUS              1
#define CNG_NT_PRFPREG               2
#define CNG_NT_ARM_TLS               0x401
#define CNG_NT_ARM_SYSTEM_CALL       0x404
#define CNG_NT_ARM_PAC_MASK          0x406
#define CNG_NT_ARM_TAGGED_ADDR_CTRL  0x409

/* The signal the native tier reserves to kick a running task to a stop point
 * (PTRACE_ATTACH/SEIZE/INTERRUPT, a cooperative group-stop), and a thread out
 * of a wait for children that the kernel makes for it. SIGRTMAX: glibc claims SIGRTMIN..SIGRTMIN+2 and
 * Go preempts with SIGURG, so the top of the RT range is the quietest slot.
 * A guest-directed signal of the same number is told apart by the magic in
 * si_value and forwarded to the guest's own handler. A thread can block it,
 * where the kernel's attach is a SIGSTOP nothing blocks, so a request of the
 * ATTACH kind to a thread that holds it blocked goes as a SIGSYS of ours as
 * well, with the same magic (ptrace.c pt_kick_attach, sigsys.c sigsys_kick). */
#define CNG_PT_KICKSIG   64 /* the intent; cng_g_kicksig is what is used */
#define CNG_PT_KICK_ATTACH 0x50544b21 /* "PTK!" — adopt attach/interrupt/stopsig */
#define CNG_PT_KICK_WAKE   0x50545721 /* "PTW!" — look at the registry again */

/* 1 once the SIGSYS handler is installed. The stacked filters below are gated
 * on it — trapping with nothing to catch the signal kills the task. */
extern int cng_g_sigsys_ready;

/* Map the shared registry. Called once from cng_run before the monitor is
 * installed and before the guest can fork. Failure is not fatal: ptrace then
 * answers -EPERM. */
void cng_pt_init(void);

/* Is the calling task a tracee (stops must be reported)? A plain global read
 * in the common case — the per-task lookup only happens once this is true. */
int cng_pt_active(void);

/* Is the calling task armed for syscall stops (last resume was PTRACE_SYSCALL)?
 * The SIGSYS and guest-context paths test this before doing anything
 * ptrace-related. */
int cng_pt_syscall_armed(void);

/* ---- tracee-side stop reports ---- */

/* Syscall-entry stop. Returns 1 if the tracer left the syscall runnable — with
 * the number to run (possibly redirected) in *nr_out and the arguments in
 * r->x[0..5] — or 0 if the tracer cancelled it, in which case x0 already holds
 * the result to report. Also the no-op path when the task is not armed. */
int cng_pt_syscall_entry(struct cng_uregs *r, long *nr_out);

/* Syscall-exit stop, with `r->x[0]` already holding the result. The tracer may
 * overwrite it, so the caller must not touch x0 afterwards. */
void cng_pt_syscall_exit(struct cng_uregs *r);

/* Is an exit stop owed — was the entry stop of the call in flight reported?
 * And the call put back — the flag and the call's number `nr` (-1 for one
 * the tracer cancelled) — by a caller that kept it across a call that
 * blocked: a guest handler can run on top of such a call, and the stops of
 * its own syscalls settle the flag for theirs. */
int cng_pt_entry_owed(void);
void cng_pt_call_set(int owed, long nr);

/* x0 as the trap of the calling task's call in progress found it, before its
 * entry stop: the kernel's orig_x0, which a restart starts from — or `x0`,
 * for a task that is no tracee or in no call (where there was no stop to
 * change it). */
u64 cng_pt_orig_x0(u64 x0);

/* The post-execve stops, called by the emulated execve once the new image is
 * in place: PTRACE_EVENT_EXEC (or, without the option and without SEIZE, the
 * legacy SIGTRAP after the exit) and the call's exit stop. `nr` and `owed` are
 * the exec'ing thread's call and whether its exit stop is owed, from
 * cng_pt_exec_call on that thread, for a leader carrying a sibling's exec;
 * nr < 0 is the calling thread's own. */
void cng_pt_report_exec(struct cng_uregs *r, s32 nr, int owed);
void cng_pt_exec_call(s32 *nr, int *owed);

/* Was the last resume a PTRACE_SINGLESTEP? And the step stop that follows a
 * syscall, which completes without a breakpoint (both no-ops when untraced or
 * not stepping). */
int cng_pt_stepping(void);
void cng_pt_step_report(struct cng_uregs *r);

/* Parent side of a followed clone/fork: the event stop carrying the new child's
 * pid for PTRACE_GETEVENTMSG. `event` is 0 to do nothing. */
void cng_pt_report_event(struct cng_uregs *r, int event, u64 msg);

/* Which PTRACE_EVENT_* (if any) the tracer of the calling task wants for a
 * clone with these flags, and whether the child should auto-attach. 0 = none. */
int cng_pt_clone_event(unsigned long clone_flags);

/* A thread the calling tracee makes (thread.c, cng_thread_clone): whom it is
 * followed by, decided before the clone as for a process -- PTRACE_O_TRACECLONE,
 * unless CLONE_UNTRACED -- and carried to the new thread in its start record.
 * There it claims its link before its creator learns its tid
 * (cng_pt_thread_claim: 0, and `event` cleared, where the registry is full),
 * and takes the auto-attached task's first stop before its first guest
 * instruction (cng_pt_thread_child). The creator's PTRACE_EVENT_CLONE stop
 * comes from cng_pt_report_thread, once the thread is there. */
struct cng_pt_follow {
    int event; /* PTRACE_EVENT_CLONE, or 0: not followed */
    int tracer, tracer_tid;
    unsigned int options;
    unsigned int seize;
};
int cng_pt_thread_follow(unsigned long clone_flags, struct cng_pt_follow *f);
int cng_pt_thread_claim(struct cng_pt_follow *f);
void cng_pt_thread_child(struct cng_ucontext *uc, const struct cng_pt_follow *f);
void cng_pt_report_thread(struct cng_uregs *r, int event, long tid);

/* Child side of a fork/clone, called in the new process. `event` non-zero means
 * the parent's tracer follows this creation: the child auto-attaches to the same
 * tracer and parks in its initial stop. Zero leaves it untraced. Also resets the
 * inherited tracee state either way. */
/* `by` is the thread that made it, with clone flags `flags`. */
void cng_pt_fork_child(struct cng_uregs *r, int event, long by,
                       unsigned long flags);
/* ...and parent side, for every process made, traced or not: child `pid`, for
 * the order a tracer's wait goes through its children in. */
void cng_pt_child_made(long pid, unsigned long flags);

/* The calling thread is ending while others of its process go on: its children
 * are another's from here on, and its tracees nobody's (exit_ptrace). And an
 * execve has ended every other thread, and goes on, as this one, for thread
 * `from`, whose of both are its. */
void cng_pt_thread_ends(void);
void cng_pt_exec_alone(long from);

/* PTRACE_EVENT_EXIT stop (option TRACEEXIT), then publication of the death to
 * the tracer. `wstatus` is the wait-status word: (code & 0xff) << 8 for exit(),
 * or the signal number for a death by signal. Both no-op when untraced.
 * _exit_stop parks before the process dies; _exit_report drops the link (or
 * leaves a synthetic exit the tracer collects, when it cannot host-reap us). */
void cng_pt_exit_stop(struct cng_uregs *r, int wstatus);
void cng_pt_exit_report(int wstatus);

/* The death of the calling thread's whole group, by its exit_group or a
 * fatal signal, made by this thread: `wstatus` as above. The kernel ends
 * every other thread of the group with that status (do_group_exit), and a
 * tracer of one is told so. Ours die of the host's SIGKILL, which publishes
 * nothing; the status goes into the link of each traced one for the
 * tracer's wait to report when it finds the thread gone (pt_mark_dead). */
void cng_pt_group_exit(int wstatus);

/* Wake every tracer polling in wait4 (a guest process died). */
void cng_pt_wake_waiters(void);

/* ---- a tracee's own signals (ptrace.c, "where they find it") ----
 *
 * One of ours landed on `uc`, as the handler standing in for the guest's
 * disposition. 1: held back until the call the thread is in from guest
 * context is over — pending again, blocked by the frame's mask — and the
 * handler returns at once. 0: to be taken here, the frame put back to the
 * guest's own registers first where it was one of our places. */
struct cng_gframe;
int cng_pt_signal_frame(struct cng_ucontext *uc, int sig,
                        const cng_siginfo_t *si);
/* A dispatch a signal cut short (cng_gframe.sigcut), returned: its exit stop
 * with the kernel's restart code, and the frame `r` left at the call's svc
 * with orig_x0 for the signal's stop to show — or past it with the tracer's
 * answer. */
void cng_pt_cut_exit(struct cng_uregs *r, struct cng_gframe *gf);
/* The end of a dispatch from guest context, `r` the guest's registers: the
 * stops it held back, and its held signals let go (cng_pt_deliver), one
 * delivered resuming the guest from `r` and never coming back here. 1 when a
 * call cut short was left to be made again and nothing took the signal. */
int cng_pt_dispatch_end(struct cng_uregs *r, struct cng_gframe *gf);
/* The restart a signal stop is about to show, for a call the SIGSYS handler
 * cut short and left at its svc `svc` with orig_x0: settled by the signal's
 * delivery (cng_pt_restart_settle), as do_signal decides it. */
void cng_pt_restart_arm(u64 svc, long code);

/* After a signal's stop: a restart the stop showed, made or turned into
 * EINTR by do_signal's rule — `handler` says one runs, with `flags`. */
void cng_pt_restart_settle(struct cng_ucontext *uc, int handler,
                           unsigned long flags);
/* A stop signal's default action for a traced thread: a group stop. */
void cng_pt_group_stop(struct cng_ucontext *uc, int sig);
/* The calling task's tracer, 0 when none. */
s32 cng_pt_tracer_pid(void);
/* What the kernel's call `nr` (arguments `a`) comes back with, cut short by a
 * signal: a restart code, or -EINTR. */
long cng_pt_restart_code(long nr, const u64 *a);
/* rt_sigprocmask(SIG_UNBLOCK, set), at the two points a held signal is let
 * go at (rt/gate.S). */
void cng_pt_deliver(const unsigned long *set);
/* ...with the guest's FP/SIMD registers in place from `fpsave` while it lets
 * the set go, and saved back after (a dispatch bounced to guest context). */
void cng_pt_deliver_fp(const unsigned long *set, void *fpsave);
void cng_pt_unhold(const unsigned long *set);

/* Signal-delivery / fault stop: report `sig` to the tracer and return the signal
 * to actually deliver (0 = suppressed, or a substitute the tracer chose). `si`
 * is the signal's siginfo, which GETSIGINFO hands over whole. Returns `sig`
 * unchanged when the task is not traced. */
int cng_pt_report_signal(struct cng_uregs *r, int sig, const cng_siginfo_t *si);
/* Is `sig`, arriving now, one a tracer already let through at a stop of ours
 * (a stop signal sent to the tracee, cng_pt_signal_route) and queued after
 * it? Then it is delivered by its disposition with no stop of its own. */
int cng_pt_nostop(int sig);
/* Is the guest's disposition for `sig` the default (ptsig.c's mirror)? */
int cng_pt_sig_default(int sig);
/* Has our handler for `sig` SA_RESTART: the guest's does, or nothing of the
 * guest's is run. */
int cng_pt_sig_sa_restart(int sig);

/* The kick signal arrived (see CNG_PT_KICK_*): adopt a pending attach, service
 * a pending PTRACE_INTERRUPT or a cooperative group-stop. Called from the
 * kick handler with its signal frame, which the stop then reads and writes —
 * the general registers and the FP/SIMD state both. */
void cng_pt_service_kick(struct cng_ucontext *uc);

/* Queue the reserved kick signal at one task with one of the CNG_PT_KICK_*
 * magics in si_value. 0, or what the kernel refused it with: -ESRCH for a
 * thread that is gone. */
long cng_pt_kick(s32 tgid, s32 tid, int magic);

/* Record the register frame this entry into monitor code is running on, and
 * the signal frame it came from when there is one (a dispatch from guest
 * context has none, and its stops read and write the FP/SIMD registers live). Every entry point
 * that can reach a stop sets it; the wait and exit paths read it back for the
 * guest's signal mask and for the registers of an exit stop. Both are no-ops,
 * and both read back NULL, until something in the process takes on a ptrace
 * role. */
void cng_pt_set_frame(struct cng_uregs *r, struct cng_ucontext *uc);
struct cng_uregs *cng_pt_cur_regs(void);
struct cng_ucontext *cng_pt_cur_uc(void);

/* Write into the task's own memory the way PTRACE_POKETEXT does: through a
 * write-protected page, and coherent with the instruction stream afterwards.
 * Returns 0 or -EIO. Shared with the single-step breakpoint planter. */
long cng_pt_poke_text(u64 addr, const void *src, unsigned len);

/* ---- tracer-side entry points (called from the dispatcher) ---- */

/* ptrace(request, pid, addr, data) from the guest. */
long cng_pt_syscall(long req, long pid, u64 addr, u64 data);

/* wait4 / waitid, which must report emulated stops alongside real children.
 * Both return the syscall result. */
long cng_pt_wait4(long pid, u64 status, long options, u64 rusage,
                  const struct cng_ucontext *uc);
int cng_pt_waitid_kinds(void); /* does the kernel's take CNG_WKINDS (4.7)? */
int cng_pt_waitid_own_group(void); /* ...and P_PGID 0 (5.4)? */
long cng_pt_waitid(long idtype, long id, u64 infop, long options, u64 rusage,
                   const struct cng_ucontext *uc);

/* Who makes the wait4 or waitid (`nr`) that trapped with the frame `uc`
 * (ptrace.c, "a wait, and who makes it"):
 *   DONE   the kernel has, in here, as it does not block: its answer in *res;
 *   BLOCK  the kernel is to, from the guest's own context: this thread is put
 *          down as being in it, with the record of it at `rec`, and the one it
 *          is made inside of goes to *prev;
 *   ASK    the registry, by the two calls above.
 * _left takes the thread off again, once the wait is over or was not made
 * after all; _done has what the kernel answered one of the two with; _polls
 * makes ready for the registry's where ASK was not the answer. */
#define CNG_PT_WAIT_ASK   0
#define CNG_PT_WAIT_DONE  1
#define CNG_PT_WAIT_BLOCK 2
int cng_pt_wait_route(struct cng_ucontext *uc, long nr, unsigned long rec,
                      unsigned long *prev, long *res);
void cng_pt_wait_left(unsigned long prev);
void cng_pt_wait_done(long nr, long r);
void cng_pt_wait_polls(struct cng_ucontext *uc);
/* Around giving a signal that is ignored by default a handler: the sleeps of
 * the registry's waits, which let such a signal in, are over and stay so. */
void cng_pt_polls_shut(void);
void cng_pt_polls_open(void);
/* An exec's new program is in none of them. */
void cng_pt_waits_over(void);

/* A kick of ours took no stop (the last part of every one of them): what it
 * alone cut short in a bounce stub goes on, or is made anew. */
void cng_pt_kick_unwind(struct cng_ucontext *uc);
/* ...and the first: a sleep of the guest's own it cut short, made natively, to
 * be gone on with once the handler is over (ptrace.c, "a sleep a handler of
 * ours cut short"), or for an attach any other call, put back at its svc to be
 * made again, from what the tracer read of it (pt_attach_blocked). 1 if so. */
int cng_pt_sleep_cut(struct cng_ucontext *uc);
int cng_pt_attach_rewind(struct cng_ucontext *uc);
/* ...and the sleep's part at the end of the handler (sigsys.c, "the rest
 * of a sleep"): its entry stop, as the kernel's restart_syscall, 0 when the
 * tracer would not have it. */
int cng_pt_again_entry(struct cng_ucontext *uc);
/* Requests by SIGSYS held off for the length of a handler of ours, and let in
 * again (ptrace.c). */
int cng_pt_hold_requests(void);
void cng_pt_take_requests(const struct cng_ucontext *uc, int deferred);
/* A request of the kick's kind carried by SIGSYS, to a thread that held the
 * kick blocked (sigsys.c), on the frame it interrupted: a trap it displaced is
 * made again when it was delivered `direct`ly onto that frame, and the stops
 * are taken as the kick's handler takes them. A request left for a handler of
 * ours and taken by it on its own frame is not direct. */
void cng_pt_sigsys_kick(struct cng_ucontext *uc, int direct);

/* process_vm_readv/writev where the peer is one of our stopped tracees: served
 * over the mailbox, because the host may refuse the real thing. `flags` is the
 * call's last argument, which the kernel requires to be 0. Returns 1 and sets
 * *out when it handled the call, 0 to let it run natively. */
int cng_pt_vm_rw(long nr, long pid, u64 lvec, u64 lcnt, u64 rvec, u64 rcnt,
                 u64 flags, long *out);

/* A stop signal (SIGSTOP/SIGTSTP/...) aimed at a traced task: taken
 * cooperatively instead of as a real host stop, which would freeze the tracee
 * inside its service loop and deadlock the tracer -- its delivery stop, then
 * the group stop if the tracer lets it through. `thread` for tkill/tgkill,
 * which name the thread. SIGCONT does its job-control part here and is still
 * sent. Returns 1 when the signal was consumed (the caller must not also send
 * it). */
int cng_pt_signal_route(long pid, int sig, int thread);

/* A child was reaped by the host wait: drop any link it still holds. */
void cng_pt_note_reaped(long pid);

/* A guest has sent SIGKILL to process `pid`, or to the thread `pid` of one:
 * none of its threads is in a stop from here on, reported or not, that a wait
 * or a request could find -- the kernel has them out of it before the kill
 * returns -- and its death is the next its tracer hears of it. */
void cng_pt_killed(long pid);

/* The process a pidfd of the calling thread's names, where anything is traced
 * at all, for a signal sent through it; else 0. */
long cng_pt_pidfd(long fd);

/* This task is a tracer: its process's waits go through the registry from here
 * on. Or a tracee, which gets the filter that traps every call. Idempotent per
 * task. */
void cng_pt_arm_tracer(void);
void cng_pt_arm_tracee(void);

/* True once this task carries the trap-everything filter: the dispatcher's
 * default case must then re-issue an unhandled syscall instead of reading it as
 * "Android blocked this one". */
int cng_pt_traceall(void);

/* A trap with `tag` (si_errno, CNG_TRAP_TAG_TRACEALL in monitor.h) was just
 * taken on this task: the filter that tagged it is stacked here, recorded so for
 * the question above even where this task did not stack it itself (see the tag).
 * Anything else is no news. */
void cng_pt_note_trap(int tag);

/* ---- single-step (ptstep.c) ---- */
/* One step in flight, per task: the breakpoint planted at the instruction the
 * stepping task will reach next, and the word it displaced. Kept in the
 * task's own tracee-side record (ptrace.c), so two traced threads stepped at
 * once each have their own. */
struct cng_pt_step {
    u64 addr;
    u32 orig;
    int live;
};
/* This task's step, created on demand; 0 when the task has no record. */
struct cng_pt_step *cng_pt_step_self(int create);
/* Next PC after the instruction at r->pc, evaluated against the frame's
 * registers and PSTATE. Returns 0 if the instruction cannot be decoded. */
u64 cng_pt_next_pc(const struct cng_uregs *r);
/* Plant / remove the temporary breakpoint that implements one step. */
int cng_pt_step_plant(struct cng_uregs *r);
void cng_pt_step_clear(void);
/* Remove every task's step breakpoint: a fork child's text is a copy that
 * carries them, and none of the tasks that planted them exist there. */
void cng_pt_step_clear_all(void);
/* Is `pc` this task's own step breakpoint (rather than one the tracer poked)? */
int cng_pt_step_hit(u64 pc);
/* Does another task hold a live step on `addr`? Its original word into *orig
 * if asked for. A record whose task has exited is taken down on the way (the
 * word restored) and does not count: nothing else would ever clear it. The
 * text is shared, so a thread that runs through a stepping sibling's next
 * instruction traps on it, and this is how that trap is told apart. */
int cng_pt_step_shared(u64 addr, u32 *orig);
/* Show `len` bytes at `addr`, already read into `buf`, as they are without any
 * task's planted breakpoint: what a tracer's PEEKTEXT must see. */
void cng_pt_step_mask(u64 addr, void *buf, unsigned long len);

/* ---- signal disposition mirror (ptsig.c) ---- */
/* Record what the guest asked rt_sigaction for and, when the task is traced,
 * keep our own handler installed instead. Returns 1 if it fully handled the
 * call (result in *out), 0 to let the dispatcher re-issue it. */
int cng_pt_sigaction(int sig, u64 act, u64 oact, u64 sz, long *out);
/* Deliver a SIGSYS that is not a seccomp trap (kill, tgkill, sigqueue) to the
 * guest's mirrored disposition, through the tracer's stop if the task is
 * traced. Called by the SIGSYS handler, on the frame the kernel built. */
void cng_pt_deliver_sigsys(cng_siginfo_t *si, void *uc);
/* Install our handler for every catchable signal (entering traced state) or
 * put the guest's own dispositions back (leaving it). */
void cng_pt_sig_trace_enter(void);
void cng_pt_sig_trace_leave(void);
/* Install the kick handler. Called once per process at monitor install, and
 * again after the emulated execve resets dispositions. cng_pt_pick_kicksig
 * settles which signal number that is (see cng_g_kicksig) — SIGRTMAX where it
 * can be queued, the first lower one that can be otherwise. cng_g_kick_live
 * says one was actually delivered; without it a wait the kernel makes is told
 * to look again by SIGSYS (ptrace.c, pt_wait_join). */
extern int cng_g_kicksig;
extern int cng_g_kick_live;
void cng_pt_sig_install_kick(void);
void cng_pt_pick_kicksig(void);
/* The emulated execve's counterpart to the kernel resetting dispositions:
 * caught signals go back to default, ignored ones stay ignored, and what must
 * survive (the kick handler, and our own hooks if still traced) is reinstalled. */
void cng_pt_sig_exec_reset(void);

/* A signal's disposition set for a reason of ours (`act`: the kernel's struct
 * sigaction), what is pending of it kept. */
void cng_sig_set_keep(int sig, const void *act);

/* The kernel's siginfo, whole, to be queued again as it was. */
struct cng_ksiginfo {
    int signo, err, code, pad;
    unsigned long rest[14];
};
/* The signals the calling thread has pending of its own: which (execve.c), up to
 * `max` of them taken, and those put back on the thread that calls. */
unsigned long cng_sig_own_pending(void);
int cng_sig_own_take(struct cng_ksiginfo *si, int max);
void cng_sig_own_give(struct cng_ksiginfo *si, int n);

#endif /* CNG_PTRACE_H */
