/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The in-process syscall monitor: a seccomp filter traps the path-bearing
 * syscalls to SIGSYS (unless the syscall's IP is inside our gate), and the
 * handler translates path arguments via cng_fs before re-issuing the real
 * syscall through the gate. See docs/arm64emu/chroot/native.md.
 */
#ifndef CNG_MONITOR_H
#define CNG_MONITOR_H

#include "cng/path.h"
#include "cng/ucontext.h"

/* The version, printed by --version and by the ARM64EMU_NATIVE_DEBUG startup banner (which
 * also stamps the build time: this tree is copied to devices by hand, so "am I
 * running the build I just made?" is a question every device-side trace has to
 * answer), is the repository's: its VERSION file, which the Makefile passes in
 * as PROJECT_VERSION to the two units that print it, main.c and run.c. */

/* The kernel identity the guest is told about, by uname(2) and by
 * /proc/version, which must agree — faking one and leaking the other through
 * the second is the failure mode, since anything that cross-checks them (and
 * distro install scripts do) then sees a contradiction.
 *
 * Fixed rather than passed through: the host release is meaningless inside the
 * rootfs and, on Android, carries `-android14-11-...`/`-perf` vendor suffixes
 * that identify the device. It also lifts the effective floor for a modern
 * glibc rootfs, which refuses to start below its build-time minimum. */
#define CNG_KREL "6.1.0-arm64emu"
#define CNG_KVER "#1 SMP arm64emu"

/* Active filesystem view used by the dispatcher (set before install). */
extern struct cng_fs *cng_g_fs;

/* Host auxv captured at startup, reused to synthesize the auxv of programs
 * started via emulated execve. */
extern unsigned long *cng_host_auxv;

/* Fidelity config (M7): fake user identity (--fake-id).
 *
 * When cng_g_fake_id is set the guest is presented a synthetic credential set
 * (cng_g_cred) seeded from the configured uid:gid. Credential syscalls read and
 * mutate this set following real POSIX privilege rules (so a privilege drop
 * actually changes what getuid() reports, and a non-root fake id cannot regain
 * uid 0); ownership/mode changes and denied access() checks are faked as
 * succeeding while the effective uid is 0 (cng_fake_root), and a path call the
 * host refuses for a mode is made again with the owner bits lent (dac_bypass in
 * dispatch.c), which is root's DAC bypass; and stat ownership is
 * remapped so files owned by the real invoking user (cng_g_host_uid/gid) appear
 * owned by the fake id. The set is process-wide and, because the guest forks for
 * real, is inherited across fork() exactly as the kernel would. cng_g_exe_guest
 * is what /proc/self/exe reports. */
/* How many supplementary groups the synthetic set holds. The kernel's own
 * NGROUPS_MAX is 65536, and setgroups(2) beyond this answers -EINVAL, which is
 * the right kind of answer but at the wrong number: 64 was low enough that
 * initgroups(3) for a user in a directory-service environment could trip it,
 * and take `su` and `login` down with it. Not the kernel's figure, though —
 * struct cng_cred is copied by value in the setreuid and setregid paths, on
 * the SIGSYS handler's 256 KiB scratch stack, so 65536 entries would be a
 * 256 KiB copy there. 1024 is past anything real and costs 4 KiB. */
#define CNG_NGROUPS_MAX 1024

struct cng_cred {
    unsigned ruid, euid, suid, fsuid;    /* real, effective, saved-set, fs uid */
    unsigned rgid, egid, sgid, fsgid;    /* real, effective, saved-set, fs gid */
    unsigned groups[CNG_NGROUPS_MAX];    /* supplementary groups */
    int ngroups;
};

extern int cng_g_fake_id;                /* --fake-id active */
extern int cng_g_fake_id_explicit;       /* an id was requested via -u/--fake-id
                                          * (vs. only implied by --setuid-root):
                                          * when 0, the identity defaults to the
                                          * real invoking id, not 0:0 */
extern unsigned cng_g_fake_uid;          /* configured id = stat remap target */
extern unsigned cng_g_fake_gid;          /* (fixed; live ids live in cng_g_cred) */
extern unsigned cng_g_host_uid;          /* real invoking uid, captured at start */
extern unsigned cng_g_host_gid;          /* real invoking gid */
/* The live credential set, published as one object: cng_g_cred points at the
 * active copy, which is never written. Every reader — of one field as much as
 * of several — takes the sequence and the pointer and re-checks the sequence
 * after (a setter on another thread swapped the set meanwhile); a writer
 * edits a copy and publishes it. See cred.c, and cng_cred_ids for the ids. */
extern const struct cng_cred *cng_g_cred;
unsigned cng_cred_read_begin(const struct cng_cred **c);
int cng_cred_read_retry(unsigned s);
/* The eight ids of the published set, taken under the sequence. A reader
 * wanting one of them goes through this too: the pointer alone names a
 * buffer, and with two of them the buffer a stale pointer names is the one
 * the next writer fills (cred.c). */
struct cng_cred_ids {
    unsigned ruid, euid, suid, fsuid;
    unsigned rgid, egid, sgid, fsgid;
};
void cng_cred_ids(struct cng_cred_ids *out);
/* The published set's supplementary groups into out[CNG_NGROUPS_MAX], and its
 * ids into *ids when that is not NULL: the count, the list and the ids read as
 * one thing, since a setgroups on another thread publishes a whole new set
 * rather than editing this one. Returns the count. */
int cng_cred_groups(unsigned *out, struct cng_cred_ids *ids);
struct cng_cred_write {
    struct cng_cred *dst;
    unsigned long mask;
};
struct cng_cred *cng_cred_write_begin(struct cng_cred_write *w);
void cng_cred_write_end(struct cng_cred_write *w, int commit);
extern const char *cng_g_exe_guest;

/* Show setuid/setgid *executables* as owned by root (uid/gid 0), and — on exec —
 * elevate the fake identity's effective id to 0. This is what lets a setuid-root
 * binary such as `su` gain root under a non-root fake id. Both imply --fake-id
 * (the credential subsystem they depend on). See cng_exec_vis_* / cng_cred_exec. */
extern int cng_g_setuid_root;
extern int cng_g_setgid_root;

/* File-type / set-id mode bits: the fake-id ownership fixups test for a regular
 * file, the -w/--work-dir check for a directory. */
#define CNG_S_IFMT  0170000u
#define CNG_S_IFLNK 0120000u
#define CNG_S_IFREG 0100000u
#define CNG_S_IFDIR 0040000u
#define CNG_S_ISUID 0004000u
#define CNG_S_ISGID 0002000u
#define CNG_S_IXGRP 0000010u

/* Seed the live credential set from cng_g_fake_uid/gid (r=e=s=fs, no groups).
 * Call once cng_g_fake_uid/gid (and cng_g_host_uid/gid) are set. */
void cng_cred_seed(void);

/* Establish the fake identity at startup from the real invoking id: record it as
 * the stat-remap source, and — when no id was requested explicitly (the identity
 * is only implied by --setuid-root/--setgid-root) — default the fake id to it
 * rather than 0:0, then seed the live set. Called once by cng_run. */
void cng_cred_setup(unsigned host_uid, unsigned host_gid);

/* setuid/setgid-on-exec against the fake credential set, in two steps: what the
 * mode of `host` (the ELF being exec'd) asks for, judged by the thread that
 * asks for the exec, whose no_new_privs decides whether the bits count at all;
 * and the commit, on the thread that carries the exec. A set-id regular file
 * gives the effective, saved and fs id its visible owner/group — root's under
 * --setuid-root/--setgid-root (see cng_exec_vis_*). The first is asked with no
 * fake identity too: the bits also decide the new program's personality. */
struct cng_exec_ids {
    int setuid, setgid;  /* the bits count */
    unsigned euid, egid; /* ...and what they give */
};
void cng_cred_judge(const char *host, struct cng_exec_ids *x);
void cng_cred_exec(const struct cng_exec_ids *x);

/* ---- de_thread (execve.c) ---- */
/* Is `si` one of our thread-directed requests (a SIGSYS with SI_DETHREAD and
 * our magic)? CNG_DT_DIE / CNG_DT_EXEC, else 0. */
int cng_dethread_request(const cng_siginfo_t *si);
#define CNG_DT_DIE  1
#define CNG_DT_EXEC 2
/* Is a sibling's exec killing this thread right now? Then whatever SIGSYS it
 * takes is taken for the request, which that SIGSYS may have displaced. */
int cng_dethread_doomed(void);
/* Exit as a thread the kernel's de_thread kills. */
__attribute__((noreturn)) void cng_dethread_die(void);
/* One of the waits that install a signal mask of their own (rt_sigsuspend,
 * rt_sigtimedwait, ppoll, pselect6, epoll_pwait[2])? Trapped when they carry
 * a mask, so SIGSYS can be taken out of it. */
int cng_is_masked_wait(long nr);
/* The errno a wait answers whose signal set is refused with `err`: the
 * timeout's own where the kernel reads that one first. */
long cng_wait_refusal(long nr, const long *a, long err);
/* In a fork child: nothing another thread of the parent had in flight. */
void cng_exec_fork_child(void);
/* Is an exec a sibling planned waiting for the leader to carry it? */
int cng_exec_pending(void);
/* Carry it, from a signal frame: the frame is rewritten to enter the new
 * program and 1 is returned. 0 with the frame untouched when there was nothing
 * to carry after all (another thread took it, or the request was spurious). */
int cng_exec_takeover_frame(struct cng_ucontext *uc);

/* Emulate a credential syscall (get/set uid/gid family, groups, capabilities)
 * against cng_g_cred. Only the first three args are consumed by any of them;
 * the rest are forwarded for the (rare) non-faking re-issue path. */
long cng_cred_handle(long nr, long a0, long a1, long a2, long a3, long a4,
                     long a5);

/* True when a fake identity is active AND its effective uid is 0: root's DAC
 * bypass applies (ownership/mode changes and denied access() checks are faked,
 * and a refused path call is retried with the owner bits lent). Reads the
 * published set (cred.c). */
int cng_fake_root(void);

/* Remap a host-side owner for stat results: a file owned by the real invoking
 * user is shown as owned by the fake id; every other owner passes through. A
 * no-op unless a fake identity is active. */
static inline unsigned cng_remap_uid(unsigned u) {
    return (cng_g_fake_id && u == cng_g_host_uid) ? cng_g_fake_uid : u;
}
static inline unsigned cng_remap_gid(unsigned g) {
    return (cng_g_fake_id && g == cng_g_host_gid) ? cng_g_fake_gid : g;
}

/* Visible owner/group of a file with mode `mode`: a setuid/setgid *regular* file
 * is shown as owned by root (0) when the matching --setuid-root/--setgid-root is
 * set — so setuid-root binaries like `su` appear (and, on exec, act) as root;
 * otherwise the plain host->fake remap applies. Set-gid takes group execute as
 * well: without it the bit is the old mandatory-locking mark, and no exec
 * honours it (bprm_fill_uid). */
static inline unsigned cng_exec_vis_uid(unsigned u, unsigned mode) {
    if (cng_g_setuid_root && (mode & CNG_S_ISUID) &&
        (mode & CNG_S_IFMT) == CNG_S_IFREG)
        return 0;
    return cng_remap_uid(u);
}
static inline unsigned cng_exec_vis_gid(unsigned g, unsigned mode) {
    if (cng_g_setgid_root && (mode & CNG_S_ISGID) && (mode & CNG_S_IXGRP) &&
        (mode & CNG_S_IFMT) == CNG_S_IFREG)
        return 0;
    return cng_remap_gid(g);
}

/* Emulate execve/execveat in-process: load the new program, build its stack,
 * and rewrite the signal context (pc/sp/regs) to enter it — so the seccomp
 * filter and SIGSYS handler survive (a real execve would wipe them). On failure
 * it sets the return register to -errno and returns (normal execve semantics). */
void cng_emulate_execve(struct cng_ucontext *uc, int dirfd, const char *path,
                        char **argv, char **envp, int flags);

struct cng_loaded; /* cng/loader.h */

/* The address space of the program an emulated execve replaces.
 *
 * cng_exec_generation names the mappings the loader has just made for the
 * program now entering — its image, its interpreter's, and its stack — and
 * retires the outgoing generation's. cng_exec_reap hands the retired ones back;
 * it is deferred to the next dispatched syscall because the SIGSYS tier returns
 * into the new program through a signal frame that lives on the outgoing stack.
 * Both are no-ops until an exec has actually retired something. See the block
 * comment in monitor/execve.c for what this does and does not cover. */
void cng_exec_generation(const struct cng_loaded *prog,
                         const struct cng_loaded *interp,
                         unsigned long stack_lo, unsigned long stack_len);
void cng_exec_reap(void);

/* The guest's program break, kept apart from the kernel's, which is the host
 * libc's heap (brk.c). cng_brk_place gives a program just loaded the break
 * the kernel would; cng_brk is the syscall; cng_brk_extent says where the
 * heap is (start_brk and the break), 0 before any program is placed. */
struct cng_loaded;
void cng_brk_place(const struct cng_loaded *prog);
long cng_brk(unsigned long brk);
int cng_brk_extent(unsigned long *start, unsigned long *cur);

/* Record / forget a POSIX timer the guest created. A real execve deletes them
 * all, and nothing enumerates a process's timers, so the dispatcher hands over
 * every id as it is created (see cng_exec_reset). */
void cng_timer_note(int id);
void cng_timer_forget(int id);

/* Record / forget the calling thread's rseq registration. A real execve drops
 * it with the address space; ours has to unregister it, which takes the exact
 * area, length and signature, so the dispatcher hands them over as the guest
 * registers (see the table in execve.c). */
/* The state a libc's startup leaves that the kernel's execve would not hand the
 * guest's first program: caught dispositions, an alternate signal stack, the
 * libc's rseq registration (execve.c). Before anything of the monitor's is
 * installed. */
void cng_entry_reset(void);
void cng_rseq_drop_host(void);

/* Guest threads as the host's own (thread.c): a thread-making clone made as a
 * pthread that enters the guest with the trapping thread's registers `ur`,
 * FP/SIMD registers `fp` (a user_fpsimd_state), signal mask and thread
 * pointer -- the tid, or -errno; whether this thread's exit unwinds to its
 * start routine (a guest thread of ours that is not the leader), and the
 * unwind; the fork child's fix-up; the stacks of threads that are gone, given
 * back; the main thread's host context, from main(); sigaltstack for a
 * guest thread of ours (1 when answered, with the result in *ret); and
 * whether [lo, hi) holds a mark of memory the host's libc made for a thread
 * of ours (thread.c has which), for the exec's sweep to keep; and
 * set_tid_address, whose address may be ours to keep (thread.c). */
struct cng_ucontext;
struct cng_uregs;

/* vfork (vfork.c): the parent makes a box before the fork (the clone's flags,
 * the guest's `sp`, the child's tid word, the signal frame it returns through
 * or 0), and waits on it after until the child, `pid`, has execed or exited,
 * storing what the child wrote; 0 for no box is no wait.
 * The child of any fork says what it owes (0: nothing), and one with a box
 * hands its writes over: for good with `done`, at its exec or its exit. */
struct cng_vfbox;
struct cng_vfbox *cng_vfork_begin(unsigned long flags, unsigned long sp,
                                  unsigned long tidp,
                                  const struct cng_ucontext *uc);
void cng_vfork_child(struct cng_vfbox *b);
void cng_vfork_wait(struct cng_vfbox *b, int pid);
void cng_vfork_drop(struct cng_vfbox *b);
void cng_vfork_flush(int done);

long cng_thread_clone(const struct cng_uregs *ur, const void *fp,
                      unsigned long mask, unsigned long gtp, int *pt_event);
int cng_thread_exits_last(void);
int cng_thread_count(void); /* the guest's threads */
/* Their order, which is the kernel's of a process's threads: the first of them
 * but one, and how far on from the calling one, `self`, another is (thread.c). */
long cng_thread_first(long but);
unsigned cng_thread_walk(long self, long tid);
void cng_thread_alone(void);
int cng_thread_unwinds(void);
void cng_thread_exit(void) __attribute__((noreturn));
void cng_thread_fork_child(void);
/* Around a fork: from the one to the other no other thread is inside the host's
 * libc, and no signal is taken, an exec's request included (thread.c). */
unsigned long cng_thread_fork_begin(void);
void cng_thread_fork_end(int child, unsigned long was);
void cng_thread_reclaim(void);
void cng_thread_main(unsigned long tp, unsigned long x18);
long cng_host_fork(void);
void cng_thread_warmup(void);
int cng_thread_altstack(struct cng_ucontext *uc, const void *uss, void *uoss,
                        long *ret);
int cng_thread_host_mark(unsigned long lo, unsigned long hi);
long cng_thread_tid_address(unsigned long addr);
/* A thread of ours on its way in or out, or in a fork, which holds SIGSYS off
 * meanwhile: an exec's de_thread waits for it instead of giving it up
 * (thread.c). */
int cng_thread_unsettled(long tid);
/* This thread's scratch slot, given up for good: the thread is leaving
 * through no frame of ours (sigsys.c). */
void cng_scratch_gone(void);
void cng_scratch_release(long tid);
/* The FP/SIMD registers of a signal frame, as a user_fpsimd_state. */
void cng_frame_fpsimd(const struct cng_ucontext *uc, void *out);
void cng_rseq_note(unsigned long area, unsigned long len, unsigned int sig);
void cng_rseq_forget(void);
/* The calling thread's area and its length, 0 and 0 for none. */
unsigned long cng_rseq_area(unsigned long *len);
/* Across a trapped fork: the forking thread's entry, sampled before the clone,
 * is the one the child inherits and re-keys to its own tid. */
int cng_rseq_fork_prepare(void);
void cng_rseq_fork_child(int keep);

/* Close every FD_CLOEXEC descriptor, as a real execve would (emulated execve
 * does not, so fork/exec launchers' O_CLOEXEC notify pipes must be closed here
 * or the parent blocks). Exposed for testing. */
void cng_close_cloexec(void);

/* Emulate one syscall: translate path args, re-issue via the gate, return the
 * kernel result. `trapped` says how the call got here; the filter trapped it in
 * every case (a syscall reaching `default` was then trapped by Android =>
 * emulate ENOSYS). Under fake root, a path call the host refuses with
 * EACCES is made again with root's DAC bypass lent to the inode that refused it
 * (dac_bypass in dispatch.c).
 *
 * The last two values exist because the SIGSYS handler runs with every signal
 * masked, and a call that blocks in there cannot be interrupted by anything
 * but SIGKILL — not a guest's SIGTERM, not a ^C, not a ptrace attach. The
 * handler passes CNG_DISP_HANDLER, which lets the dispatcher answer a call that
 * can block with one of the CNG_EBOUNCE_* codes below instead of making it, and
 * the handler then runs the call from guest context (sigsys.c, the bounce).
 * CNG_DISP_BOUNCED is that dispatch, made again from there. */
#define CNG_DISP_TRAP    1 /* a trap, answered inside the handler */
#define CNG_DISP_HANDLER 2 /* ...from the handler, which can bounce it */
#define CNG_DISP_BOUNCED 3 /* a trap dispatched from guest context */
long cng_dispatch(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                  int trapped);

/* What a CNG_DISP_HANDLER dispatch answers instead of making a call that can
 * block, as negative values. Internal: in the kernel's own range of codes that
 * never reach user space (ERESTARTSYS is 512), and none of them ever does. */
#define CNG_EBOUNCE_RAW  540 /* run the guest's call itself, as it stands */
#define CNG_EBOUNCE_DISP 541 /* run this whole dispatch from guest context */
#define CNG_ERESTART     542 /* make the call again from its svc: a ptrace kick
                              * is pending, and it has to land in guest code */
#define CNG_ESIGCUT      543 /* a wait the handler polls, cut short by a signal
                              * the guest takes: the kernel's ERESTARTSYS, made
                              * again or EINTR by that signal's disposition */

struct cng_uregs;

/* The dispatch of a trapped call the handler moved into guest context
 * (CNG_EBOUNCE_DISP): `r` is the guest's register file, saved below its stack
 * by the handler, `nr` the call (a tracer may have redirected it), `owed` 1 when
 * the handler reported the entry stop and the exit stop is this dispatch's to
 * give. Writes the result into r->x[0]. It runs on a stack of ours already
 * (rt/gate.S, cng_bounce_dispatch), `gsp` the guest's stack pointer it left
 * (0: it runs in place, on the guest's stack), and `fpsave` the guest's
 * FP/SIMD registers as the call left them, a struct user_fpsimd_state that
 * the gate loads back before the guest has them again. */
void cng_dispatch_bounced(struct cng_uregs *r, long nr, int owed,
                          unsigned long gsp, void *fpsave);

/* A dispatch in progress from guest context — a bounced one — as a ptrace
 * stop taken inside it has to see it: the guest's
 * registers, which hold the call's arguments until `done`, and its result
 * after. Kept per thread, innermost first (a guest handler can run on top of a
 * dispatch that is blocked, and make calls of its own), by cng_run_bounced. A
 * stop inside the dispatch reports these instead of the monitor's own, and a
 * tracer that changes them there `abandon`s the call: its result is dropped
 * and the thread resumes with the registers the tracer left. `owed` is the
 * exit stop the dispatch owes its tracer. A call abandoned at the entry stop
 * of its own restart (the tracer resumed with PTRACE_SYSCALL, and changed it
 * there) is `entered` already, with `nr` the number to make, -1 for one the
 * tracer cancelled. `gsp`, when set, is a stack pointer on the guest's own
 * stack for the blocking call the dispatch makes (reissue in dispatch.c): a
 * guest handler that runs while it blocks is then delivered there, as for a
 * call of its own, and not onto the scratch stack -- the guest's sp where the
 * gate switched stacks, below the bounce record. `fpsave` is where the
 * guest's FP/SIMD registers are while the dispatch spends them: loaded for
 * that call and saved again after it, and the FP/SIMD state a ptrace stop
 * inside the dispatch reads and writes. `orig_x0` is x0 as the
 * trap found it, before the entry stop, which a restart starts from;
 * `reissuing` is set while the dispatch makes the guest's call itself
 * (reissue_svc), where a signal cuts the call short rather than waiting for
 * it; `sigcut` says one did, and the call is to be made again from its svc
 * once the signal has been taken (cng_pt_signal_frame), not here; `held`
 * the signals a tracee's handler put back pending and blocked, to be taken
 * once the call is over (cng_pt_dispatch_end). */
struct cng_gframe {
    struct cng_uregs *r;
    struct cng_gframe *prev;
    int done;
    int abandon;
    int owed;
    int entered;
    long nr;
    unsigned long gsp;
    void *fpsave;
    unsigned long long orig_x0;
    int reissuing;
    int reissued;          /* ...and has made it */
    int sigcut;
    long cutcode;          /* sigcut: what the kernel's call came back with */
    unsigned long held;    /* signals held back for the end of the call */
};
/* The innermost one on this thread, or 0. */
struct cng_gframe *cng_gframe_cur(void);

/* A trapped clone (the process-making kinds), answered in the guest's register
 * frame rather than by return value: CLONE_VM|CLONE_VFORK become a COW fork,
 * the result lands in x0 and — in the child — the caller-supplied child stack
 * in sp, for the handler's exit to install. */
void cng_clone_convert(struct cng_uregs *ur, const struct cng_ucontext *uc);

/* One-shot-per-number diagnostic for a syscall we emulate away (ARM64EMU_NATIVE_DEBUG). */
void cng_note_blocked(int nr);

/* Verbose diagnostic (set by ARM64EMU_NATIVE_DEBUG=1): log intercepted syscalls whose
 * result is an error other than ENOENT, with the path where available. */
extern int cng_g_debug;

/* arm64emu's OWN (host) environment, stashed at startup for the few places that
 * need an env lookup after argv/envp are out of reach (procreg.c's shared_dir,
 * the CNG_* knobs). Never the guest's: the guest gets a clean environment built
 * from -E/--env (see cng_run), and the two must not be confused — a CNG_* knob
 * is read from here, an -E entry is only ever handed to the guest. */
extern char **cng_g_host_envp;

/* openat2(2)'s scoping constraints, carried into the walk that translates the
 * path. The guest asked for them against ITS namespace, so they are answered
 * there and stripped before the call is re-issued: the rootfs prefix is not
 * part of the resolution the guest described, and RESOLVE_NO_XDEV means the
 * guest's own mount table (rootfs + binds + the /proc and /dev zones), which is
 * also what the synthesized /proc/self/mounts shows it. NULL for every other
 * caller but fake root's bypass — nothing else in the syscall table has these.
 *
 * RESOLVE_BENEATH and RESOLVE_IN_ROOT are here only for the resolutions that
 * have to be walked: they scope the whole lookup to a dirfd, which the kernel
 * applies exactly, so the call is handed over untranslated wherever the guest's
 * namespace has nothing to add under that directory. Where it does — a bind
 * mount, the /proc or /dev zone — the kernel would resolve in the host's view
 * of that subtree, so the walk happens here and the scope is applied with it
 * (see cng_scope_needs_walk and the openat2 case in dispatch.c) — as it is for
 * every scoped call where the host cannot issue openat2 and the call is
 * emulated. `scope` is the
 * dirfd's own guest path: with IN_ROOT it is the root an absolute name, an
 * absolute symlink target and a `..` run are all measured against; with
 * BENEATH each of those is -EXDEV instead. */
struct cng_res_limit {
    unsigned no_symlinks : 1;   /* RESOLVE_NO_SYMLINKS: magic links included */
    unsigned no_magiclinks : 1; /* RESOLVE_NO_MAGICLINKS */
    unsigned no_xdev : 1;       /* RESOLVE_NO_XDEV */
    unsigned beneath : 1;       /* RESOLVE_BENEATH */
    unsigned in_root : 1;       /* RESOLVE_IN_ROOT */
    const char *scope;          /* guest dir BENEATH/IN_ROOT are anchored at */
    const char *xdev_base;      /* guest dir the walk starts in (0 = its base) */
    /* Not openat2's: what fake root's walk does at a directory it cannot get
     * past, on the way to a ".." (dir_passable in dispatch.c). */
    unsigned lax : 1;           /* go on, as if it had been searched */
    char *refused;              /* [CNG_PATH_MAX], or 0: its host path */
    char *canon;                /* [CNG_PATH_MAX], or 0: the canonical guest name
                                 * the walk came out at, left alone where it
                                 * came out at none (a /proc link) */
};

/* Resolve a guest path to a host path, following symlinks within the guest
 * (absolute link targets re-rooted into the rootfs). deref_final follows the
 * last component's own symlink. Returns 0/-errno, the kernel's own for a name
 * that leads nowhere: nothing is to be tried in its place. Uses cng_g_fs +
 * readlink. The _lim form applies an openat2 constraint set on the way; `lim`
 * may be 0, which is what cng_resolve passes. */
int cng_resolve(const char *path, int deref_final, char *out, size_t outsz);
int cng_resolve_lim(const char *path, int deref_final, char *out, size_t outsz,
                    struct cng_res_limit *lim);

/* Shebang nesting and the room of a #! word, as the emulated execve keeps
 * them (execve.c, which says where the bound is from). */
#define CNG_SHEB_MAX  5
#define CNG_SHEB_WORD 256

/* A #! line as fs/binfmt_script.c parses one, from the header `hdr` of a file
 * (`n` bytes read, in a buffer of 256): 0 when it is no script; 1 with the
 * interpreter and the optional argument copied into `interp` and `arg`
 * (CNG_SHEB_WORD each), *hasarg saying whether there is one; -ENOEXEC for a
 * line that names no interpreter, or one the buffer cuts. The emulated execve
 * follows a chain with it, and the tier's entry the first program's (run.c). */
int cng_shebang(char *hdr, long n, char *interp, char *arg, int *hasarg);

/* Resolve (dirfd, path) to a HOST path: absolute names and AT_FDCWD through the
 * rootfs, a real dirfd through the guest path it names — so a relative name is
 * contained exactly as an absolute one is. `deref` follows the final component's
 * own symlink. Returns 0 or the -errno of a name that leads nowhere. */
int cng_resolve_at(long dirfd, const char *path, int deref, char *out,
                   size_t sz);

/* The same for a name to be made, against the cwd: the directory it is in is
 * resolved, and it stands in `out` as the kernel is to judge it, unfollowed,
 * with the slash the guest put after it, or as "." where it is no name at all
 * (cng_path_last; dispatch.c has the story). Returns 0 or -errno. */
int cng_resolve_parent(const char *path, char *out, size_t sz);

/* The errno a bind(2) of the name at `host` earns for a :ro bind over it, or 0
 * where there is none. */
long cng_ro_bind(const char *host);

/* The fd behind a host path that names one of the calling thread's own
 * descriptors ("/proc/self/fd/<n>" and its thread-self / own-pid spellings, a
 * thread's number among them), else -1: not for the ended main thread's, which
 * has none, nor for a table that is another thread's own. */
int cng_proc_self_fd(const char *host);

/* What the monitor reads of its own process in the host's /proc, by name.
 *
 * "/proc/self" is the process's main thread, whichever thread asks, and what
 * is under it is that one's: its descriptors, its directory, its memory. The
 * other threads' are the same ones only as long as they share them -- one made
 * without CLONE_FILES, or that has unshared them, has a table of its own, and
 * a link read in the wrong table names another file, where the resolver takes
 * that name's word for what it has opened -- and as long as the main thread is
 * there: one that calls exit(2) while others run (main() ending in
 * pthread_exit) is a zombie from then on, with nothing left, and no name under
 * /proc/self leads anywhere.
 *
 * So each thread names its own entries: under "/proc/<tid>", which the kernel
 * finds for a thread as it does for a process, and at no more cost than the
 * walk through self's link -- or, where the /proc here belongs to another pid
 * namespace than the process and numbers it otherwise, under
 * "/proc/thread-self" (3.17). That is from the first thread the process makes
 * (cng_own_threads, called before there is one, so no name is in use at the
 * change); a process of one thread, as a fork child is one, goes by
 * "/proc/self".
 *
 * cng_own_name puts "<the directory>/<leaf>" into `out`, cng_own_fd the link of
 * descriptor `fd`: names for a call made there and then, by this thread. */
void cng_own_name(const char *leaf, char *out, size_t sz);
void cng_own_fd(long fd, char *out, size_t sz);
void cng_own_threads(void);

/* A thread has a descriptor table of its own from here on: cng_own_split says
 * whether one has. The main thread has called exit(2) and is about to go, others
 * staying: cng_own_ended says whether it has gone, the zombie a kernel leaves of
 * it being there (cng_proc_ended has the use). The calling thread is the only
 * one, a fork child's or an exec's, which is a process with a main thread
 * again. */
void cng_own_table(void);
int cng_own_split(void);
void cng_own_leader_exits(void);
int cng_own_ended(void);
void cng_own_alone(void);

/* May "/proc/self/fd" show another table than the calling thread's: one of its
 * own, or none, the main thread's being gone or going? */
int cng_own_apart(void);

/* The task whose entries a canonical /proc name is among: the main thread's for
 * "self" and for a process's number, the caller's for "thread-self", a thread's
 * for its own number and below "task/<tid>/". 0 where it is under none. */
int cng_proc_task(const char *canon);

/* ...and has that one ended: is it a zombie, the main thread of a process whose
 * others go on, or a whole process's waiting to be reaped? What there is to
 * read under the name is then the kernel's to say -- nothing, in a way of its
 * own for each file, and links that lead nowhere -- where the monitor would
 * answer for the program that is still running, or that was. */
int cng_proc_ended(const char *canon);

/* Which route a scoped openat2 (RESOLVE_BENEATH / RESOLVE_IN_ROOT) has to take
 * for `dirfd`: 1 when the guest's own namespace has something to say under that
 * directory — a bind mount at or below it, or the /proc or /dev zone on the
 * same branch — so the resolution must be walked here with the scope applied;
 * 0 when the kernel's scoped resolution of the guest's own name is exactly
 * right, which is what it is then handed. `gdir` comes back with the dirfd's
 * guest path (the scope) whenever there is one — always when the answer is 1 —
 * and empty where there is none (no descriptor, or one on no directory), which
 * an emulated openat2, walking every scope, has to tell apart. -1 when the
 * dirfd names a directory the guest has no name for at all — one from outside
 * the view — which the caller refuses. */
int cng_scope_needs_walk(long dirfd, char *gdir, size_t sz);

/* Descriptors and the guest view. A descriptor that names a directory the
 * guest has no name for — outside the rootfs, the binds and the /proc and /dev
 * zones — is never let into its table: cng_fd_admit closes such a descriptor
 * and returns 0 (1 for anything else, which is left alone), and
 * cng_fds_sanitize runs it over everything the launcher handed down, once,
 * before the first program is loaded. See the definitions for why a file is
 * let in and a directory is not. */
int cng_fd_admit(int fd);
void cng_fds_sanitize(void);
/* --keep-fds: the descriptors above 2 the launcher left are the guest's to
 * inherit (cng_fds_sanitize closes them otherwise). --host-keyring: the key
 * syscalls reach the host (seccomp.c answers them ENOSYS otherwise). */
extern int cng_g_keep_fds;
extern int cng_g_host_keyring;

/* The guest name of a host directory the kernel reported (a /proc/self/fd
 * readback, a getcwd): inside the view, or one of the two zones. 0/-1 — and
 * -1 is a directory the guest has no name for, which every caller refuses. */
int cng_host_dir_guest(const char *hdir, char *gdir, size_t sz);

/* The identity of the file behind a descriptor of ours, for the descriptors
 * kept across guest syscalls: close(2) is not trapped, so the guest can close
 * one and be handed the number back for a file of its own, and every later use
 * of the number has to check that it still names our file. The inode number
 * alone is not that check — it is per filesystem, and a guest file on another
 * one carries the same number as freely as a memfd or a socket does — so the
 * device goes with it. cng_fdid_of records the pair (0/-1); cng_fd_is answers
 * whether `fd` still names it, and 0 for a number that is closed. */
struct cng_fdid {
    unsigned long dev, ino;
};
int cng_fdid_of(int fd, struct cng_fdid *id);
int cng_fd_is(int fd, const struct cng_fdid *id);

/* Serve an open the host refused (`err`) on a path naming one of our own fds,
 * from that descriptor: a duplicate when the inode grants the access anyway
 * (a non-DAC refusal, e.g. SELinux on a memfd) and the description's access
 * mode is the one asked for, or a mode-borrowing reopen under fake-root.
 * Returns the new fd, or `err`. */
long cng_fd_reopen(const char *host, long flags, long mode, long err);

/* The script a #! exec ran from one of our fds (`fd`, or -1 for none): the one
 * descriptor whose refused O_RDONLY reopen cng_fd_reopen still answers with a
 * duplicate of a wider description, because the interpreter it was handed to
 * only reads it. Set by every exec's commit. */
void cng_fd_reopen_script(int fd);

/* Is a guest byte range safe to dereference from the handler? Every signal but
 * SIGSYS is masked there, so a SIGSEGV on a bad guest pointer is unblockable and
 * kills the guest where a real kernel would have answered -EFAULT. Ask before
 * dereferencing anything the guest handed us and return -EFAULT on 0. The write
 * form zeroes the range it validates, so use it immediately before filling the
 * buffer. Both answer 1 when they cannot ask (see uaccess.c). */
int cng_user_readable(const void *p, unsigned long n);
int cng_user_writable(void *p, unsigned long n);

/* Settle which probe mechanism this host supports, returning 1 for the
 * process_vm_* pair and 0 for the memfd fallback. Called once at monitor
 * install so the question is never asked from inside the SIGSYS handler, where
 * a refused syscall would need nested delivery to be survivable. */
int cng_uaccess_probe_setup(void);

/* Length of a guest string / entry count of a guest pointer vector, measured
 * out of a copy so that neither the walk nor its answer can be raced. Returns
 * the count, -EFAULT when it runs off readable memory, or -E2BIG when `max`
 * passes with no terminator — the same two answers execve(2) gives for the same
 * inputs. A caller that then wants the bytes must take its own copy
 * (cng_user_strcopyin); the length alone says nothing about what is there now. */
long cng_user_strlen(const char *s, unsigned long max);
long cng_user_veclen(char *const *v, unsigned long max);

/* Move guest bytes rather than probe-then-touch them: where the probes above
 * only answer whether a range can be reached, these carry it, so nothing is
 * touched twice and a range that goes away mid-copy is -EFAULT instead of a
 * fault inside the handler (see uaccess.c). copyin takes guest memory into
 * ours, copyout puts ours into the guest's; both return 0 or -EFAULT.
 * cng_user_strcopyin returns the string length excluding the terminator, or
 * -E2BIG when `cap` bytes hold none. Prefer these to the probes wherever the
 * bytes are actually going to move. */
long cng_user_copyin(void *dst, const void *src, unsigned long n);
long cng_user_copyout(void *dst, const void *src, unsigned long n);
/* The two for memory that is only to be looked at, and for a guest's own
 * process_vm_readv/writev: the hole under a stack is -EFAULT on a kernel whose
 * GUP does not grow one, where the copies above grow it as a system call's do. */
long cng_user_lookin(void *dst, const void *src, unsigned long n);
long cng_user_lookout(void *dst, const void *src, unsigned long n);

/* The guest's own no_new_privs bit, which is per task and not per process (see
 * dispatch.c). The getter is also how a trapped fork samples the value its
 * child inherits, which the child then installs with cng_nnp_fork_child. */
int cng_nnp_get(void);
void cng_nnp_fork_child(int val);
/* The calling task's bit is `val`: a new thread's, which is its creator's
 * (thread.c), and the leader's that carries another thread's exec, which is
 * that thread's (execve.c). */
void cng_nnp_adopt(int val);
long cng_user_strcopyin(char *dst, const char *src, unsigned long cap);

/* Ambient-seccomp block-list: cng_blocked[nr] != 0 means Android blocks that
 * syscall, so dispatch emulates ENOSYS instead of re-issuing it — or, for the
 * few with an answer of their own (accept, the uid/gid setters), gives that.
 * Populated by cng_probe_blocked() at startup, before the first path lookup
 * (a no-op result off Android): until then nothing is marked, and a call the
 * ambient filter refuses ends the process. */
#define CNG_NR_MAX 512
extern unsigned char cng_blocked[CNG_NR_MAX];
void cng_probe_blocked(void);
/* ARM64EMU_SETID_FORCE_DENY=1: take the uid and gid setters Android's app filter refuses
 * as refused here too — marked blocked after the probe, and trapped by our own
 * filter so they reach the dispatcher as that filter's trap would deliver them
 * (cred.c). */
extern int cng_g_setid_deny;
extern const int cng_setid_deny_nrs[];
extern const int cng_setid_deny_n;
/* ARM64EMU_OPENAT2_FORCE_DENY=1: take openat2 as refused by an ambient filter, as
 * Android's refuses it — marked blocked after the probe, so the native tier never
 * issues it on its own behalf and a guest's openat2 is emulated (dispatch.c).
 * Our own filter traps the number already: it is a path syscall. */
extern int cng_g_openat2_deny;
/* ARM64EMU_PATHFAST_OFF / ARM64EMU_PATHFAST_VERIFY: the resolver's optimistic
 * route never taken, or taken and checked against the walk (dispatch.c, "the
 * optimistic route"). The emulator tier's knobs, of the same names. */
extern int cng_g_pathfast_off;
extern int cng_g_pathfast_verify;

/* Is a signal pending that the guest would take delivery of, judged against the
 * mask of the frame `uc` will restore (NULL from guest context, which has no
 * frame and whose live mask is the guest's) and against dispositions: a signal the
 * guest ignores, or one that is discarded at the default (SIGCHLD and its kind),
 * is not an interruption. cng_sig_deliverable() (sysvipc.h) finds the frame
 * itself. Implemented in sigsys.c, which owns it. */
int cng_sig_deliverable_in(const struct cng_ucontext *uc);
int cng_sig_restarts(const struct cng_ucontext *uc, long code);
/* ...and for a wait made inside the SIGSYS handler (`uc` its frame, 0 for
 * none, which is then never one): is a ptrace kick queued that the frame's mask
 * would let in? The kick is masked in the handler like everything else, so a
 * wait that will not end by itself has to end for it, with CNG_ERESTART: a
 * thread asleep in one could not be attached to. _waiting finds the frame
 * itself. */
int cng_sig_kick_pending(const struct cng_ucontext *uc);
int cng_sig_kick_waiting(void);

/* The frame a handler of ours last returned this thread to the guest with,
 * noted (cng_sig_note_return) and asked about (cng_sig_returned_to): a ptrace
 * request carried by SIGSYS that lands on that very frame was not delivered
 * over a trap it displaced, since a handler of ours answered that trap. */
void cng_sig_note_return(const struct cng_ucontext *uc);
int cng_sig_returned_to(const struct cng_ucontext *uc);
/* A ptrace request carried by SIGSYS left for the handler it landed in
 * (sigsys.c, sigsys_kick): 1, and it is cleared, when there is one. */
int cng_sig_take_deferred(void);
/* Mark (d = 1) and unmark (d = -1) this thread as doing a handler of ours'
 * own work, where a request carried by SIGSYS is left for later. Never across
 * a guest's handler, which may siglongjmp out and leave the mark behind. */
void cng_sig_in_handler(int d);
/* A fork's child, before anything else: the forking thread's scratch slot,
 * found under the parent's tid `ptid`, is this thread's now, at the same
 * index; the parent's other threads' are given back (sigsys.c). */
void cng_sig_fork_child(long ptid);
/* Around a fork (dispatch.c, cng_clone_convert): the forking process marks
 * itself before it forks (cng_sig_fork_begin), and its child unmarks the
 * copy once its fork hooks have run (cng_sig_fork_end). Until then a ptrace
 * request carried by SIGSYS is left for later in the child (sigsys.c,
 * sigsys_kick). */
void cng_sig_fork_begin(void);
void cng_sig_fork_end(void);
/* Set once the SIGSYS handler has taken a trap out of guest code: the filter
 * is live (it is not under qemu-user, which installs it and ignores it). */
extern int cng_g_traps_live;
/* Does the calling task carry the tracee's filter, which traps every call?
 * Asked of the kernel with a call the base filter lets through, made outside
 * the gate and answered by the handler without dispatching it. 0 when the
 * answer cannot be had. */
int cng_sig_traceall_stacked(void);

/* What the guest's rt_sigprocmask asked for, as far as "every signal blocked"
 * goes, kept per thread (sigsys.c has the story): cng_sig_note_mask records it
 * from the emulated call, cng_sig_all_blocked reads it for another thread. The
 * exec's de_thread uses it to leave a thread that is unmapping its own stack. */
void cng_sig_note_mask(int how, unsigned long set);
int cng_sig_all_blocked(long tid);

/* Install a signal handler with our own rt_sigreturn restorer. Returns 0/-errno. */
int cng_sig_install(int signo, cng_sighandler_t h);

/* The handler address to install for `sig` to run `h` (sigsys.c): the entry
 * every handler of ours shares (hentry.S), which runs `h` on the host's
 * thread pointer and puts the interrupted one back after. Every handler of
 * ours is installed through this. */
void *cng_sig_entry(int sig, cng_sighandler_t h);

/* The interrupted thread pointer a handler of ours keeps, and gives back on
 * its way out: `tp` as the entry found it, whatever the handler leaves there
 * as it returns. `prev` is the one of an outer handler of ours on this thread
 * that this one interrupted (sigsys.c, cng_handler_run). The entry makes room
 * for 48 bytes of it. */
struct cng_tps {
    unsigned long tp;
    struct cng_tps *prev;
    unsigned long host; /* the thread pointer the handler runs on */
    const void *uc;      /* the frame it was entered with */
    unsigned long again; /* the svc of a sleep to go on with after, or 0 */
    int how;             /* ...and how: CNG_AGAIN_* */
    int hold;            /* requests by SIGSYS are held off (ptrace.c) */
};
_Static_assert(sizeof(struct cng_tps) == 48, "monitor/hentry.S has room for it");

/* The rest of a sleep (sigsys.c has the story). _can_again: could the innermost
 * handler of ours on this thread, entered with the frame `uc`, go on with a
 * sleep it cut short once it is over? _again: it is to, for the one whose svc
 * is at `svc`, if that is still where the frame is then. */
#define CNG_AGAIN_QUIET 1 /* nobody is shown a stop for it */
#define CNG_AGAIN_OWED  2 /* ...and its call's entry stop was, its exit not */
int cng_sig_can_again(const struct cng_ucontext *uc);
int cng_sig_again(struct cng_ucontext *uc, unsigned long svc, int how);
/* The innermost handler holds requests off (ptrace.c, cng_pt_hold_requests), or
 * does not: what its end has to see to. 0 when there is no place to say so. */
int cng_sig_note_hold(int on);
/* How a handler of ours is left (hentry.S): by its frame (rec 0), less the bits
 * of sp in `arg`, or for the gate, with a record and the FP/SIMD registers,
 * which `arg` then is the address of. */
struct cng_leave {
    unsigned long rec, arg;
};
/* The innermost handler's slot on this thread (0: none) -- what the frame
 * it returns through resumes with, which an emulated execve sets to 0 -- and
 * the guest's own, which a tracer's NT_ARM_TLS reads and writes: the slot of
 * the handler that interrupted the guest, or the live register where no
 * handler of ours is running (a dispatch in guest context). */
unsigned long *cng_tp_slot(void);
unsigned long *cng_guest_tp_slot(void);
unsigned long cng_guest_tp(void);
void cng_guest_tp_set(unsigned long v);

/* Run the guest's handler `h` in the guest's context, from a handler of ours
 * entered with the frame `uc`, under `mask`. Every signal is blocked after. */
struct cng_ucontext;
void cng_sig_call_guest(void *h, int sig, cng_siginfo_t *si,
                        struct cng_ucontext *uc, unsigned long mask);

/* Run `fn(arg)` for a dispatch from guest context, already on the stack the
 * gate switched it to, with `f` (its r set) published as this thread's
 * innermost cng_gframe for as long as `fn` runs. cng_scratch_leave gives the
 * scratch stack back for a call that never returns. */
void cng_run_bounced(void (*fn)(void *), void *arg, struct cng_gframe *f);
void cng_scratch_leave(void);

/* A ptrace kick landed with `uc` inside one of the bounce stubs (sigsys.c):
 * put the frame back to the guest's own state, as if the call had not been
 * started (CNG_UNWIND_UNDONE: pc at the guest's svc, its arguments in x0..x5)
 * or as if it had returned (CNG_UNWIND_DONE: pc after it, x0 its result), so
 * that a stop taken on the frame shows the guest and a write to it is what the
 * thread resumes with. An undo puts back x0 as the trap found it (orig_x0),
 * which is what the kernel's restart is made with. `*owed` says an exit stop
 * is owed for the call, and `*rval` is the result the tracer should see there
 * (-ERESTARTSYS for an undo); `*nr` and `*ox`, when asked for, are the
 * call's number and its orig_x0, as the record has them -- the one record of
 * it for a thread that was attached in the call. With `stop` 0 nobody is to be
 * shown anything: an undo is made only for a wait for children, and for a
 * sleep that is to be gone on with, and a wait the kick alone ended is made
 * again where it stands. A sleep undone has an `*rval` of
 * -ERESTART_RESTARTBLOCK: what is left of it the kernel still has, and the
 * guest's svc would make the whole of it again (ptrace.c, pt_again).
 * CNG_UNWIND_NONE when `uc` is not in a stub, or was left in it. */
#define CNG_UNWIND_NONE   0
#define CNG_UNWIND_UNDONE 1
#define CNG_UNWIND_DONE   2
int cng_bounce_unwind(struct cng_ucontext *uc, int stop, int *owed, long *rval,
                      long *nr, unsigned long long *ox);
/* The record of the wait for children that the one recorded at `rec` was made
 * inside of, by a handler of the guest's; 0 for none. */
unsigned long cng_bounce_outer(unsigned long rec);

/* Does [lo, hi) touch a scratch stack? Asked by the exec reclaim, which
 * must not give a slot back as if it were the outgoing program's. */
int cng_scr_hit(unsigned long lo, unsigned long hi);
/* The i-th range of theirs, a stack with its guards or, with `frames`, the
 * signal frame a dispatch on one is running for, that the mapping [mlo, mhi)
 * has something of: 1, 0 where it has nothing, and -1 past the last. */
int cng_scr_range(int i, int frames, unsigned long mlo, unsigned long mhi,
                  unsigned long *lo, unsigned long *hi);
/* Is the signal frame `uc` on an alternate stack of the guest's: 1 with what of
 * that stack is not the guest's while the frame is in use. */
int cng_frame_alt(const struct cng_ucontext *uc, unsigned long *lo,
                  unsigned long *hi);

/* Core SIGSYS logic: given the trapped signal context and
 * info, either translate+dispatch the guest syscall, or — when the trap is
 * Android's seccomp filter blocking a syscall WE re-issued from the gate —
 * convert it to -ENOSYS. Writes the result into the context's x0. */
void cng_sigsys_body(struct cng_ucontext *uc, cng_siginfo_t *si);

/* Build and install the seccomp filter (traps the path syscall set, allows the
 * gate IP range, allows everything else). Returns 0 or -errno. */
int cng_install_seccomp(void);

/* Stack a second filter on the calling task when it becomes a ptrace tracee,
 * one that traps every syscall: a tracee must stop on all of them. It keeps
 * the gate allowlist. Filters cannot be removed, so it is installed at most
 * once per task (see cng_pt_arm_tracee). */
int cng_install_seccomp_traceall(void);

/* The data it puts in its RET_TRAP, which the kernel hands the handler as
 * si_errno: each trap says which filter caught it. Equal actions keep the
 * newest filter's data, so a task that carries the tracee's filter has every
 * trap tagged by it, and that is how a task that inherited one is known to
 * have it. A thread or a fork child created after its creator stacked one
 * carries the filter but none of the creator's per-task state, and until
 * the tag, the dispatcher answered every call it does not handle itself with
 * ENOSYS there, taking the trap for one an Android filter makes (cng_pt_note
 * _trap, ptrace.c). The base filter's traps carry none. */
#define CNG_TRAP_TAG_TRACEALL 0x7ace

/* The admission of the host's own code every filter starts with (seccomp.c):
 * one block of six per range, the ranges at most CNG_ADMIT_MAX, less up to two
 * for the section of ours that is to trap, and the reload after. */
#define CNG_ADMIT_MAX 12
#define CNG_SECCOMP_ADMIT_INSNS ((CNG_ADMIT_MAX + 2) * 6 + 1)
#define CNG_SECCOMP_TRACEALL_INSNS (24 + CNG_SECCOMP_ADMIT_INSNS)
struct sock_filter;
int cng_build_seccomp_traceall(struct sock_filter *f, int cap);

/* Upper bound on the filter's instruction count: prologue + the designed-ENOSYS
 * block + gate + the clone/prctl/ioctl/mmap/mprotect/mremap/wait/read blocks +
 * the held range's descriptor block (held.h) + one check per trapped syscall
 * + the two tail RETs. Raised from 128 for the
 * AF_UNIX and credential additions and from 256 for the :ro-by-descriptor ones
 * (M45), which put one check per mutating ioctl request into the ioctl block,
 * and from 320 for the terminal requests of a host with Android's policy;
 * the largest configuration (every optional set on, a :ro bind in the view)
 * has to leave room to spare, since the builder has no bounds check of its
 * own. The kernel's own
 * limit is 4096 instructions; the tail's per-syscall jump offset is a u8, which
 * stays valid while the trapped set is under 255. */
#define CNG_SECCOMP_MAX_INSNS (360 + CNG_SECCOMP_ADMIT_INSNS)

/* The ioctl requests a :ro bind refuses by descriptor (see uapi.h): the
 * filter traps them when the view has a :ro bind, the dispatcher answers them
 * for a descriptor under one (fd_ro). One table, so the two cannot disagree. */
extern const unsigned cng_ioctl_mnt_write[];
extern const int cng_ioctl_mnt_write_n;

/* Emit the filter into `f` (which must hold CNG_SECCOMP_MAX_INSNS entries) and
 * return its length, or -1 if the buffer is too small. Split out of the
 * install, which also simulates it (cng_seccomp_traps). */
struct sock_filter;
int cng_build_seccomp(struct sock_filter *f, int cap);

/* 1 if `nr` is in the designed-ENOSYS set: a syscall we must refuse because it
 * reaches the filesystem by a route the path traps cannot see (io_uring's SQE
 * ring, above all). The base filter answers these with RET_ERRNO on its own;
 * this is for a tracee's trap-everything filter, which traps them instead. */
int cng_denied_syscall(long nr);

/* Point the dispatcher at fs, install the SIGSYS handler, then the filter.
 * Returns 0 on success or a negative errno (EINVAL on a kernel before 3.5,
 * EACCES where policy forbids it). cng_run does not enter the guest on a
 * failure: nothing else would intercept its syscalls. */
int cng_install_monitor(struct cng_fs *fs);

#endif /* CNG_MONITOR_H */
