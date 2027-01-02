/* ptrace(2) protocol exerciser — the differential guest for tests/arm64emu/chroot/native/m18_ptrace.sh.
 *
 * The same source is built twice: as an AArch64 guest run under the native tier, and
 * for the host, run directly against the real kernel's ptrace. The two runs must
 * print the same lines, so everything printed here is protocol — stop kinds,
 * wait statuses, event codes, exit codes — and never an address, a pid or a
 * syscall count, all of which legitimately differ.
 *
 * Only the register file itself is architecture-specific, and it is confined to
 * the shim below: which register holds the syscall number, how a syscall is
 * cancelled at an entry stop, and what a breakpoint instruction looks like.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#define NT_ARM_SYSTEM_CALL 0x404

#ifndef PTRACE_SETOPTIONS
#define PTRACE_SETOPTIONS 0x4200
#endif
#ifndef PTRACE_GETEVENTMSG
#define PTRACE_GETEVENTMSG 0x4201
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#endif
#ifndef PTRACE_SETREGSET
#define PTRACE_SETREGSET 0x4205
#endif
#define PT_GET_SYSCALL_INFO 0x420e
#define PT_SYSCALL_INFO_ENTRY 1
#define PT_SYSCALL_INFO_EXIT  2
#define O_TRACESYSGOOD 0x01
#define O_TRACEFORK    0x02
#define O_TRACEVFORK   0x04
#define O_TRACECLONE   0x08
#define O_TRACEEXEC    0x10
#define O_TRACEEXIT    0x40
#define EV_FORK 1
#define EV_EXEC 4

#if defined(__aarch64__)
struct uregs {
    unsigned long long x[31], sp, pc, pstate;
};
#define R_SYSNO(r)     ((long)(r).x[8])
#define R_RET(r)       ((long)(r).x[0])
#define R_SETRET(r, v) ((r).x[0] = (unsigned long long)(long)(v))
#define R_PC(r)        ((r).pc)
#define R_SETPC(r, v)  ((r).pc = (unsigned long long)(v))
#define R_ARG1(r)      ((r).x[1])
#define NR_GETPID      172
#define NR_EXECVE      221
#define NR_OPENAT      56
#define NR_CLONE       220
#define BP_STEP_BACK   0 /* BRK leaves PC on the breakpoint itself */
typedef unsigned int bp_word;
#define BP_INSN ((bp_word)0xd4200000u) /* brk #0 */
#elif defined(__x86_64__)
struct uregs {
    unsigned long long r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8, rax, rcx,
        rdx, rsi, rdi, orig_rax, rip, cs, eflags, rsp, ss, fs_base, gs_base, ds,
        es, fs, gs;
};
#define R_SYSNO(r)     ((long)(r).orig_rax)
#define R_RET(r)       ((long)(r).rax)
#define R_SETRET(r, v) ((r).rax = (unsigned long long)(long)(v))
#define R_PC(r)        ((r).rip)
#define R_SETPC(r, v)  ((r).rip = (unsigned long long)(v))
#define R_ARG1(r)      ((r).rsi)
#define NR_GETPID      39
#define NR_EXECVE      59
#define NR_OPENAT      257
#define NR_CLONE       56
#define BP_STEP_BACK   1 /* INT3 leaves RIP one past the trap byte */
typedef unsigned char bp_word;
#define BP_INSN ((bp_word)0xcc) /* int3 */
#else
#error "unsupported architecture"
#endif

static int getregs(pid_t pid, struct uregs *r) {
    struct iovec io = {r, sizeof *r};
    return ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &io) == 0 ? 0 : -1;
}

static int setregs(pid_t pid, struct uregs *r) {
    struct iovec io = {r, sizeof *r};
    return ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &io) == 0 ? 0 : -1;
}

/* Cancel the syscall the tracee is stopped at its entry to. On arm64 the
 * in-flight number lives in its own regset — writing x8 back is ignored by the
 * kernel — while on x86-64 it is orig_rax in the main one. */
static int cancel_syscall(pid_t pid, struct uregs *r) {
#if defined(__aarch64__)
    int nr = -1;
    struct iovec io = {&nr, sizeof nr};
    (void)r;
    return ptrace(PTRACE_SETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &io) == 0
               ? 0
               : -1;
#else
    r->orig_rax = (unsigned long long)-1;
    return setregs(pid, r);
#endif
}

/* ---- reporting ---- */

static void show(int st) {
    if (WIFEXITED(st))
        printf("exited %d\n", WEXITSTATUS(st));
    else if (WIFSIGNALED(st))
        printf("killed %d\n", WTERMSIG(st));
    else if (WIFSTOPPED(st)) {
        int ev = st >> 16;
        if (ev)
            printf("event %d\n", ev);
        else
            printf("stop %d\n", WSTOPSIG(st));
    } else
        printf("status %#x\n", st);
}

static int wait_for(pid_t pid, int *st) {
    int r;
    do {
        r = waitpid(pid, st, 0);
    } while (r < 0 && errno == EINTR);
    if (r < 0) {
        printf("wait failed %d\n", errno);
        exit(1);
    }
    return r;
}

/* Wait for the child's first stop after PTRACE_TRACEME + a self-directed
 * SIGSTOP, which is where every scenario below starts. */
static void expect_first_stop(pid_t pid) {
    int st;
    wait_for(pid, &st);
    if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP) {
        printf("bad first stop ");
        show(st);
        exit(1);
    }
    printf("attached\n");
}

static void child_start(void) {
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0)
        _exit(90);
    raise(SIGSTOP);
}

/* ---- scenarios ---- */

/* A tracee stops when told to, resumes when told to, and its exit status
 * reaches the tracer. */
static int sc_basic(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        _exit(7);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* Syscall-entry and syscall-exit stops, filtered down to one syscall the child
 * makes on purpose so the count does not depend on the libc. */
static int sc_sysstop(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        getpid();
        getpid();
        _exit(3);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACESYSGOOD);
    int entry = 1, seen = 0;
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0)
            break;
        int st;
        wait_for(pid, &st);
        if (!WIFSTOPPED(st)) {
            show(st);
            break;
        }
        if (WSTOPSIG(st) != (SIGTRAP | 0x80)) {
            printf("unexpected ");
            show(st);
            continue;
        }
        struct uregs r;
        if (getregs(pid, &r) != 0) {
            printf("getregs failed\n");
            return 1;
        }
        if (R_SYSNO(r) == NR_GETPID) {
            if (entry)
                printf("entry getpid\n");
            else
                printf("exit getpid %s\n", R_RET(r) == pid ? "ok" : "bad");
            seen++;
        }
        entry = !entry;
    }
    printf("syscall stops %d\n", seen);
    return 0;
}

/* The tracer cancels a syscall at its entry stop and substitutes a return
 * value — proot's whole method. */
static int sc_cancel(void) {
    int fds[2];
    if (pipe(fds) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        child_start();
        long v = (long)getpid();
        ssize_t ignore = write(fds[1], &v, sizeof v);
        (void)ignore;
        _exit(0);
    }
    close(fds[1]);
    expect_first_stop(pid);
    int done = 0, entry = 1;
    while (!done) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0)
            break;
        int st;
        wait_for(pid, &st);
        if (!WIFSTOPPED(st))
            break;
        struct uregs r;
        if (getregs(pid, &r) != 0)
            break;
        if (entry && R_SYSNO(r) == NR_GETPID) {
            cancel_syscall(pid, &r);
            printf("cancelled\n");
            /* The exit stop of the cancelled call is where the substituted
             * return value is written. */
            if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0)
                break;
            wait_for(pid, &st);
            if (getregs(pid, &r) == 0) {
                R_SETRET(r, 4242);
                setregs(pid, &r);
            }
            done = 1;
            entry = 1;
            continue;
        }
        entry = !entry;
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    long got = 0;
    ssize_t n = read(fds[0], &got, sizeof got);
    printf("child saw %s\n", (n == (ssize_t)sizeof got && got == 4242) ? "4242"
                                                                       : "other");
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PEEKDATA / POKEDATA against the tracee's own data. */
static volatile long g_magic = 0x1234;

static int sc_poke(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        _exit(g_magic == 0x5678 ? 0 : 1);
    }
    expect_first_stop(pid);
    errno = 0;
    long v = ptrace(PTRACE_PEEKDATA, pid, (void *)&g_magic, 0);
    printf("peek %s\n", (v == 0x1234 && errno == 0) ? "ok" : "bad");
    if (ptrace(PTRACE_POKEDATA, pid, (void *)&g_magic, (void *)0x5678) != 0)
        printf("poke failed %d\n", errno);
    v = ptrace(PTRACE_PEEKDATA, pid, (void *)&g_magic, 0);
    printf("readback %s\n", v == 0x5678 ? "ok" : "bad");
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* A signal-delivery stop, and the tracer suppressing the signal. SIGUSR1's
 * default action would terminate the child, so "exited 5" is only reachable if
 * the suppression worked. */
static int sc_signal(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        raise(SIGUSR1);
        _exit(5);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* stop 10 (SIGUSR1) */
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* The same stop, with the signal delivered rather than suppressed: the child
 * dies of it, and the tracer sees WIFSIGNALED. */
static int sc_deliver(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        raise(SIGUSR1);
        _exit(5);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)SIGUSR1);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PTRACE_O_TRACEFORK: the event stop in the parent, the new pid in
 * GETEVENTMSG, and the auto-attached child's own initial stop — which the
 * tracer must be able to wait for even though that child is not its own. */
static int sc_fork(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        pid_t k = fork();
        if (k == 0)
            _exit(11);
        _exit(12);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACEFORK);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* event 1 (PTRACE_EVENT_FORK) */
    unsigned long msg = 0;
    ptrace(PTRACE_GETEVENTMSG, pid, 0, &msg);
    int gst;
    pid_t g = waitpid((pid_t)msg, &gst, 0);
    printf("newchild %s\n",
           (g == (pid_t)msg && WIFSTOPPED(gst)) ? "stopped" : "missing");
    ptrace(PTRACE_CONT, (pid_t)msg, 0, 0);
    ptrace(PTRACE_CONT, pid, 0, 0);
    /* Both deaths reach the tracer: one through its own child, one through the
     * ptrace relationship. They can arrive in either order, so report the pair
     * of exit codes sorted.
     *
     * A stop can arrive first, and it is not an error. If the grandchild dies
     * before the middle process does, its death raises SIGCHLD there — and a
     * traced process stops for a signal it is about to be handed even when the
     * disposition is to ignore it, so the tracer is shown a signal-delivery
     * stop before the two exits. Whether that happens is a pure race with the
     * middle process's own exit, and the kernel loses it about a quarter of the
     * time (measured: 150 of 640 runs on the host, and far more often under an
     * emulator, whose exit path is longer). Resuming it is what any tracer does;
     * the signal is suppressed because nothing here wants it delivered. */
    int codes[2] = {-1, -1};
    for (int i = 0, guard = 0; i < 2 && guard < 8; guard++) {
        int s2;
        pid_t w = wait(&s2);
        if (w < 0)
            break;
        if (WIFSTOPPED(s2)) {
            ptrace(PTRACE_CONT, w, 0, 0);
            continue;
        }
        codes[i++] = WIFEXITED(s2) ? WEXITSTATUS(s2) : -WTERMSIG(s2);
    }
    if (codes[0] > codes[1]) {
        int t = codes[0];
        codes[0] = codes[1];
        codes[1] = t;
    }
    printf("deaths %d %d\n", codes[0], codes[1]);
    return 0;
}

/* PTRACE_O_TRACEEXEC: ptrace survives an exec, and the tracee stops once the
 * new image is in place. argv[2] is the path to exec (this same binary, in
 * whatever namespace the run happens to have). */
static int sc_exec(const char *self) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        execl(self, self, "hello", (char *)0);
        _exit(88);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACEEXEC);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* event 4 (PTRACE_EVENT_EXEC) */
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* How strace actually starts a program: the child asks to be traced and execs
 * straight away, and the tracer's first stop is the post-exec SIGTRAP — which
 * an emulated execve has to produce for itself, since it never enters the
 * kernel's exec path. */
static int sc_execstart(const char *self) {
    pid_t pid = fork();
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0)
            _exit(90);
        execl(self, self, "hello", (char *)0);
        _exit(88);
    }
    int st;
    wait_for(pid, &st);
    show(st); /* stop 5: SIGTRAP, no PTRACE_EVENT_EXEC without the option */
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PTRACE_GET_SYSCALL_INFO: what modern strace asks for instead of pairing
 * entry and exit stops itself. */
struct sysinfo_buf {
    unsigned char op, pad[3];
    unsigned int arch;
    unsigned long long ip, sp;
    unsigned long long nr, args[6];
};

static int sc_sysinfo(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        getpid();
        _exit(9);
    }
    expect_first_stop(pid);
    /* Without TRACESYSGOOD the kernel reports op=NONE even at a syscall stop,
     * because the op is derived from the stop's si_code. */
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACESYSGOOD);
    int printed = 0;
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0)
            break;
        int st;
        wait_for(pid, &st);
        if (!WIFSTOPPED(st)) {
            show(st);
            break;
        }
        struct sysinfo_buf si;
        memset(&si, 0, sizeof si);
        long n = ptrace(PT_GET_SYSCALL_INFO, pid, (void *)sizeof si, &si);
        if (n <= 0) {
            printf("syscall_info unsupported\n");
            break;
        }
        if (si.op == PT_SYSCALL_INFO_ENTRY && (long)si.nr == NR_GETPID &&
            !printed) {
            printf("info entry getpid %s\n", si.ip && si.sp ? "ok" : "bad");
            printed = 1;
        }
    }
    printf("info seen %d\n", printed);
    return 0;
}

/* What a tracer reads out of a path-bearing syscall's arguments. Under
 * the native tier the syscall is about to be translated into the rootfs, so this is
 * where a host path would leak into the trace — the tracer must see the string
 * the guest itself passed, and the result the guest itself gets. */
static int sc_patharg(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        int fd = open("/cng-probe-path", O_RDONLY);
        if (fd >= 0)
            close(fd);
        _exit(errno == ENOENT ? 0 : 1);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACESYSGOOD);
    int entry = 1, done = 0;
    while (!done) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0)
            break;
        int st;
        wait_for(pid, &st);
        if (!WIFSTOPPED(st))
            break;
        if (WSTOPSIG(st) != (SIGTRAP | 0x80))
            continue;
        struct uregs r;
        if (getregs(pid, &r) != 0)
            break;
        if (R_SYSNO(r) == NR_OPENAT) {
            if (entry) {
                /* Read the path out of the tracee, one word at a time, the way
                 * a tracer without process_vm_readv has to. */
                char path[128];
                unsigned long base = (unsigned long)R_ARG1(r);
                size_t i = 0;
                while (i + sizeof(long) <= sizeof path) {
                    errno = 0;
                    long w = ptrace(PTRACE_PEEKDATA, pid, (void *)(base + i), 0);
                    if (errno != 0)
                        break;
                    memcpy(path + i, &w, sizeof w);
                    if (memchr(path + i, 0, sizeof w))
                        break;
                    i += sizeof w;
                }
                path[sizeof path - 1] = 0;
                printf("openat path %s\n", path);
            } else {
                printf("openat rc %s\n", R_RET(r) == -ENOENT ? "ENOENT"
                                                             : "other");
                done = 1;
            }
        }
        entry = !entry;
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PTRACE_O_TRACEEXIT: the tracee parks before it actually dies, with the
 * pending wait status readable through GETEVENTMSG. */
static int sc_exitstop(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        _exit(23);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACEEXIT);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* event 6 (PTRACE_EVENT_EXIT) */
    unsigned long msg = 0;
    ptrace(PTRACE_GETEVENTMSG, pid, 0, &msg);
    printf("pending status %s\n", WIFEXITED((int)msg) && WEXITSTATUS((int)msg) == 23
                                       ? "ok"
                                       : "bad");
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* A breakpoint: poke a trap instruction over a function's first word, run into
 * it, put the original back, and let the child finish. */
/* noinline, and with a side effect, so the call survives optimization and
 * &bp_target really is the first instruction the child executes there — a
 * breakpoint poked into an inlined copy would never be reached. */
static volatile int g_bp_hits;

__attribute__((noinline)) static void bp_target(void) {
    g_bp_hits++;
}

static int sc_break(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        bp_target();
        _exit(21);
    }
    expect_first_stop(pid);
    void *addr = (void *)(unsigned long)&bp_target;
    errno = 0;
    long orig = ptrace(PTRACE_PEEKTEXT, pid, addr, 0);
    if (errno != 0) {
        printf("peektext failed %d\n", errno);
        return 1;
    }
    long mask = (long)(unsigned long)(bp_word) ~(bp_word)0;
    long patched = (orig & ~mask) | (long)(unsigned long)BP_INSN;
    if (ptrace(PTRACE_POKETEXT, pid, addr, (void *)patched) != 0) {
        printf("poketext failed %d\n", errno);
        return 1;
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGTRAP) {
        printf("no trap ");
        show(st);
        return 1;
    }
    struct uregs r;
    getregs(pid, &r);
    printf("trap at %s\n",
           R_PC(r) - BP_STEP_BACK == (unsigned long long)(unsigned long)addr
               ? "bp"
               : "elsewhere");
    ptrace(PTRACE_POKETEXT, pid, addr, (void *)orig);
    if (BP_STEP_BACK) {
        R_SETPC(r, R_PC(r) - BP_STEP_BACK);
        setregs(pid, &r);
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PTRACE_SINGLESTEP: three steps, each landing on a different PC, and the
 * child still runs to completion afterwards. */
static int sc_step(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        bp_target();
        _exit(13);
    }
    expect_first_stop(pid);
    unsigned long long prev = 0;
    int moved = 0;
    for (int i = 0; i < 3; i++) {
        if (ptrace(PTRACE_SINGLESTEP, pid, 0, 0) != 0) {
            printf("singlestep failed %d\n", errno);
            return 1;
        }
        int st;
        wait_for(pid, &st);
        if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGTRAP) {
            printf("bad step ");
            show(st);
            return 1;
        }
        struct uregs r;
        if (getregs(pid, &r) != 0) {
            printf("getregs failed\n");
            return 1;
        }
        if (R_PC(r) != prev)
            moved++;
        prev = R_PC(r);
    }
    printf("stepped %d\n", moved);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* Two threads of one tracee single-stepped at the same time. The emulation's
 * step is a breakpoint planted at the next instruction, and the record of it
 * used to be one per process: the second thread's plant lost the first's
 * original word, and the first was then stopped at a `brk` nobody could take
 * back. Both threads run the same loop, so each also runs through the other's
 * planted instruction, which is the case that must wait rather than trap. Each
 * step is issued to both before either is waited for, three rounds, and the
 * pc of each must have moved on every round.
 *
 * Both threads spin without a syscall: a thread attached while parked in
 * nanosleep is stopped with a restarted syscall in front of it, and hardware
 * single-step over a restart does not advance the pc the way it does over an
 * instruction — the emulation, which has no restart to step over, would
 * differ there for a reason that is not the one under test. */
static volatile int g_spin;

static void *step2_thr(void *arg) {
    int fd = (int)(long)arg;
    pid_t me = (pid_t)syscall(SYS_gettid);
    ssize_t ignore = write(fd, &me, sizeof me);
    (void)ignore;
    for (;;)
        g_spin++;
    return 0;
}

static int sc_step2(void) {
    int fds[2];
    if (pipe(fds) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        pthread_t t;
        pthread_create(&t, 0, step2_thr, (void *)(long)fds[1]);
        pid_t me = (pid_t)syscall(SYS_gettid);
        ssize_t ignore = write(fds[1], &me, sizeof me);
        (void)ignore;
        for (;;)
            g_spin++;
    }
    close(fds[1]);
    pid_t tid[2];
    for (int k = 0; k < 2; k++) {
        ssize_t n = read(fds[0], &tid[k], sizeof tid[k]);
        (void)n;
    }
    if (tid[0] > tid[1]) {
        pid_t x = tid[0];
        tid[0] = tid[1];
        tid[1] = x;
    }
    int st;
    for (int k = 0; k < 2; k++) {
        if (ptrace(PTRACE_ATTACH, tid[k], 0, 0) != 0) {
            printf("attach %d failed %d\n", k, errno);
            kill(pid, SIGKILL);
            return 1;
        }
        if (waitpid(tid[k], &st, __WALL) != tid[k] || !WIFSTOPPED(st)) {
            printf("attach %d: no stop\n", k);
            kill(pid, SIGKILL);
            return 1;
        }
    }
    unsigned long long prev[2] = {0, 0};
    int moved[2] = {0, 0};
    for (int i = 0; i < 3; i++) {
        for (int k = 0; k < 2; k++)
            if (ptrace(PTRACE_SINGLESTEP, tid[k], 0, 0) != 0) {
                printf("singlestep %d failed %d\n", k, errno);
                kill(pid, SIGKILL);
                return 1;
            }
        for (int k = 0; k < 2; k++) {
            if (waitpid(tid[k], &st, __WALL) != tid[k] || !WIFSTOPPED(st) ||
                WSTOPSIG(st) != SIGTRAP) {
                printf("bad step %d ", k);
                show(st);
                kill(pid, SIGKILL);
                return 1;
            }
            struct uregs r;
            if (getregs(tid[k], &r) != 0) {
                printf("getregs %d failed\n", k);
                kill(pid, SIGKILL);
                return 1;
            }
            if (R_PC(r) != prev[k])
                moved[k]++;
            prev[k] = R_PC(r);
        }
    }
    printf("stepped %d %d\n", moved[0], moved[1]);
    for (int k = 0; k < 2; k++)
        printf("detach %d %s\n", k,
               ptrace(PTRACE_DETACH, tid[k], 0, 0) == 0 ? "ok" : "failed");
    kill(pid, SIGKILL);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PTRACE_ATTACH to a running process that is not our child's tracer-to-be:
 * here a child that is already running a loop. */

static int sc_attach(void) {
    int fds[2];
    if (pipe(fds) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        /* Announce readiness, then spin until killed. */
        ssize_t ignore = write(fds[1], "x", 1);
        (void)ignore;
        for (;;) {
            g_spin++;
            usleep(1000);
        }
    }
    close(fds[1]);
    char c;
    ssize_t n = read(fds[0], &c, 1);
    (void)n;
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    int st;
    wait_for(pid, &st);
    printf("attach %s\n",
           (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP) ? "stopped" : "odd");
    struct uregs r;
    printf("regs %s\n", getregs(pid, &r) == 0 ? "ok" : "bad");
    if (ptrace(PTRACE_DETACH, pid, 0, 0) != 0)
        printf("detach failed %d\n", errno);
    else
        printf("detached\n");
    kill(pid, SIGKILL);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* PTRACE_ATTACH to thread after thread of one process, each a fresh task:
 * attached, stopped, detached, released to exit, two hundred times over. The
 * per-task state a tracee keeps for its stops used to sit in a table of 128
 * slots that were never given back, so the 129th task ever traced in a
 * process found none: its attach was reported a success and it never
 * stopped, and the tracer waited forever. The count is what the tracer got a
 * stop from; a wait that hangs is what the alarm is for. */
#define AM_ROUNDS 200

static int g_am_go[2];

static void *am_thread(void *a) {
    int fd = (int)(long)a;
    pid_t me = (pid_t)syscall(SYS_gettid);
    ssize_t ignore = write(fd, &me, sizeof me);
    (void)ignore;
    char c;
    while (read(g_am_go[0], &c, 1) < 0 && errno == EINTR)
        ;
    return 0;
}

static int sc_attachmany(void) {
    int fds[2];
    if (pipe(fds) != 0 || pipe(g_am_go) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        close(g_am_go[1]);
        for (int k = 0; k < AM_ROUNDS; k++) {
            pthread_t t;
            if (pthread_create(&t, 0, am_thread, (void *)(long)fds[1]) != 0)
                _exit(3);
            pthread_join(t, 0);
        }
        for (;;)
            pause(); /* the tracer's kill is the one way out: no race on it */
    }
    close(fds[1]);
    close(g_am_go[0]);
    alarm(50);
    int stopped = 0, st;
    for (int k = 0; k < AM_ROUNDS; k++) {
        pid_t tid;
        if (read(fds[0], &tid, sizeof tid) != (ssize_t)sizeof tid) {
            printf("round %d: no thread\n", k);
            break;
        }
        if (ptrace(PTRACE_ATTACH, tid, 0, 0) != 0) {
            printf("round %d: attach failed %d\n", k, errno);
            break;
        }
        pid_t w;
        do {
            w = waitpid(tid, &st, __WALL);
        } while (w < 0 && errno == EINTR);
        if (w != tid || !WIFSTOPPED(st)) {
            printf("round %d: no stop (wait %d errno %d status %#x)\n", k,
                   (int)w, w < 0 ? errno : 0, w < 0 ? 0 : st);
            break;
        }
        stopped++;
        if (ptrace(PTRACE_DETACH, tid, 0, 0) != 0) {
            printf("round %d: detach failed %d\n", k, errno);
            break;
        }
        ssize_t ignore = write(g_am_go[1], "x", 1);
        (void)ignore;
    }
    alarm(0);
    printf("stopped %d of %d\n", stopped, AM_ROUNDS);
    kill(pid, SIGKILL);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* process_vm_readv against a stopped tracee: the fast path strace takes before
 * falling back to PEEKDATA, and the one the emulation has to serve itself
 * because the host has no reason to believe we are attached.
 *
 * What is asserted is what it does with the iovec counts, which a tracer passes
 * through from its caller and the emulation walks the arrays by. The kernel's
 * import_iovec takes nr_segs as an `unsigned`, so a 64-bit count is truncated
 * first and only then refused above UIO_MAXIOV — which makes 1<<60 read as zero
 * segments and succeed, not fail. Protocol only, so the host build is the
 * oracle for all of it. */
static const char *vmres(ssize_t n) {
    if (n >= 0)
        return n == 0 ? "zero" : "bytes";
    switch (errno) {
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case ESRCH:  return "ESRCH";
    case EPERM:  return "EPERM";
    default:     return "other";
    }
}

/* 36 distinct bytes in the tracee, read back through several iovec entries. */
static const char g_vecsrc[36] = "0123456789abcdefghijklmnopqrstuvwxyz";

static int sc_vmrw(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        _exit(9);
    }
    expect_first_stop(pid);

    char buf[64];
    struct iovec liov = {buf, sizeof buf};
    struct iovec riov = {(void *)&g_magic, sizeof g_magic};
    ssize_t n;

    errno = 0;
    n = process_vm_readv(pid, &liov, 1, &riov, 1, 0);
    printf("vmrw plain %s\n", vmres(n));

    /* 1<<60 entries of 16 bytes is exactly 2^64: the count that wraps a
     * length check to zero, and the one the kernel truncates to no segments. */
    errno = 0;
    n = process_vm_readv(pid, &liov, 1UL << 60, &riov, 1, 0);
    printf("vmrw wrapcnt %s\n", vmres(n));

    errno = 0;
    n = process_vm_readv(pid, &liov, (1UL << 60) + 1, &riov, 1, 0);
    printf("vmrw wrapcnt1 %s\n", vmres(n));

    errno = 0;
    n = process_vm_readv(pid, &liov, 2048, &riov, 1, 0);
    printf("vmrw overmax %s\n", vmres(n));

    /* The flags word is reserved: anything but 0 is EINVAL, and that refusal
     * comes first — before the pid is looked up, before the iovecs are read —
     * so it wins over the ESRCH and the count errors above. The emulation
     * never read the argument. Both directions, since each has its own entry. */
    errno = 0;
    n = process_vm_readv(pid, &liov, 1, &riov, 1, 1);
    printf("vmrw flags %s\n", vmres(n));
    errno = 0;
    n = process_vm_writev(pid, &liov, 1, &riov, 1, 0x80);
    printf("vmrw wflags %s\n", vmres(n));
    errno = 0;
    n = process_vm_readv(pid, &liov, 2048, &riov, 1, 1);
    printf("vmrw flags+overmax %s\n", vmres(n));

    /* Several entries a side, of different lengths, with an empty one among
     * them: the two lists are walked in lockstep and neither index moves with
     * the other, so this is the case where the walk leaves an entry behind and
     * has to pick up the next one. 8 + 0 + 28 local against 30 + 6 remote —
     * every boundary falling somewhere the other side has no boundary. */
    char m0[8], m1[28];
    memset(m0, 0, sizeof m0);
    memset(m1, 0, sizeof m1);
    struct iovec lmulti[3] = {{m0, sizeof m0}, {m0, 0}, {m1, sizeof m1}};
    struct iovec rmulti[2] = {{(void *)g_vecsrc, 30}, {(void *)(g_vecsrc + 30), 6}};
    errno = 0;
    n = process_vm_readv(pid, lmulti, 3, rmulti, 2, 0);
    printf("vmrw multi %s whole=%d\n", vmres(n),
           n == (ssize_t)sizeof g_vecsrc && !memcmp(m0, g_vecsrc, sizeof m0) &&
               !memcmp(m1, g_vecsrc + sizeof m0, sizeof m1));

    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* Signals the emulation deliberately does NOT take over must still reach the
 * kernel while the task is traced. It hooks every catchable signal to route
 * delivery through the stop machinery, but SIGKILL and SIGSTOP are not among
 * them — nothing can be, the kernel refuses — and treating "traced" as "we own
 * every signal" made rt_sigaction(SIGKILL, act) report success from a private
 * mirror where the kernel answers EINVAL.
 *
 * Raw rt_sigaction, because a libc wrapper is free to pre-screen SIGKILL itself
 * and we want the kernel's answer, not glibc's. */
struct ksigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask;
};

static const char *sigact_res(long r) {
    if (r == 0)
        return "ok";
    return errno == EINVAL ? "EINVAL" : "other";
}

static int sc_sigact(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        struct ksigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.handler = (void *)1; /* SIG_IGN */
        errno = 0;
        printf("traced_setkill=%s\n",
               sigact_res(syscall(SYS_rt_sigaction, SIGKILL, &sa, (void *)0, 8)));
        errno = 0;
        printf("traced_setstop=%s\n",
               sigact_res(syscall(SYS_rt_sigaction, SIGSTOP, &sa, (void *)0, 8)));
        /* Query-only is allowed for both, and must stay allowed. */
        struct ksigaction o;
        errno = 0;
        printf("traced_querykill=%s\n",
               sigact_res(syscall(SYS_rt_sigaction, SIGKILL, (void *)0, &o, 8)));
        _exit(5);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* SIGCHLD's SIG_IGN and SA_NOCLDWAIT are not delivery behaviour: they are what
 * asks the kernel to reap children itself. An emulator that routes signals
 * through its own handler while the task is traced has to keep them working
 * anyway, because substituting any catching handler for SIG_IGN turns the
 * reaping off — and because the flags say so, not the handler. So each leg
 * below forks a child, lets it exit, and asks whether the kernel kept it for
 * wait() or discarded it. Protocol only: no pids, no timings.
 *
 * The dispositions are installed *while traced*, which is the case a decision
 * taken once at attach time cannot see. */
static volatile sig_atomic_t g_chld_ran;
static void on_chld(int s) {
    (void)s;
    g_chld_ran = 1;
}

/* Fork a child that exits at once, then report whether wait() found it. */
static void chld_leg(const char *tag) {
    g_chld_ran = 0;
    pid_t c = fork();
    if (c == 0)
        _exit(3);
    int st = 0;
    errno = 0;
    pid_t w = waitpid(c, &st, 0);
    while (w < 0 && errno == EINTR) {
        errno = 0;
        w = waitpid(c, &st, 0);
    }
    if (w > 0)
        printf("%s reaped_by_wait status=%d\n", tag, WEXITSTATUS(st));
    else
        printf("%s wait=%s\n", tag, errno == ECHILD ? "ECHILD" : "other");
}

static void chld_set(void *h, unsigned long extra) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = (void (*)(int))h;
    sa.sa_flags = extra;
    sigaction(SIGCHLD, &sa, 0);
}

static int sc_sigchld(int nocldwait) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        if (nocldwait) {
            /* SA_NOCLDWAIT asks for the same discarding *with* a handler, so it
             * cannot be answered by declining to intercept: the flag has to
             * survive onto the handler the emulator substitutes. Its own
             * scenario because qemu-user cannot host it — see m18. */
            chld_set((void *)on_chld, SA_NOCLDWAIT);
            chld_leg("nocldwait");
            printf("nocldwait_handler_ran=%d\n", (int)g_chld_ran);
            _exit(6);
        }
        /* A plain handler: the kernel keeps the child for wait(). */
        chld_set((void *)on_chld, 0);
        chld_leg("handler");
        /* SIG_IGN, arrived at from a disposition the emulator had taken over —
         * the kernel must still discard the child. */
        chld_set((void *)SIG_IGN, 0);
        chld_leg("ignored");
        /* ...and back again: the signal returns to the emulator's hands. */
        chld_set((void *)on_chld, 0);
        chld_leg("rehooked");
        printf("rehooked_handler_ran=%d\n", (int)g_chld_ran);
        _exit(6);
    }
    expect_first_stop(pid);
    /* Forward every signal the tracee stops for; the stop counts themselves are
     * not printed, only the reaping outcomes the tracee reports. */
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    for (;;) {
        wait_for(pid, &st);
        if (!WIFSTOPPED(st))
            break;
        ptrace(PTRACE_CONT, pid, 0, (void *)(long)WSTOPSIG(st));
    }
    show(st);
    return 0;
}

/* waitid names the states it will accept, and the kernel honours each one
 * separately: a WSTOPPED-only wait must not be handed an exit, and a
 * WEXITED-only wait must still see one. The emulation gated its whole registry
 * on WSTOPPED, so it did both wrong — it would report an exit to a wait that
 * asked only for stops, and never consult the registry at all for a wait that
 * asked only for exits. */
static int sc_waitid(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        _exit(7);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
    usleep(300000); /* let it run to exit */

    siginfo_t si;
    memset(&si, 0, sizeof si);
    int r = waitid(P_PID, pid, &si, WSTOPPED | WNOHANG);
    printf("stopped_only rc=%d reported=%d\n", r, si.si_pid != 0);

    memset(&si, 0, sizeof si);
    r = waitid(P_PID, pid, &si, WEXITED);
    printf("exited rc=%d code=%d status=%d\n", r, si.si_code, si.si_status);
    return 0;
}

/* waitid(WNOWAIT) reports a child's state without consuming it: the next wait
 * finds the same stop or exit again, and only that one consumes it. The
 * emulation knew the bit and handed it to the host wait, but its own registry
 * consumed the stop (or freed the synthetic exit) all the same, so the wait
 * that was meant to follow found nothing. Alongside, what the siginfo carries:
 * si_status is the whole exit code the wait status holds above the 0x7f — the
 * 0x80 marker of a TRACESYSGOOD syscall stop, the event byte of a ptrace event
 * — which the emulation cut to its low byte; si_uid is the tracee's.
 *
 * The exit half runs twice: once for a child, whose death the host wait
 * reports (the kernel honors WNOWAIT there on its own), and once for a tracee
 * that is not our child — a grandchild we attach to — whose death reaches a
 * tracer only through the emulation's own registry. */
static volatile int g_usr1;
static void sig_usr1(int s) { (void)s; g_usr1 = 1; }

static void wid(const char *tag, pid_t pid, int flags) {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    int r = waitid(P_PID, pid, &si, flags);
    if (r == 0 && si.si_pid == 0)
        printf("%s rc=0 nothing\n", tag);
    else if (r == 0)
        printf("%s rc=0 code=%d status=%#x uid_self=%d\n", tag, si.si_code,
               si.si_status, si.si_uid == getuid());
    else
        printf("%s rc=%d errno=%d\n", tag, r, errno);
}

static int sc_waitnowait(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        _exit(7);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0,
           (void *)(long)(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXIT));
    ptrace(PTRACE_SYSCALL, pid, 0, 0); /* to the next syscall entry */
    wid("sysstop peek", pid, WSTOPPED | WNOWAIT);
    wid("sysstop again", pid, WSTOPPED | WNOHANG);
    wid("sysstop consumed", pid, WSTOPPED | WNOHANG);
    ptrace(PTRACE_CONT, pid, 0, 0); /* to the exit event */
    wid("exit event peek", pid, WSTOPPED | WNOWAIT);
    wid("exit event", pid, WSTOPPED);
    ptrace(PTRACE_CONT, pid, 0, 0);
    wid("child exit peek", pid, WEXITED | WNOWAIT);
    wid("child exit", pid, WEXITED);

    /* A tracee that is not our child: attached, then told to exit. */
    int fds[2];
    if (pipe(fds) != 0)
        return 1;
    pid_t mid = fork();
    if (mid == 0) {
        close(fds[0]);
        /* The grandchild's SIGUSR1 is armed before it exists, so one that
         * arrives early is not fatal. It spins on the handler's flag rather
         * than blocking in a wait: the emulation stops a running task with a
         * signal of its own, which would end a sigsuspend/pause with EINTR
         * where a real PTRACE_ATTACH leaves the wait standing. */
        signal(SIGUSR1, sig_usr1);
        pid_t g = fork();
        if (g == 0) {
            while (!g_usr1) {
                g_spin++;
                usleep(1000);
            }
            _exit(5);
        }
        ssize_t ignore = write(fds[1], &g, sizeof g);
        (void)ignore;
        signal(SIGUSR1, SIG_DFL);
        pause(); /* stay the real parent until the tracer is done */
        _exit(0);
    }
    close(fds[1]);
    pid_t g = 0;
    ssize_t n = read(fds[0], &g, sizeof g);
    (void)n;
    if (ptrace(PTRACE_ATTACH, g, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        kill(g, SIGKILL);
        kill(mid, SIGKILL);
        return 1;
    }
    int st;
    wait_for(g, &st);
    printf("attach %s\n",
           (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP) ? "stopped" : "odd");
    ptrace(PTRACE_CONT, g, 0, 0);
    kill(g, SIGUSR1);
    wait_for(g, &st); /* the SIGUSR1 delivery stop */
    if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGUSR1)
        printf("usr1 stopped\n");
    else {
        printf("usr1 odd: ");
        show(st);
    }
    ptrace(PTRACE_CONT, g, 0, (void *)(long)SIGUSR1);
    wid("tracee exit peek", g, WEXITED | WNOWAIT);
    wid("tracee exit", g, WEXITED);
    kill(mid, SIGKILL);
    wait_for(mid, &st);
    return 0;
}

/* The option word, judged as the kernel judges it. PTRACE_SEIZE refuses a
 * nonzero addr and any bit outside PTRACE_O_MASK with EIO — not SETOPTIONS'
 * EINVAL, and not by quietly masking the bit off, which told a tracer a bit
 * this kernel does not have was set — and PTRACE_O_SUSPEND_SECCOMP is EPERM
 * without CAP_SYS_ADMIN; those checks come after the task lookup (a pid that
 * names nothing is ESRCH whatever else is wrong, and so is a non-positive one)
 * and before the caller's own thread group draws its EPERM. TRACESECCOMP is
 * simply accepted. Then TRACEVFORKDONE: the "vfork done" stop is an event like
 * the others and arrives only when asked for; the emulation reported it for
 * every vfork, so a tracer that asked only for PTRACE_O_TRACEVFORK got an
 * unasked-for second stop where the kernel sends the child on to its exit. */
static const char *ptres(long r) {
    if (r == 0)
        return "ok";
    switch (errno) {
    case EIO:    return "EIO";
    case EINVAL: return "EINVAL";
    case EPERM:  return "EPERM";
    case ESRCH:  return "ESRCH";
    default:     return "other";
    }
}

/* A vfork-style clone whose child exits at once, both halves in asm: the
 * child shares the parent's stack on a real kernel until it leaves, so it
 * must not touch it — a C call through the libc wrapper is not that, and at
 * -O2 corrupted the suspended parent. Returns in the parent once the child is
 * gone. */
static void vfork_child_exits(void) {
#if defined(__aarch64__)
    register long x0 __asm__("x0");
    __asm__ volatile("mov x8, #220\n\t" /* clone */
                     "mov x0, #0x4111\n\t" /* CLONE_VM|CLONE_VFORK|SIGCHLD */
                     "mov x1, #0\n\tmov x2, #0\n\tmov x3, #0\n\tmov x4, #0\n\t"
                     "svc #0\n\t"
                     "cbnz x0, 1f\n\t"
                     "mov x8, #94\n\t" /* exit_group(0) in the child */
                     "mov x0, #0\n\t"
                     "svc #0\n"
                     "1:"
                     : "=r"(x0)
                     :
                     : "x1", "x2", "x3", "x4", "x8", "memory", "cc");
    (void)x0;
#elif defined(__x86_64__)
    long rax;
    __asm__ volatile("mov $56, %%eax\n\t" /* clone */
                     "mov $0x4111, %%edi\n\t"
                     "xor %%esi, %%esi\n\txor %%edx, %%edx\n\t"
                     "xor %%r10d, %%r10d\n\txor %%r8d, %%r8d\n\t"
                     "syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "mov $231, %%eax\n\t" /* exit_group(0) in the child */
                     "xor %%edi, %%edi\n\t"
                     "syscall\n"
                     "1:"
                     : "=a"(rax)
                     :
                     : "rdi", "rsi", "rdx", "r10", "r8", "rcx", "r11", "memory",
                       "cc");
    (void)rax;
#else
    pid_t k = vfork();
    if (k == 0)
        _exit(0);
#endif
}

static int sc_options(void) {
    long r;
    int st;
    errno = 0; r = ptrace(PTRACE_ATTACH, 0, 0, 0);
    printf("attach pid0 %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, -1, 0, 0);
    printf("seize pid-1 %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, getpid(), (void *)1, 0);
    printf("seize self addr %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, getpid(), 0, (void *)0x10000);
    printf("seize self badopt %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, getpid(), 0, (void *)0x00200000);
    printf("seize self suspend_seccomp %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, getpid(), 0, 0);
    printf("seize self %s\n", ptres(r));

    /* A running child, to SEIZE for real. */
    pid_t pid = fork();
    if (pid == 0) {
        for (;;) {
            g_spin++;
            usleep(1000);
        }
    }
    usleep(50000);
    errno = 0; r = ptrace(PTRACE_SEIZE, pid, 0, (void *)0x10000);
    printf("seize badopt %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, pid, (void *)1, 0);
    printf("seize addr %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SEIZE, pid, 0, (void *)0x00200000);
    printf("seize suspend_seccomp %s\n", ptres(r));
    errno = 0;
    r = ptrace(PTRACE_SEIZE, pid, 0,
               (void *)(long)(O_TRACESYSGOOD | 0x80 /*TRACESECCOMP*/ |
                              O_TRACEEXIT | 0x100000 /*EXITKILL*/));
    printf("seize good %s\n", ptres(r));
    /* SEIZE leaves it running, and a running tracee answers nothing but
     * INTERRUPT and KILL: SETOPTIONS is ESRCH until it is parked. */
    errno = 0; r = ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)0x1);
    printf("setoptions running %s\n", ptres(r));
    ptrace(PTRACE_INTERRUPT, pid, 0, 0);
    wait_for(pid, &st);
    show(st); /* event 128 (PTRACE_EVENT_STOP) */
    errno = 0; r = ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)0x10000);
    printf("setoptions badopt %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)0x00200000);
    printf("setoptions suspend_seccomp %s\n", ptres(r));
    errno = 0; r = ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)0x80);
    printf("setoptions traceseccomp %s\n", ptres(r));
    kill(pid, SIGKILL);
    wait_for(pid, &st);
    show(st);

    /* vfork with TRACEVFORK alone, then with TRACEVFORKDONE too. SIGCHLD is
     * blocked in the middle process: a traced task stops for a signal it is
     * about to be handed even when it would ignore it, and whether the vfork
     * child's death gets its SIGCHLD in before the exit is a race (see
     * sc_fork). Blocked, it is never handed over. */
    for (int done = 0; done < 2; done++) {
        pid = fork();
        if (pid == 0) {
            sigset_t chld;
            sigemptyset(&chld);
            sigaddset(&chld, SIGCHLD);
            sigprocmask(SIG_BLOCK, &chld, 0);
            child_start();
            vfork_child_exits();
            _exit(3);
        }
        expect_first_stop(pid);
        ptrace(PTRACE_SETOPTIONS, pid, 0,
               (void *)(long)(O_TRACEVFORK | (done ? 0x20 /*VFORKDONE*/ : 0)));
        ptrace(PTRACE_CONT, pid, 0, 0);
        wait_for(pid, &st);
        printf("vforkdone=%d ", done);
        show(st); /* event 2 (PTRACE_EVENT_VFORK) */
        unsigned long msg = 0;
        ptrace(PTRACE_GETEVENTMSG, pid, 0, &msg);
        ptrace(PTRACE_CONT, pid, 0, 0);
        int gst;
        pid_t g = waitpid((pid_t)msg, &gst, 0); /* the auto-attached vfork child */
        printf("vfork child %s\n",
               (g == (pid_t)msg && WIFSTOPPED(gst)) ? "stopped" : "missing");
        ptrace(PTRACE_CONT, (pid_t)msg, 0, 0);
        waitpid((pid_t)msg, &gst, 0);
        printf("vfork child ");
        show(gst);
        wait_for(pid, &st);
        printf("then ");
        show(st); /* event 5 (VFORK_DONE) only when asked for; else exited 3 */
        if (WIFSTOPPED(st)) {
            ptrace(PTRACE_CONT, pid, 0, 0);
            wait_for(pid, &st);
            printf("then ");
            show(st);
        }
    }
    return 0;
}

/* NT_PRFPREG, the FP/SIMD register file, at the two kinds of stop a crash
 * reporter or a debugger meets first: the stop PTRACE_ATTACH makes, and a
 * syscall stop. crashpad attaches to every thread of a crashed process and
 * reads this from each; it got EINVAL from every one, because an attach stop
 * did not keep the signal frame the registers were in, and a stop with no
 * frame at all had nowhere else to look.
 *
 * One register carries a marker across the tracee's blocking read: set before
 * the syscall, read back by the tracer at each stop, overwritten by it, and
 * reported by the tracee once the read returns — so both directions are
 * checked, and through each kind of stop. Then the length rules every regset
 * shares (ptrace_regset): a length that is not a whole number of the regset's
 * units is EINVAL, a longer one is cut to the regset, and iov_len says what was
 * transferred. */
#define FP_MARK1 0x1122334455667788ULL
#define FP_MARK2 0x0badc0de8badf00dULL
#define FP_MARK3 0x5a5a5a5aa5a5a5a5ULL
#ifndef NT_PRFPREG
#define NT_PRFPREG 2
#endif
#if defined(__aarch64__)
#define FP_SIZE 528 /* struct user_fpsimd_state */
#define FP_REG8 128 /* v8, whose low half the ABI has callers preserve */
#else
#define FP_SIZE 512 /* struct user_fpregs_struct */
#define FP_REG8 288 /* xmm8 */
#endif

/* Put `mark` in the marker register, say so on `wfd`, then block in read(rfd)
 * — retried across EINTR without touching the register, so the result does
 * not depend on whether a stop restarts the read. Returns what the register
 * held when the read returned. All in asm: nothing the compiler emits may sit
 * between the marker and the syscalls. */
static unsigned long long fp_hold(int rfd, int wfd, unsigned long long mark) {
    char c = 'r';
    unsigned long long v;
#if defined(__aarch64__)
    __asm__ volatile("fmov d8, %[m]\n\t"
                     "mov x0, %[w]\n\tmov x1, %[b]\n\tmov x2, #1\n\t"
                     "mov x8, #64\n\t" /* write */
                     "svc #0\n"
                     "1:\n\t"
                     "mov x0, %[r]\n\tmov x1, %[b]\n\tmov x2, #1\n\t"
                     "mov x8, #63\n\t" /* read */
                     "svc #0\n\t"
                     "cmn x0, #4\n\t" /* -EINTR */
                     "b.eq 1b\n\t"
                     "fmov %[v], d8"
                     : [v] "=&r"(v)
                     : [m] "r"(mark), [w] "r"((long)wfd), [r] "r"((long)rfd),
                       [b] "r"(&c)
                     : "x0", "x1", "x2", "x8", "v8", "memory", "cc");
#else
    __asm__ volatile("movq %[m], %%xmm8\n\t"
                     "mov $1, %%eax\n\t" /* write */
                     "mov %[w], %%rdi\n\tmov %[b], %%rsi\n\tmov $1, %%edx\n\t"
                     "syscall\n"
                     "1:\n\t"
                     "xor %%eax, %%eax\n\t" /* read */
                     "mov %[r], %%rdi\n\tmov %[b], %%rsi\n\tmov $1, %%edx\n\t"
                     "syscall\n\t"
                     "cmp $-4, %%rax\n\t" /* -EINTR */
                     "je 1b\n\t"
                     "movq %%xmm8, %[v]"
                     : [v] "=&r"(v)
                     : [m] "r"(mark), [w] "r"((long)wfd), [r] "r"((long)rfd),
                       [b] "r"(&c)
                     : "rax", "rdi", "rsi", "rdx", "rcx", "r11", "xmm8",
                       "memory", "cc");
#endif
    return v;
}

/* Read the file and say whether the marker register holds `want`. */
static void fp_check(pid_t pid, const char *where, unsigned long long want) {
    unsigned char fp[FP_SIZE + 64];
    memset(fp, 0, sizeof fp);
    struct iovec io = {fp, FP_SIZE};
    errno = 0;
    long r = ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRFPREG, &io);
    unsigned long long got;
    memcpy(&got, fp + FP_REG8, sizeof got);
    printf("%s: fpregs %s, %s, marker %s\n", where, ptres(r),
           io.iov_len == FP_SIZE ? "whole" : "short",
           r == 0 && got == want ? "ok" : "wrong");
}

static void fp_set(pid_t pid, const char *where, unsigned long long mark) {
    unsigned char fp[FP_SIZE];
    struct iovec io = {fp, FP_SIZE};
    ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRFPREG, &io);
    memcpy(fp + FP_REG8, &mark, sizeof mark);
    io.iov_len = FP_SIZE;
    errno = 0;
    long r = ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRFPREG, &io);
    printf("%s: fpregs write %s, %s\n", where, ptres(r),
           io.iov_len == FP_SIZE ? "whole" : "short");
}

/* GETREGSET with `len`, reported as what came back. */
static void fp_len(pid_t pid, long type, const char *name, size_t len,
                   size_t full) {
    unsigned char buf[FP_SIZE + 64];
    struct iovec io = {buf, len};
    errno = 0;
    long r = ptrace(PTRACE_GETREGSET, pid, (void *)type, &io);
    const char *asked = len == full + 64 ? "full+64" : len == 3 ? "3" : "16";
    if (r != 0)
        printf("%s len %s: %s\n", name, asked, ptres(r));
    else
        printf("%s len %s: iov_len %s\n", name, asked,
               io.iov_len == full  ? "full"
               : io.iov_len == len ? "as asked"
                                   : "other");
}

static int sc_fpregs(void) {
    int in[2], ready[2], rep[2];
    if (pipe(in) != 0 || pipe(ready) != 0 || pipe(rep) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        unsigned long long v = fp_hold(in[0], ready[1], FP_MARK1);
        ssize_t ignore = write(rep[1], &v, sizeof v);
        (void)ignore;
        _exit(0);
    }
    char c;
    if (read(ready[0], &c, 1) != 1)
        return 1;
    /* The marker is in place once the byte is: wait for the read to block,
     * though the checks below hold wherever the attach lands. */
    usleep(100000);
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    int st;
    wait_for(pid, &st);
    printf("attach %s\n",
           (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP) ? "stopped" : "odd");
    fp_check(pid, "attach stop", FP_MARK1);
    fp_len(pid, NT_PRFPREG, "fpregs", 3, FP_SIZE);
    fp_len(pid, NT_PRFPREG, "fpregs", 16, FP_SIZE);
    fp_len(pid, NT_PRFPREG, "fpregs", FP_SIZE + 64, FP_SIZE);
    fp_len(pid, NT_PRSTATUS, "prstatus", 3, sizeof(struct uregs));
    fp_len(pid, NT_PRSTATUS, "prstatus", 16, sizeof(struct uregs));
    fp_len(pid, NT_PRSTATUS, "prstatus", sizeof(struct uregs) + 64,
           sizeof(struct uregs));
    fp_set(pid, "attach stop", FP_MARK2);
    fp_check(pid, "attach stop", FP_MARK2);
    /* On to the read's entry stop, which the write must have survived. */
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    wait_for(pid, &st);
    printf("syscall stop %s\n",
           (WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP) ? "reached" : "odd");
    fp_check(pid, "syscall stop", FP_MARK2);
    fp_set(pid, "syscall stop", FP_MARK3);
    /* Let the read return, and hear from the tracee what the register held
     * when it did. */
    ssize_t ignore = write(in[1], "x", 1);
    (void)ignore;
    ptrace(PTRACE_CONT, pid, 0, 0);
    unsigned long long v = 0;
    ssize_t n = read(rep[0], &v, sizeof v);
    printf("tracee saw %s\n",
           n != (ssize_t)sizeof v ? "nothing"
           : v == FP_MARK3        ? "the last write"
           : v == FP_MARK2        ? "the attach stop's write"
           : v == FP_MARK1        ? "its own marker"
                                  : "garbage");
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* NT_ARM_TLS: TPIDR_EL0 and, since 5.19, SME's TPIDR2_EL0 -- two words,
 * the second 0 and its write ignored on a CPU without SME (tls_get, tls_set).
 * The native tier gave one word. A tracee blocked in a read is attached to and its
 * regset read and written, whole and short, with the length rules every
 * regset has; then the tracee says what the two registers held as the read
 * returned. It puts its own TPIDR_EL0 back before anything of libc's runs,
 * TLS being where libc keeps errno. AArch64's alone: the x86 kernel has no
 * such regset to compare with. */
#if defined(__aarch64__)
#define TLS_MARK2A 0x2aa2a22a2aa2a22aULL
#define TLS_MARK2B 0x2bb2b22b2bb2b22bULL
#define TLS_MARKT  0x0000aaaa5555f000ULL
#define TLS_MARKT2 0x0000bbbb6666e000ULL
#ifndef NT_ARM_TLS
#define NT_ARM_TLS 0x401
#endif
#define TLS_HWCAP2_SME (1UL << 23)

static int tls_sme(void) {
    return (getauxval(26 /*AT_HWCAP2*/) & TLS_HWCAP2_SME) != 0;
}

/* Say so on `wfd`, then block in read(rfd), retried across EINTR; return
 * what TPIDR_EL0 held when the read returned, and in *t2 TPIDR2_EL0 (which
 * is set to TLS_MARK2A first) where there is SME. */
static unsigned long long tls_hold(int rfd, int wfd, int sme, unsigned long long *t2) {
    char c = 'r';
    unsigned long long tp, own, v2 = 0;
    __asm__ volatile("mrs %[own], tpidr_el0" : [own] "=r"(own));
    if (sme)
        __asm__ volatile("msr s3_3_c13_c0_5, %0" ::"r"(TLS_MARK2A));
    __asm__ volatile("mov x0, %[w]\n\tmov x1, %[b]\n\tmov x2, #1\n\t"
                     "mov x8, #64\n\t" /* write */
                     "svc #0\n"
                     "1:\n\t"
                     "mov x0, %[r]\n\tmov x1, %[b]\n\tmov x2, #1\n\t"
                     "mov x8, #63\n\t" /* read */
                     "svc #0\n\t"
                     "cmn x0, #4\n\t" /* -EINTR */
                     "b.eq 1b\n\t"
                     "mrs %[tp], tpidr_el0\n\t"
                     "msr tpidr_el0, %[own]"
                     : [tp] "=&r"(tp)
                     : [own] "r"(own), [w] "r"((long)wfd), [r] "r"((long)rfd),
                       [b] "r"(&c)
                     : "x0", "x1", "x2", "x8", "memory", "cc");
    if (sme)
        __asm__ volatile("mrs %0, s3_3_c13_c0_5" : "=r"(v2));
    *t2 = v2;
    return tp;
}

static const char *tls_word(unsigned long long v, unsigned long long own) {
    return v == own          ? "the tracer's own"
           : v == 0          ? "zero"
           : v == TLS_MARK2A ? "the tracee's marker"
           : v == TLS_MARK2B ? "the second marker"
           : v == TLS_MARKT  ? "the first write"
           : v == TLS_MARKT2 ? "the second write"
                             : "other";
}

/* GETREGSET of `len`: what came back, and the two words. */
static void tls_get(pid_t pid, size_t len, unsigned long long own) {
    unsigned long long w[4] = {1, 1, 1, 1};
    struct iovec io = {w, len};
    errno = 0;
    long r = ptrace(PTRACE_GETREGSET, pid, (void *)NT_ARM_TLS, &io);
    if (r != 0) {
        printf("tls get %zu: %s\n", len, ptres(r));
        return;
    }
    printf("tls get %zu: iov_len %zu, %s, %s\n", len, io.iov_len,
           tls_word(w[0], own), io.iov_len > 8 ? tls_word(w[1], own) : "-");
}

static void tls_set(pid_t pid, size_t len, unsigned long long a,
                    unsigned long long b) {
    unsigned long long w[4] = {a, b, 0, 0};
    struct iovec io = {w, len};
    errno = 0;
    long r = ptrace(PTRACE_SETREGSET, pid, (void *)NT_ARM_TLS, &io);
    if (r != 0)
        printf("tls set %zu: %s\n", len, ptres(r));
    else
        printf("tls set %zu: iov_len %zu\n", len, io.iov_len);
}

static int sc_tls(void) {
    int in[2], ready[2], rep[2];
    if (pipe(in) != 0 || pipe(ready) != 0 || pipe(rep) != 0)
        return 1;
    int sme = tls_sme();
    unsigned long long own;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(own));
    pid_t pid = fork();
    if (pid == 0) {
        unsigned long long v[2];
        v[0] = tls_hold(in[0], ready[1], sme, &v[1]);
        ssize_t ignore = write(rep[1], v, sizeof v);
        (void)ignore;
        _exit(0);
    }
    char c;
    if (read(ready[0], &c, 1) != 1)
        return 1;
    usleep(100000);
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    int st;
    wait_for(pid, &st);
    printf("attach %s\n",
           (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP) ? "stopped" : "odd");
    /* What the CPU has is the host's, either side: not compared, but what
     * the second word should be follows from it. */
    tls_get(pid, 16, own);
    tls_get(pid, 8, own);
    tls_get(pid, 4, own);
    tls_get(pid, 12, own);
    tls_get(pid, 32, own);
    tls_set(pid, 12, TLS_MARKT, TLS_MARK2B);
    tls_get(pid, 16, own);
    tls_set(pid, 32, TLS_MARKT, TLS_MARK2B);
    tls_get(pid, 16, own);
    tls_set(pid, 8, TLS_MARKT2, 0);
    tls_get(pid, 16, own);
    ssize_t ignore = write(in[1], "x", 1);
    (void)ignore;
    ptrace(PTRACE_CONT, pid, 0, 0);
    unsigned long long v[2] = {0, 0};
    ssize_t n = read(rep[0], v, sizeof v);
    if (n != (ssize_t)sizeof v)
        printf("tracee saw nothing\n");
    else
        printf("tracee saw %s, %s\n", tls_word(v[0], own),
               sme ? tls_word(v[1], own) : "-");
    wait_for(pid, &st);
    show(st);
    return 0;
}
#endif

/* PTRACE_ATTACH to a thread blocked in a syscall — the state a crash reporter
 * or a debugger finds most threads in. The kernel stops it mid-call and shows
 * the call as one it is going to restart: the registers are the thread's own,
 * its arguments in place, pc at the syscall instruction (arm64 rewinds before
 * the stop; x86-64 after it, so there it is still past the instruction), and
 * when the stop ends the call is made again — with whatever the tracer left in
 * the registers. It did not look like that here: a call the emulation was
 * making for the thread showed the native tier's own pc and sp; one made in the
 * SIGSYS handler could not be stopped at all until it returned, the attach
 * hanging meanwhile; and the kick that does the stopping ended the call with
 * EINTR instead of letting it restart.
 *
 * Two calls, through one svc of a known address: a read on a pipe, which the
 * seccomp tier leaves native, and an accept, which it traps. The tracer checks
 * the registers, points the read at another pipe, and lets both go; the
 * tracee reports what each call returned. */
#if defined(__aarch64__)
#define R_ARG0(r)        ((r).x[0])
#define R_SP(r)          ((r).sp)
#define R_BLOCKED_PC(at) (at)
#define NR_READ          63
#define NR_ACCEPT4       242
#else
#define R_ARG0(r)        ((r).rdi)
#define R_SP(r)          ((r).rsp)
#define R_BLOCKED_PC(at) ((at) + 2)
#define NR_READ          0
#define NR_ACCEPT4       288
#endif

extern char blk_svc[];

/* The one syscall instruction both calls are made through, at blk_svc. */
__attribute__((noinline)) static long blk_call(long nr, long a0, long a1,
                                               long a2) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = 0;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile(".globl blk_svc\nblk_svc:\n\tsvc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                     : "memory");
    return x0;
#else
    long ret;
    register long r10 __asm__("r10") = 0;
    __asm__ volatile(".globl blk_svc\nblk_svc:\n\tsyscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
#endif
}

static pid_t blk_child;
static void blk_hung(int s) {
    (void)s;
    printf("attach hung\n");
    kill(blk_child, SIGKILL);
    _exit(1);
}

/* Attach to `pid`, blocked in blk_call with `fd` as its first argument and
 * its stack around `near`, and report the stop. */
static int blk_attach(pid_t pid, long fd, unsigned long near) {
    blk_child = pid;
    signal(SIGALRM, blk_hung);
    alarm(20);
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        return -1;
    }
    int st;
    wait_for(pid, &st);
    alarm(0);
    printf("attach %s\n",
           (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP) ? "stopped" : "odd");
    struct uregs r;
    if (getregs(pid, &r) != 0) {
        printf("getregs failed %d\n", errno);
        return -1;
    }
    unsigned long sp = (unsigned long)R_SP(r);
    printf("pc where the kernel shows a blocked call: %s\n",
           R_PC(r) == (unsigned long long)R_BLOCKED_PC((unsigned long)blk_svc)
               ? "yes"
               : "no");
    printf("arg0 the fd: %s\n", (long)R_ARG0(r) == fd ? "yes" : "no");
    printf("sp the thread's own: %s\n",
           sp <= near && near - sp < 65536 ? "yes" : "no");
    return 0;
}

/* Block every signal in the calling thread, as GLib's threads do: no mask
 * holds back the kernel's SIGSTOP, so an attach stops such a thread all the
 * same. The one the emulation stops threads with is an ordinary signal, which
 * a thread like this held pending for good — a crashed Chrome hung on its gmain
 * thread, crashpad waiting for the stop. */
static void block_all(void) {
    sigset_t all;
    sigfillset(&all);
    sigprocmask(SIG_SETMASK, &all, 0);
}

static int sc_blocked(int mask) {
    /* The read: on pipe a, redirected by the tracer to pipe b. */
    int a[2], b[2], ready[2], rep[2];
    if (pipe(a) != 0 || pipe(b) != 0 || pipe(ready) != 0 || pipe(rep) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        if (mask)
            block_all();
        unsigned long here = (unsigned long)&here;
        ssize_t ignore = write(ready[1], &here, sizeof here);
        char c = 0;
        long n = blk_call(NR_READ, a[0], (long)&c, 1);
        long out[2] = {n, c};
        ignore = write(rep[1], out, sizeof out);
        (void)ignore;
        _exit(0);
    }
    unsigned long near = 0;
    if (read(ready[0], &near, sizeof near) != sizeof near)
        return 1;
    usleep(200000); /* asleep in the read by now */
    if (blk_attach(pid, a[0], near) != 0) {
        kill(pid, SIGKILL);
        return 1;
    }
    struct uregs r;
    getregs(pid, &r);
    R_ARG0(r) = (unsigned long long)b[0];
    printf("redirect to the other pipe: %s\n", setregs(pid, &r) == 0 ? "ok" : "failed");
    ptrace(PTRACE_DETACH, pid, 0, 0);
    ssize_t ignore = write(b[1], "B", 1);
    ignore = write(a[1], "A", 1);
    (void)ignore;
    long out[2] = {0, 0};
    if (read(rep[0], out, sizeof out) != sizeof out)
        return 1;
    printf("read returned %s\n",
           out[0] == 1 && out[1] == 'B' ? "the other pipe's byte"
           : out[0] == 1               ? "the first pipe's byte"
           : out[0] == -EINTR          ? "EINTR"
                                       : "something else");
    int st;
    wait_for(pid, &st);
    show(st);

    /* The accept: on a listening socket of its own, let go untouched, and
     * then given a connection. */
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(ls, 1) != 0 || getsockname(ls, (struct sockaddr *)&sa, &sl) != 0)
        return 1;
    pid = fork();
    if (pid == 0) {
        if (mask)
            block_all();
        unsigned long here = (unsigned long)&here;
        ssize_t ignore = write(ready[1], &here, sizeof here);
        long n = blk_call(NR_ACCEPT4, ls, 0, 0);
        long out[2] = {n, 0};
        ignore = write(rep[1], out, sizeof out);
        (void)ignore;
        _exit(0);
    }
    if (read(ready[0], &near, sizeof near) != sizeof near)
        return 1;
    usleep(200000);
    if (blk_attach(pid, ls, near) != 0) {
        kill(pid, SIGKILL);
        return 1;
    }
    ptrace(PTRACE_DETACH, pid, 0, 0);
    int cs = socket(AF_INET, SOCK_STREAM, 0);
    if (cs < 0 || connect(cs, (struct sockaddr *)&sa, sizeof sa) != 0)
        return 1;
    if (read(rep[0], out, sizeof out) != sizeof out)
        return 1;
    printf("accept returned %s\n", out[0] >= 0         ? "a connection"
                                   : out[0] == -EINTR ? "EINTR"
                                                      : "an error");
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* ...and a thread with every signal blocked that never sleeps, making calls
 * the seccomp tier traps (a mkdir and an rmdir of one directory) as fast as it
 * can, attached and detached a hundred times. Each attach must stop it. And
 * none may cost it a call or make one twice: on the seccomp tier the stop is
 * sent as a SIGSYS of ours, a SIGSYS pending when the thread traps absorbs the
 * trap's, and the call the kernel then skips returns its own first argument
 * (AT_FDCWD, -100) unless it is made again — but not one a handler of ours
 * already made, which a second mkdir would answer EEXIST. The thread counts
 * the calls that answered anything but 0. */
#define SPIN_ROUNDS 100

static int sc_blockspin(const char *self) {
    char dir[4096];
    snprintf(dir, sizeof dir, "%s.spin.d", self);
    rmdir(dir);
    volatile unsigned long *shared =
        mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED)
        return 1;
    shared[0] = shared[1] = 0; /* calls made, calls that answered wrongly */
    pid_t pid = fork();
    if (pid == 0) {
        block_all();
        for (;;) {
            if (syscall(SYS_mkdirat, AT_FDCWD, dir, 0700) != 0)
                shared[1]++;
            if (syscall(SYS_unlinkat, AT_FDCWD, dir, AT_REMOVEDIR) != 0)
                shared[1]++;
            shared[0]++;
        }
    }
    while (shared[0] < 100)
        usleep(1000);
    int stopped = 0;
    signal(SIGALRM, blk_hung);
    blk_child = pid;
    for (int i = 0; i < SPIN_ROUNDS; i++) {
        alarm(20);
        if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0)
            break;
        int st;
        wait_for(pid, &st);
        alarm(0);
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP)
            stopped++;
        ptrace(PTRACE_DETACH, pid, 0, 0);
        unsigned long seen = shared[0];
        while (shared[0] == seen) /* running again before the next attach */
            usleep(100);
    }
    printf("attached to a spinning thread with every signal blocked: %s\n",
           stopped == SPIN_ROUNDS ? "stopped every time" : "missed stops");
    printf("every call it made answered as it should: %s\n",
           shared[1] ? "no" : "yes");
    kill(pid, SIGKILL);
    int st;
    wait_for(pid, &st);
    show(st);
    rmdir(dir);
    return 0;
}

/* Tasks a tracee makes after the attach, which the tracer does not follow:
 * a thread (no PTRACE_O_TRACECLONE) and a fork child (no TRACEFORK). The
 * kernel runs both as any untraced task. The native tier's tracee filter traps every
 * call, and a thread's clone and a fork both hand it on, but not the record
 * that says the task carries it: every call the dispatcher does not handle
 * itself (sched_yield, getpid, write) came back ENOSYS in the new task. Each
 * makes a handful and counts the ones that failed. */
static int after_calls(int fd) {
    int bad = 0;
    struct timespec ts = {0, 1000};
    bad += syscall(SYS_getpid) <= 0;
    bad += syscall(SYS_getppid) <= 0;
    bad += syscall(SYS_gettid) <= 0;
    bad += syscall(SYS_sched_yield) != 0;
    bad += syscall(SYS_nanosleep, &ts, 0) != 0;
    bad += syscall(SYS_write, fd, "x", 1) != 1;
    void *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bad += m == MAP_FAILED || munmap(m, 4096) != 0;
    int d = dup(fd);
    bad += d < 0 || close(d) != 0;
    return bad;
}

static volatile int *g_after;
static int g_after_fd;

static void *after_thr(void *a) {
    (void)a;
    g_after[0] = after_calls(g_after_fd);
    g_after[1] = 1;
    return 0;
}

/* `tracee_work` runs in the tracee once its tracer has attached and let it
 * go; the tracer then follows it to its exit. */
static int after_run(void (*tracee_work)(void), const char *what) {
    int go[2], sink[2];
    if (pipe(go) != 0 || pipe(sink) != 0)
        return 1;
    g_after = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
                   -1, 0);
    if (g_after == MAP_FAILED)
        return 1;
    g_after[0] = -1;
    g_after[1] = 0;
    g_after_fd = sink[1];
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        if (read(go[0], &c, 1) != 1)
            _exit(3);
        tracee_work();
        _exit(g_after[1] ? 0 : 4);
    }
    int st;
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    wait_for(pid, &st);
    ptrace(PTRACE_CONT, pid, 0, 0);
    if (write(go[1], "g", 1) != 1)
        return 1;
    for (;;) {
        wait_for(pid, &st);
        if (!WIFSTOPPED(st))
            break;
        ptrace(PTRACE_CONT, pid, 0,
               WSTOPSIG(st) == SIGSTOP || WSTOPSIG(st) == SIGTRAP
                   ? 0
                   : WSTOPSIG(st));
    }
    printf("%s made its calls: %s\n", what,
           !g_after[1]   ? "never ran"
           : g_after[0] ? "some failed"
                        : "yes");
    show(st);
    return 0;
}

static void after_thread(void) {
    pthread_t t;
    if (pthread_create(&t, 0, after_thr, 0) == 0)
        pthread_join(t, 0);
}

static void after_fork(void) {
    pid_t g = fork();
    if (g == 0) {
        after_thr(0);
        _exit(0);
    }
    int st;
    while (waitpid(g, &st, 0) < 0 && errno == EINTR)
        ;
}

/* A signal a call sends its own thread is taken on the way back to user
 * space, after the call's exit stop: a tgkill of its own thread, and a write
 * to a pipe nobody reads (SIGPIPE). The kill(SIGSTOP) before them is the mark
 * PTRACE_SYSCALL starts from, with nothing in between. A dispatch running
 * from guest context (a bounced call) took the stop in the middle of the
 * call, ahead of its exit stop. */
static int sc_sigafter(void) {
    int pp[2];
    if (pipe(pp) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        pid_t p = getpid(), t = (pid_t)syscall(SYS_gettid);
        close(pp[0]);
        child_start();
        syscall(SYS_kill, p, SIGSTOP);
        syscall(SYS_tgkill, p, t, SIGUSR1);
        syscall(SYS_write, pp[1], "x", 1);
        _exit(5);
    }
    close(pp[0]);
    close(pp[1]);
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACESYSGOOD);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* stop 19: the mark */
    /* tgkill's entry and exit, its SIGUSR1; write's entry and exit, its
     * SIGPIPE; exit_group's entry -- each signal suppressed. */
    for (int i = 0; i < 7; i++) {
        ptrace(PTRACE_SYSCALL, pid, 0, 0);
        wait_for(pid, &st);
        show(st);
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* A death by signal under PTRACE_O_TRACEEXIT: the signal's stop, then the
 * exit event with the signal as its code, then the death. The event used to
 * be skipped. */
static int sc_sigdeath(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        raise(SIGTERM);
        _exit(5);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACEEXIT);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* stop 15 */
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)SIGTERM);
    wait_for(pid, &st);
    show(st); /* event 6 */
    unsigned long msg = 0;
    ptrace(PTRACE_GETEVENTMSG, pid, 0, &msg);
    printf("exit event code %lu\n", msg);
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* Two signals pending at once are stopped for one at a time, lowest first --
 * raised here the other way round. The second used to nest over the first and
 * be stopped for ahead of it. */
static int sc_sigpair(void) {
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t ss;
        sigemptyset(&ss);
        sigaddset(&ss, SIGUSR1);
        sigaddset(&ss, SIGUSR2);
        sigprocmask(SIG_BLOCK, &ss, 0);
        child_start();
        raise(SIGUSR2);
        raise(SIGUSR1);
        sigprocmask(SIG_UNBLOCK, &ss, 0);
        _exit(5);
    }
    expect_first_stop(pid);
    int st;
    for (int i = 0; i < 3; i++) {
        ptrace(PTRACE_CONT, pid, 0, 0);
        wait_for(pid, &st);
        show(st); /* stop 10, stop 12, exited 5 */
    }
    return 0;
}

/* A signal the tracer substitutes at a signal-delivery stop is delivered in
 * the stop's place, by its own disposition, and stopped for no second time;
 * a substituted SIGSTOP makes a group stop. The substitute used to be raised
 * anew: stopped for again, and a SIGSTOP stopped the process for real, the
 * tracer then waiting on it forever. */
static volatile sig_atomic_t g_subst_got;

static void subst_handler(int sig) {
    g_subst_got = sig;
}

static int sc_subst(void) {
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGUSR2, subst_handler);
        child_start();
        raise(SIGUSR1);
        int got = g_subst_got;
        raise(SIGUSR1);
        _exit(got == SIGUSR2 ? 7 : 8);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st); /* stop 10 */
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)SIGUSR2);
    wait_for(pid, &st);
    show(st); /* stop 10: the second raise, SIGUSR2's handler having run */
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)SIGSTOP);
    wait_for(pid, &st);
    show(st); /* stop 19: the group stop */
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st); /* exited 7 */
    return 0;
}

#if defined(__aarch64__)
/* kill(self, SIGSTOP), then at once one svc of `nr` with x0..x2: nothing in
 * between for a PTRACE_SYSCALL from the stop to land on. pt_site is the
 * second svc. */
extern char pt_site[];
__attribute__((noinline)) static long stop_then(long self, long nr, long a0,
                                                long a1, long a2) {
    register long x0 __asm__("x0") = self;
    register long x1 __asm__("x1") = SIGSTOP;
    register long x2 __asm__("x2") = a2;
    register long x8 __asm__("x8") = 129; /* kill */
    __asm__ volatile("svc #0\n\t"
                     "mov x0, %[a0]\n\tmov x1, %[a1]\n\tmov x8, %[nr]\n\t"
                     ".globl pt_site\npt_site:\n\tsvc #0"
                     : "+r"(x0), "+r"(x1), "+r"(x8)
                     : [a0] "r"(a0), [a1] "r"(a1), [nr] "r"(nr), "r"(x2)
                     : "memory");
    return x0;
}

static int scnum(pid_t pid) {
    int n = 0x7777;
    struct iovec io = {&n, sizeof n};
    ptrace(PTRACE_GETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &io);
    return n;
}

static void set_scnum(pid_t pid, int n) {
    struct iovec io = {&n, sizeof n};
    ptrace(PTRACE_SETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &io);
}

/* NT_ARM_SYSTEM_CALL, the kernel's regs->syscallno: the call's number at its
 * entry and exit stops, and -1 at every other stop -- a signal's, the first
 * stop of all -- where a write lasts until the kernel is entered again: the
 * next signal's stop of the same way back to user space and the group stop a
 * substituted SIGSTOP makes both show it. The emulation showed the last
 * call's number everywhere. */
static int sc_scnum(void) {
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t ss;
        sigemptyset(&ss);
        sigaddset(&ss, SIGUSR1);
        sigaddset(&ss, SIGUSR2);
        sigprocmask(SIG_BLOCK, &ss, 0);
        child_start();
        stop_then(getpid(), 173 /*getppid*/, 0, 0, 0);
        raise(SIGUSR1);
        raise(SIGUSR2);
        sigprocmask(SIG_UNBLOCK, &ss, 0);
        _exit(5);
    }
    expect_first_stop(pid);
    printf("first stop: %d\n", scnum(pid));
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACESYSGOOD);
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st;
    wait_for(pid, &st);
    show(st);
    printf("kill's stop: %d\n", scnum(pid));
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    wait_for(pid, &st);
    printf("entry stop: %d\n", scnum(pid));
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    wait_for(pid, &st);
    printf("exit stop: %d\n", scnum(pid));
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st); /* stop 10 */
    printf("signal stop: %d\n", scnum(pid));
    set_scnum(pid, 55);
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st); /* stop 12 */
    printf("next signal's stop: %d\n", scnum(pid));
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)SIGSTOP);
    wait_for(pid, &st);
    show(st); /* stop 19 */
    printf("group stop: %d\n", scnum(pid));
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* A read whose descriptor the tracer changed at the entry stop, cut short by
 * a signal: the exit stop shows ERESTARTSYS, the signal's stop shows the read
 * about to be made again -- pc at the svc, x0 its own descriptor, as the svc
 * found it -- and the restart is that read: with an SA_RESTART handler, with
 * the signal suppressed; a handler without SA_RESTART gets EINTR. The
 * emulation stopped for the signal in the middle of the call, with its own
 * pc and registers, and a restart was made with the tracer's descriptor. */
static volatile unsigned long long g_rs_x0, g_rs_pc;
static volatile int g_rs_sig;

static void rs_handler(int sig, siginfo_t *si, void *uv) {
    (void)si;
    ucontext_t *uc = uv;
    g_rs_sig = sig;
    g_rs_x0 = uc->uc_mcontext.regs[0];
    g_rs_pc = uc->uc_mcontext.pc;
}

static void rs_case(const char *name, int flags) {
    int a[2], b[2], rep[2];
    if (pipe(a) || pipe(b) || pipe(rep) || write(a[1], "A", 1) != 1)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        if (flags >= 0) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_sigaction = rs_handler;
            sa.sa_flags = SA_SIGINFO | flags;
            sigaction(SIGUSR1, &sa, 0);
        }
        child_start();
        char c = 0;
        long r = stop_then(getpid(), 63 /*read*/, a[0], (long)&c, 1);
        long out[5] = {r, c, g_rs_sig, (long)g_rs_x0, (long)g_rs_pc};
        _exit(write(rep[1], out, sizeof out) == (ssize_t)sizeof out ? 0 : 1);
    }
    unsigned long long site = (unsigned long long)pt_site;
    struct uregs r;
    int st;
    printf("%s:\n", name);
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)O_TRACESYSGOOD);
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st); /* stop 19 */
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    wait_for(pid, &st);
    getregs(pid, &r);
    printf("entry: x0 %s\n", r.x[0] == (unsigned long long)a[0] ? "own" : "other");
    r.x[0] = (unsigned long long)b[0];
    setregs(pid, &r);
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    usleep(200000);
    kill(pid, SIGUSR1);
    wait_for(pid, &st);
    getregs(pid, &r);
    printf("exit: %ld\n", (long)r.x[0]);
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    wait_for(pid, &st);
    show(st); /* stop 10 */
    getregs(pid, &r);
    printf("signal stop: pc %s, x0 %s\n",
           r.pc == site ? "at the svc" : r.pc == site + 4 ? "past the svc" : "elsewhere",
           r.x[0] == (unsigned long long)a[0] ? "own" : "other");
    /* Delivered to the handler, or suppressed where there is none. */
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)(flags >= 0 ? SIGUSR1 : 0));
    long out[5] = {0};
    /* A restart made with the tracer's descriptor blocks on it -- what a
     * kernel that keeps orig_x0 in step with a tracer's x0 does (e057b9477232)
     * -- so it is fed a byte after a second, rather than waited for. */
    struct pollfd pf = {rep[0], POLLIN, 0};
    if (poll(&pf, 1, 1000) != 1 && write(b[1], "B", 1) != 1)
        return;
    if (read(rep[0], out, sizeof out) != (ssize_t)sizeof out)
        return;
    wait_for(pid, &st);
    show(st);
    printf("read: %ld '%c'\n", out[0], out[1] ? (char)out[1] : '-');
    if (flags >= 0)
        printf("handler: x0 %s, pc %s\n",
               out[3] == a[0] ? "own" : out[3] == -EINTR ? "EINTR" : "other",
               out[4] == (long)site ? "at the svc"
               : out[4] == (long)site + 4 ? "past the svc" : "elsewhere");
    close(a[0]); close(a[1]); close(b[0]); close(b[1]);
    close(rep[0]); close(rep[1]);
}

static int sc_restart(void) {
    rs_case("SA_RESTART handler", SA_RESTART);
    rs_case("handler", 0);
    rs_case("suppressed", -1);
    return 0;
}
#endif

/* The stops around an execve followed with PTRACE_SYSCALL, counted the way
 * strace counts them, entry and exit in turn: its entry, PTRACE_EVENT_EXEC
 * with the option, then its exit stop with 0 -- or, without the option, the
 * exit stop and then the legacy SIGTRAP. The exit stop used to be left out,
 * and every stop after an exec was taken for the other kind. */
static int sc_execsys(const char *self, int opt) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        execl(self, self, "hello", (char *)0);
        _exit(88);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0,
           (void *)(long)(O_TRACESYSGOOD | (opt ? O_TRACEEXEC : 0)));
    int st, in = 0, seen = 0;
    for (;;) {
        ptrace(PTRACE_SYSCALL, pid, 0, 0);
        wait_for(pid, &st);
        if (!WIFSTOPPED(st)) {
            show(st);
            return 0;
        }
        if (WSTOPSIG(st) != (SIGTRAP | 0x80)) {
            show(st); /* event 4, or the legacy stop 5 */
            continue;
        }
        struct uregs r;
        getregs(pid, &r);
        in = !in;
        if (in && !seen && R_SYSNO(r) == NR_EXECVE) {
            printf("execve entry\n");
            seen = 1;
        } else if (!in && seen == 1) {
            /* The stop's own number tells an exit stop of the execve from
             * the next call's entry, whose x0 may well be 0 too (brk). */
#if defined(__aarch64__)
            long nr = scnum(pid);
#else
            long nr = R_SYSNO(r);
#endif
            printf("execve exit %ld%s\n", R_RET(r),
                   nr == NR_EXECVE ? "" : " at another call's stop");
            seen = 2;
        }
    }
}

/* A child the tracer follows from a fork: each call it makes has an entry
 * and an exit stop, its first included. That first exit stop used to be
 * skipped -- a skip meant for the clone the child came out of, which it had
 * no stop for to begin with -- and strace -f took every stop of the child
 * after it for the other kind. The child is a raw clone, so its first calls
 * are the ones below, whatever the libc. */
static int sc_forksys(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        long c = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
        if (c == 0) {
            syscall(SYS_getpid);
            syscall(SYS_getpid);
            syscall(SYS_exit, 3);
        }
        int s2 = 0;
        waitpid((pid_t)c, &s2, 0);
        _exit(WIFEXITED(s2) ? WEXITSTATUS(s2) : 99);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)(O_TRACESYSGOOD | O_TRACEFORK));
    ptrace(PTRACE_CONT, pid, 0, 0);
    int st, pst = 0, in = 0, pdone = 0, kdone = 0;
    while (!pdone || !kdone) {
        pid_t w = waitpid(-1, &st, __WALL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            printf("wait failed %d\n", errno);
            return 1;
        }
        if (w == pid) {
            if (!WIFSTOPPED(st)) {
                pst = st;
                pdone = 1;
                continue;
            }
            int sig = (st >> 16) || WSTOPSIG(st) == SIGTRAP ? 0 : WSTOPSIG(st);
            ptrace(PTRACE_CONT, pid, 0, (void *)(long)sig);
            continue;
        }
        if (!WIFSTOPPED(st)) {
            show(st);
            kdone = 1;
            continue;
        }
        if (WSTOPSIG(st) == (SIGTRAP | 0x80)) {
            struct uregs r;
            getregs(w, &r);
            in = !in;
            if (in)
                printf("entry %s\n", R_SYSNO(r) == NR_GETPID ? "getpid" : "other");
            else
                printf("exit %s\n", R_RET(r) == w ? "self" : "other");
        } else {
            show(st); /* the first stop of an auto-attached child */
        }
        ptrace(PTRACE_SYSCALL, w, 0, 0);
    }
    show(pst);
    return 0;
}

/* A traced program's wait4 cut short by a signal: made again under an
 * SA_RESTART handler, EINTR without one, as do_wait's ERESTARTSYS has it.
 * The wait the emulation polls for a traced program answered EINTR both
 * times. The exit code says which came out right (1 and 2). */
static volatile sig_atomic_t g_wr_hits;

static void wr_alarm(int sig) {
    (void)sig;
    g_wr_hits++;
}

static int sc_waitrestart(void) {
    pid_t pid = fork();
    if (pid == 0) {
        child_start();
        int code = 0;
        for (int k = 0; k < 2; k++) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = wr_alarm;
            sa.sa_flags = k ? 0 : SA_RESTART;
            sigaction(SIGALRM, &sa, 0);
            pid_t c = fork();
            if (c == 0) {
                usleep(300000);
                _exit(7);
            }
            struct itimerval it = {{0, 0}, {0, 50000}};
            setitimer(ITIMER_REAL, &it, 0);
            int s2 = 0;
            pid_t r = waitpid(c, &s2, 0);
            if (k == 0 && r == c && WIFEXITED(s2) && WEXITSTATUS(s2) == 7)
                code |= 1;
            if (k == 1 && r < 0 && errno == EINTR) {
                code |= 2;
                waitpid(c, &s2, 0);
            }
        }
        _exit(code);
    }
    expect_first_stop(pid);
    int st, sig = 0;
    for (;;) {
        ptrace(PTRACE_CONT, pid, 0, (void *)(long)sig);
        wait_for(pid, &st);
        if (!WIFSTOPPED(st)) {
            show(st);
            return 0;
        }
        sig = WSTOPSIG(st);
        if (sig == SIGALRM)
            show(st);
    }
}

/* Job control of a traced child, seen by its parent while a third process
 * traces both: the child stopped by the parent's SIGSTOP for the parent's
 * waitpid(WUNTRACED), continued by its SIGCONT for waitpid(WCONTINUED). The
 * tracer sees the SIGSTOP's own signal-delivery stop, the group stop after it
 * let the signal through, and SIGCONT's delivery stop, after which the
 * child's SIGCONT handler runs and says so. The group stop used to come
 * without the delivery stop, the parent's wait waited forever (nothing told
 * it of a stop its child never made in the kernel), and SIGCONT was never
 * delivered at all. The parent's exit code says which came out right (1, 2,
 * 4 and 8). */
static int g_jc_fd = -1;

static void jc_cont(int sig) {
    (void)sig;
    syscall(SYS_write, g_jc_fd, "c", 1);
}

/* A build that gets this wrong leaves the parent waiting forever and the
 * child stopped, both holding the harness's pipe after the tracer is timed
 * out; so the tracer gives up first, and takes its whole group with it. */
static void jc_timeout(int sig) {
    (void)sig;
    printf("timed out\n");
    kill(0, SIGKILL);
}

static int sc_jobctl(void) {
    setpgid(0, 0);
    signal(SIGALRM, jc_timeout);
    alarm(30);
    pid_t p = fork();
    if (p == 0) {
        child_start();
        int pp[2];
        if (pipe(pp) != 0)
            _exit(98);
        pid_t c = fork();
        if (c == 0) {
            g_jc_fd = pp[1];
            signal(SIGCONT, jc_cont);
            syscall(SYS_write, pp[1], "x", 1);
            for (;;)
                pause();
        }
        char b = 0;
        while (read(pp[0], &b, 1) < 0 && errno == EINTR)
            ;
        int code = 0, s2 = 0;
        kill(c, SIGSTOP);
        if (waitpid(c, &s2, WUNTRACED) == c && WIFSTOPPED(s2) &&
            WSTOPSIG(s2) == SIGSTOP)
            code |= 1;
        kill(c, SIGCONT);
        if (waitpid(c, &s2, WCONTINUED) == c && WIFCONTINUED(s2))
            code |= 2;
        while (read(pp[0], &b, 1) < 0 && errno == EINTR)
            ;
        if (b == 'c')
            code |= 8;
        kill(c, SIGKILL);
        if (waitpid(c, &s2, 0) == c && WIFSIGNALED(s2) && WTERMSIG(s2) == SIGKILL)
            code |= 4;
        _exit(code);
    }
    expect_first_stop(p);
    ptrace(PTRACE_SETOPTIONS, p, 0, (void *)(long)O_TRACEFORK);
    ptrace(PTRACE_CONT, p, 0, 0);
    int st, pst = 0, n = 0, pdone = 0, cdone = 0;
    while (!pdone || !cdone) {
        pid_t w = waitpid(-1, &st, __WALL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            printf("wait failed %d\n", errno);
            return 1;
        }
        if (w == p) {
            if (!WIFSTOPPED(st)) {
                pst = st;
                pdone = 1;
                continue;
            }
            int sig = (st >> 16) || WSTOPSIG(st) == SIGTRAP ? 0 : WSTOPSIG(st);
            ptrace(PTRACE_CONT, p, 0, (void *)(long)sig);
            continue;
        }
        if (!WIFSTOPPED(st)) {
            show(st); /* killed 9 */
            cdone = 1;
            continue;
        }
        /* 1 the child's first stop, 2 the SIGSTOP's delivery stop (let
         * through), 3 the group stop, 4 SIGCONT's delivery stop (let
         * through). */
        n++;
        show(st);
        int inj = n == 2 ? SIGSTOP : n == 4 ? SIGCONT : 0;
        ptrace(PTRACE_CONT, w, 0, (void *)(long)inj);
    }
    alarm(0);
    show(pst);
    return 0;
}

static int sc_threadafter(void) {
    return after_run(after_thread, "a thread made after the attach");
}

static int sc_forkafter(void) {
    return after_run(after_fork, "a fork child made after the attach");
}

/* A tracee that dies in its stop. A stop holds nothing back from a SIGKILL,
 * nor from the exit_group of another thread of the tracee's process: the
 * requests of its tracer are ESRCH from there, and its wait has the death. One
 * tracee is the tracer's own child, ended by a thread the tracer does not
 * follow; the other is followed through a fork, no child of the tracer's, and
 * killed. */
static int g_sd_go[2];

static void *sd_thread(void *a) {
    char c;
    if (read(g_sd_go[0], &c, 1) == 1)
        syscall(SYS_exit_group, 7);
    return a;
}

static void sd_asks(pid_t pid) {
    struct uregs r;
    char b[8];
    struct iovec l = {b, sizeof b}, m = {b, sizeof b};
    errno = 0;
    printf("registers %s", getregs(pid, &r) == 0 ? "read" : strerror(errno));
    errno = 0;
    printf(", memory %s", process_vm_readv(pid, &l, 1, &m, 1, 0) > 0 ? "read" : strerror(errno));
    errno = 0;
    printf(", resumed: %s\n", ptrace(PTRACE_CONT, pid, 0, 0) == 0 ? "yes" : strerror(errno));
}

static int sc_stopdeath(void) {
    int st;
    siginfo_t si;
    alarm(30);
    if (pipe(g_sd_go) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        pthread_t t;
        pthread_create(&t, 0, sd_thread, 0);
        child_start();
        for (;;)
            syscall(SYS_getppid);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)O_TRACESYSGOOD);
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    if (write(g_sd_go[1], "g", 1) != 1)
        return 1;
    /* Its death. But any wait of a tracer's is answered by a stop as well, and
     * an older kernel has one here now and then (seen on 3.18 to 5.15, not on
     * 7.0): a killed tracee goes through the stops on its way without sleeping
     * in them, and for that moment it is found in the exit stop of the call it
     * gives up (133), or, where an Android app's filter was asked about that
     * call, number -1 by then, in the one of a SIGSYS (31). pt_case takes those
     * out of the kernel's answer; the tier has none to show. */
    for (int told = 0; waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT) == 0 &&
                       si.si_code == CLD_TRAPPED; usleep(1000))
        if (!told++)
            printf("stopped by %d on its way to its end\n", si.si_status);
    sd_asks(pid);
    wait_for(pid, &st);
    show(st);

    pid = fork();
    if (pid == 0) {
        child_start();
        pid_t g = fork();
        if (g == 0)
            for (;;)
                syscall(SYS_getppid);
        waitpid(g, &st, 0);
        _exit(WIFSIGNALED(st) ? WTERMSIG(st) : 99);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(O_TRACESYSGOOD | O_TRACEFORK));
    ptrace(PTRACE_CONT, pid, 0, 0);
    wait_for(pid, &st);
    show(st);
    unsigned long msg = 0;
    ptrace(PTRACE_GETEVENTMSG, pid, 0, &msg);
    pid_t g = (pid_t)msg;
    wait_for(g, &st);
    show(st);
    ptrace(PTRACE_SYSCALL, g, 0, 0);
    wait_for(g, &st);
    show(st);
    kill(g, SIGKILL);
    usleep(200000);                     /* its memory goes after it does */
    sd_asks(g);
    wait_for(g, &st);
    show(st);
    /* Its parent, freed of the fork's stop, is told of it as well. */
    ptrace(PTRACE_CONT, pid, 0, 0);
    while (wait_for(pid, &st) > 0 && WIFSTOPPED(st))
        ptrace(PTRACE_CONT, pid, 0, 0);
    show(st);
    return 0;
}

/* A signal that comes while a thread is at a call's entry stop. The kernel goes
 * on into the call with the signal pending: one that need not wait is made and
 * has its result, one that would wait is cut short at once -- EINTR to a
 * handler without SA_RESTART. The tier cannot make a call with a signal pending
 * and had each of them cut short: FUTEX_WAKE, which nothing interrupts, came
 * back EINTR (the Go runtime dies of that: a program of its under `strace -f`
 * did half the time), and so did the read of a file. Prints what the tracee
 * got, with a handler of each kind. */
enum { ES_WAKE, ES_PPID, ES_OPEN, ES_DENTS, ES_FILE, ES_FCNTL, ES_PIPE_W, ES_PIPE_R,
       ES_EPOLL, ES_PPOLL, ES_WNOHANG, ES_EMPTY_R, ES_EMPTY_EP, ES_EMPTY_PP, ES_SLEEP, ES_N };
static const struct { const char *name; long nr; } g_es_call[ES_N] = {
    {"futex wake", SYS_futex},        {"getppid", SYS_getppid},
    {"openat", SYS_openat},           {"getdents64", SYS_getdents64},
    {"read file", SYS_read},          {"fcntl getfl", SYS_fcntl},
    {"write pipe", SYS_write},        {"read pipe", SYS_read},
    {"epoll ready", SYS_epoll_pwait}, {"ppoll ready", SYS_ppoll},
    {"wait4 nohang", SYS_wait4},      {"read empty pipe", SYS_read},
    {"epoll empty", SYS_epoll_pwait}, {"ppoll empty", SYS_ppoll},
    {"nanosleep", SYS_nanosleep},
};
static volatile int *g_es; /* [0] the call to signal, from 1; [1] signals taken */
static void es_handler(int s) { (void)s; g_es[1]++; }

static long es_make(int c, const char *self, const int *full, const int *empty) {
    static int word;
    static char buf[1024];
    struct timespec ts = {5, 0};
    struct pollfd pf = {c == ES_PPOLL ? full[0] : empty[0], POLLIN, 0};
    struct epoll_event ev = {.events = EPOLLIN}, got;
    int dir = -1, file = -1, ep = -1;
    if (c == ES_DENTS) dir = open("/", O_RDONLY | O_DIRECTORY);
    if (c == ES_FILE) file = open(self, O_RDONLY);
    if (c == ES_EPOLL || c == ES_EMPTY_EP) {
        ep = epoll_create1(0);
        epoll_ctl(ep, EPOLL_CTL_ADD, c == ES_EPOLL ? full[0] : empty[0], &ev);
    }
    long a[6] = {0};
    switch (c) {
    case ES_WAKE: a[0] = (long)&word; a[1] = 129; a[2] = 1; break; /* WAKE_PRIVATE */
    case ES_OPEN: a[0] = AT_FDCWD; a[1] = (long)self; a[2] = O_RDONLY; break;
    case ES_DENTS: a[0] = dir; a[1] = (long)buf; a[2] = sizeof buf; break;
    case ES_FILE: a[0] = file; a[1] = (long)buf; a[2] = 4; break;
    case ES_FCNTL: a[0] = full[0]; a[1] = F_GETFL; break;
    case ES_PIPE_W: a[0] = full[1]; a[1] = (long)"z"; a[2] = 1; break;
    case ES_PIPE_R: a[0] = full[0]; a[1] = (long)buf; a[2] = 1; break;
    case ES_EMPTY_R: a[0] = empty[0]; a[1] = (long)buf; a[2] = 1; break;
    case ES_EPOLL: case ES_EMPTY_EP:
        a[0] = ep; a[1] = (long)&got; a[2] = 1; a[3] = 5000; break;
    case ES_PPOLL: case ES_EMPTY_PP: a[0] = (long)&pf; a[1] = 1; a[2] = (long)&ts; break;
    case ES_WNOHANG: a[0] = -1; a[2] = WNOHANG; break;
    case ES_SLEEP: a[0] = (long)&ts; break;
    }
    g_es[0] = c + 1;
    long r = syscall(g_es_call[c].nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    int e = errno;
    g_es[0] = 0;
    if (r > 0 && c == ES_OPEN) close((int)r);
    if (dir >= 0) close(dir);
    if (file >= 0) close(file);
    if (ep >= 0) close(ep);
    errno = e;
    return r;
}

static int sc_entrysig(const char *self) {
    int st;
    g_es = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_es == MAP_FAILED)
        return 1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int full[2], empty[2];
        if (pipe(full) || pipe(empty) || write(full[1], "xy", 2) != 2)
            _exit(2);
        pid_t idle = fork(); /* for wait4 to find running */
        if (idle == 0)
            for (;;)
                pause();
        child_start();
        for (int f = 0; f < 2; f++) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = es_handler;
            sa.sa_flags = f ? SA_RESTART : 0;
            sigaction(SIGUSR1, &sa, 0);
            /* the empty pipe's read would be made again, and wait */
            for (int c = 0; c < ES_N; c++) {
                if (f && c == ES_EMPTY_R)
                    continue;
                g_es[1] = 0;
                long r = es_make(c, self, full, empty);
                printf("%s%s: %s, %d taken\n", g_es_call[c].name, f ? ", SA_RESTART" : "",
                       r >= 0 ? "made" : errno == EINTR ? "EINTR" : strerror(errno), g_es[1]);
            }
        }
        fflush(stdout);
        kill(idle, SIGKILL);
        waitpid(idle, 0, 0);
        _exit(0);
    }
    expect_first_stop(pid);
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)O_TRACESYSGOOD);
    long deliver = 0;
    for (;;) {
        struct uregs r;
        ptrace(PTRACE_SYSCALL, pid, 0, (void *)deliver);
        deliver = 0;
        if (wait_for(pid, &st) < 0 || !WIFSTOPPED(st))
            break;
        if (WSTOPSIG(st) != (SIGTRAP | 0x80)) {
            deliver = WSTOPSIG(st);
            continue;
        }
        int c = g_es[0];
        if (c && getregs(pid, &r) == 0 && R_SYSNO(r) == g_es_call[c - 1].nr) {
            g_es[0] = 0; /* its entry stop, the first since it was armed */
            syscall(SYS_tgkill, pid, pid, SIGUSR1);
        }
    }
    show(st);
    return 0;
}

/* blockspin's attach, to a thread made after its process was attached to:
 * one that carries the tracee's filter it inherited and no record of it. It
 * blocks every signal, so each attach reaches it as a SIGSYS of ours, and
 * spins on a call that only the inherited filter traps: lseek by one on a
 * file of its own, whose answer is the new offset. A call the SIGSYS displaced and that is not made
 * again answers its first argument; one made twice moves the offset by two. */
static volatile long *g_spin_sh;

static void *spin_thr(void *a) {
    int fd = (int)(long)a;
    block_all();
    g_spin_sh[2] = syscall(SYS_gettid);
    for (long want = 1;; want++) {
        if (syscall(SYS_lseek, fd, 1L, SEEK_CUR) != want) {
            g_spin_sh[1]++;
            want = lseek(fd, 0, SEEK_CUR);
        }
        g_spin_sh[0]++;
    }
    return 0;
}

static int sc_spinafter(const char *self) {
    g_spin_sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
                     -1, 0);
    int go[2];
    if (g_spin_sh == MAP_FAILED || pipe(go) != 0)
        return 1;
    g_spin_sh[0] = g_spin_sh[1] = g_spin_sh[2] = 0;
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        int fd = open(self, O_RDONLY);
        if (fd < 0 || read(go[0], &c, 1) != 1)
            _exit(3);
        pthread_t t;
        pthread_create(&t, 0, spin_thr, (void *)(long)fd);
        for (;;)
            pause();
    }
    int st;
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("attach failed %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    wait_for(pid, &st);
    ptrace(PTRACE_CONT, pid, 0, 0);
    if (write(go[1], "g", 1) != 1)
        return 1;
    while (g_spin_sh[0] < 100)
        usleep(1000);
    pid_t tid = (pid_t)g_spin_sh[2];
    int stopped = 0;
    signal(SIGALRM, blk_hung);
    blk_child = pid;
    for (int i = 0; i < SPIN_ROUNDS; i++) {
        alarm(20);
        if (ptrace(PTRACE_ATTACH, tid, 0, 0) != 0)
            break;
        while (waitpid(tid, &st, __WALL) < 0 && errno == EINTR)
            ;
        alarm(0);
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP)
            stopped++;
        ptrace(PTRACE_DETACH, tid, 0, 0);
        long seen = g_spin_sh[0];
        while (g_spin_sh[0] == seen)
            usleep(100);
    }
    printf("attached to a thread made after its process was: %s\n",
           stopped == SPIN_ROUNDS ? "stopped every time" : "missed stops");
    printf("every call it made answered as it should: %s\n",
           g_spin_sh[1] ? "no" : "yes");
    kill(pid, SIGKILL);
    wait_for(pid, &st);
    show(st);
    return 0;
}

/* An attach to a process that is stopped already, as strace starts its own
 * child (the child stops itself, the tracer waits for that, SEIZEs it and
 * sends it SIGCONT) and as strace -p and gdb -p find a stopped job. The
 * kernel's attach makes it a traced task still in its group stop
 * (JOBCTL_TRAP_STOP): the tracer's wait reports that stop at once -- by the
 * stop signal, as PTRACE_EVENT_STOP for a SEIZE -- before anything continues
 * it. A SIGCONT then asks every SEIZE'd tracee for an EVENT_STOP of SIGTRAP
 * (JOBCTL_TRAP_NOTIFY), taken at once by a LISTEN, else as the tracee goes
 * on, ahead of the SIGCONT's own stop; a running one is asked the same. A
 * tracer's resume lets the task run while its group stays stopped, and a
 * detach before any SIGCONT leaves it stopped again, with nothing new for its
 * parent's wait but a report it had not taken yet. An ATTACH's own SIGSTOP
 * waits behind the stop it found, for a resume, unless a SIGCONT flushes it.
 * The emulation attached a stopped process only once something continued it:
 * no first stop, and the stops a SIGCONT asks for only of a listening
 * tracee. */
static pid_t g_ss_kid;
static volatile sig_atomic_t g_ss_chld;
static void ss_chld(int s) {
    (void)s;
    g_ss_chld = 1;
}
static void ss_alarm(int s) {
    (void)s;
    if (g_ss_kid > 0)
        kill(g_ss_kid, SIGKILL);
    _exit(1);
}
static void ss_nap(int ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR)
        ;
}
static char ss_state(pid_t t) {
    char p[64], b[512];
    snprintf(p, sizeof p, "/proc/%d/stat", (int)t);
    FILE *f = fopen(p, "r");
    if (!f)
        return '?';
    char c = '?';
    if (fgets(b, sizeof b, f)) {
        char *r = strrchr(b, ')');
        if (r && r[1] && r[2])
            c = r[2];
    }
    fclose(f);
    return c;
}
static void ss_show(int st) {
    if (WIFSTOPPED(st) && (st >> 16))
        printf("  event %d sig %d\n", st >> 16, WSTOPSIG(st));
    else {
        printf("  ");
        show(st);
    }
}
static int ss_wait(pid_t pid, int *st) {
    int r;
    do
        r = waitpid(pid, st, __WALL);
    while (r < 0 && errno == EINTR);
    return r;
}

/* seize: SEIZE, else ATTACH; sig: what the child stops itself with; take:
 * its parent's wait takes that stop's report before the attach; cont: 0 no
 * SIGCONT, 1 SIGCONT and LISTEN, 2 SIGCONT and CONT; detach: detach from the
 * first stop instead. */
static void ss_leg(const char *name, int seize, int sig, int take, int cont,
                   int detach) {
    printf("%s\n", name);
    int go[2];
    if (pipe(go) != 0)
        exit(1);
    pid_t pid = fork();
    if (pid == 0) {
        setpgid(0, 0); /* not orphaned: a SIGTSTP stops it */
        close(go[1]);
        raise(sig);
        char c;
        while (read(go[0], &c, 1) < 0 && errno == EINTR)
            ;
        _exit(7);
    }
    g_ss_kid = pid;
    close(go[0]);
    int st;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    while (waitid(P_PID, pid, &si, WSTOPPED | WNOWAIT) < 0 && errno == EINTR)
        ;
    if (take)
        while (waitpid(pid, &st, WUNTRACED) < 0 && errno == EINTR)
            ;
    g_ss_chld = 0;
    long r = seize ? ptrace(PTRACE_SEIZE, pid, 0, (void *)(long)PTRACE_O_TRACESYSGOOD)
                   : ptrace(PTRACE_ATTACH, pid, 0, 0);
    if (r != 0) {
        printf("  attach failed %d\n", errno);
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        return;
    }
    ss_wait(pid, &st);
    ss_show(st);
    ss_nap(50);
    printf("  notified: %s\n", g_ss_chld ? "yes" : "no");
    if (detach) {
        printf("  detach: %s\n",
               ptrace(PTRACE_DETACH, pid, 0, 0) == 0 ? "ok" : "failed");
        char c = '?';
        for (int i = 0; i < 100 && (c = ss_state(pid)) != 'T'; i++)
            ss_nap(10);
        printf("  state after detach: %c\n", c);
        memset(&si, 0, sizeof si);
        int w = waitid(P_PID, pid, &si, WSTOPPED | WNOHANG);
        printf("  stop report: %s\n", w == 0 && si.si_pid == pid ? "there" : "none");
        if (write(go[1], "g", 1) != 1)
            printf("  go: failed\n");
        close(go[1]);
        kill(pid, SIGCONT);
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
            ;
        ss_show(st);
        return;
    }
    if (write(go[1], "g", 1) != 1)
        printf("  go: failed\n");
    close(go[1]);
    if (cont)
        kill(pid, SIGCONT);
    if (cont == 1)
        printf("  listen: %s\n",
               ptrace(PTRACE_LISTEN, pid, 0, 0) == 0 ? "ok" : "failed");
    else
        ptrace(PTRACE_CONT, pid, 0, 0);
    for (int n = 0; n < 8; n++) {
        if (ss_wait(pid, &st) < 0)
            break;
        ss_show(st);
        if (!WIFSTOPPED(st))
            break;
        ptrace(PTRACE_CONT, pid, 0, 0); /* every signal suppressed */
    }
}

static int sc_seizestop(void) {
    signal(SIGALRM, ss_alarm);
    alarm(40);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = ss_chld;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, 0);
    ss_leg("seize, report taken, SIGCONT, LISTEN", 1, SIGSTOP, 1, 1, 0);
    ss_leg("seize, SIGTSTP report left, SIGCONT, CONT", 1, SIGTSTP, 0, 2, 0);
    ss_leg("seize, no SIGCONT, CONT", 1, SIGSTOP, 1, 0, 0);
    ss_leg("attach, report taken, SIGCONT, CONT", 0, SIGSTOP, 1, 2, 0);
    ss_leg("attach, no SIGCONT, CONT", 0, SIGSTOP, 1, 0, 0);
    ss_leg("seize, report taken, detach", 1, SIGSTOP, 1, 0, 1);
    ss_leg("seize, report left, detach", 1, SIGSTOP, 0, 0, 1);
    /* A running tracee: the SIGCONT's trap, then the SIGCONT's own stop. */
    printf("seize running, SIGCONT\n");
    int go[2];
    if (pipe(go) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(go[1]);
        char c;
        while (read(go[0], &c, 1) < 0 && errno == EINTR)
            ;
        _exit(7);
    }
    g_ss_kid = pid;
    close(go[0]);
    int st;
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0) {
        printf("  seize failed %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    kill(pid, SIGCONT);
    for (int n = 0; n < 8; n++) {
        if (ss_wait(pid, &st) < 0)
            break;
        ss_show(st);
        if (!WIFSTOPPED(st))
            break;
        if (n == 1) {
            if (write(go[1], "g", 1) != 1)
                printf("  go: failed\n");
            close(go[1]);
        }
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
    return 0;
}

/* Threads a tracee makes, followed (PTRACE_O_TRACECLONE): the creator's
 * PTRACE_EVENT_CLONE, whose message is the new thread's tid; the thread's
 * own first stop -- PTRACE_EVENT_STOP for a SEIZE'd tracer, SIGSTOP for an
 * ATTACH'd one -- at which it holds clone's child return; under PTRACE_SYSCALL
 * a first syscall stop that is an entry, the thread never having been in the
 * clone; an exit of its own; and, for a thread its group's death ends, the
 * status the kernel's do_group_exit gives it: an exit_group's code, a fatal
 * signal's, or 0, for an exec. Each task's events are printed by its
 * part (main, thread 1, thread 2: the order of the clone events), since the
 * kernel interleaves them as the scheduler has it. The native tier followed
 * no thread, and a non-child tracee ended by its group's exit was reported
 * killed by SIGKILL. */
#define CT_MAX 8
static struct {
    pid_t tid;
    int stops, first_sys;
    char log[600];
} g_ct[CT_MAX];
static pid_t g_ct_kids[CT_MAX];
static int g_ct_nkids;
static int g_ct_hold[2], g_ct_ready[2], g_ct_gone[2];

static void *ct_quick(void *a) {
    (void)a;
    return 0;
}

static void *ct_hold(void *a) {
    (void)a;
    char c = 'r';
    if (write(g_ct_ready[1], &c, 1) != 1)
        return 0;
    while (read(g_ct_hold[0], &c, 1) < 0 && errno == EINTR)
        ;
    return 0;
}

static int ct_slot(pid_t t) {
    for (int i = 0; i < CT_MAX; i++)
        if (g_ct[i].tid == t)
            return i;
    for (int i = 0; i < CT_MAX; i++)
        if (!g_ct[i].tid) {
            g_ct[i].tid = t;
            return i;
        }
    return -1;
}

static void ct_line(int k, const char *line) {
    size_t n = strlen(g_ct[k].log);
    snprintf(g_ct[k].log + n, sizeof g_ct[k].log - n, "  %s\n", line);
}

static void ct_note(int k, const char *fmt, long a, long b) {
    char line[96];
    snprintf(line, sizeof line, fmt, a, b);
    ct_line(k, line);
}

/* how: the end of the group -- 0 its main thread's exit_group(7), 1 a
 * SIGTERM it takes, 2 an exec of `self` (which prints hello). */
static void ct_leg(const char *name, int seize, int sys, int how,
                   const char *self) {
    printf("%s\n", name);
    memset(g_ct, 0, sizeof g_ct);
    g_ct_nkids = 0;
    int go[2];
    if (pipe(go) != 0 || pipe(g_ct_hold) != 0 || pipe(g_ct_ready) != 0 ||
        pipe(g_ct_gone) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        close(go[1]);
        close(g_ct_gone[1]);
        char c;
        while (read(go[0], &c, 1) < 0 && errno == EINTR)
            ;
        pthread_t a, b;
        if (pthread_create(&a, 0, ct_quick, 0) != 0)
            _exit(3);
        pthread_join(a, 0);
        /* Joined is not collected: a thread the tracer's wait comes to only
         * after the group's exit is reported with the group's status, not
         * its own (the kernel's wait_task_zombie). So the tracer has thread
         * 1's exit before anything here can end the group. */
        while (read(g_ct_gone[0], &c, 1) < 0 && errno == EINTR)
            ;
        if (pthread_create(&b, 0, ct_hold, 0) != 0)
            _exit(4);
        /* Once thread 2 runs -- past its first stop, which a SIGKILL
         * would otherwise overtake -- an exit_group, with it in its read. */
        while (read(g_ct_ready[0], &c, 1) < 0 && errno == EINTR)
            ;
        if (how == 1)
            raise(SIGTERM);
        else if (how == 2)
            execl(self, self, "hello", (char *)0);
        _exit(7);
    }
    g_ss_kid = pid;
    close(go[0]);
    int st;
    long opts = O_TRACECLONE | O_TRACESYSGOOD;
    if (seize) {
        if (ptrace(PTRACE_SEIZE, pid, 0, (void *)opts) != 0) {
            printf("  seize failed %d\n", errno);
            kill(pid, SIGKILL);
            return;
        }
    } else {
        if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
            printf("  attach failed %d\n", errno);
            kill(pid, SIGKILL);
            return;
        }
        waitpid(pid, &st, __WALL);
        ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)opts);
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
    if (write(go[1], "g", 1) != 1)
        printf("  go: failed\n");
    close(go[1]);
    int req = sys ? PTRACE_SYSCALL : PTRACE_CONT;
    for (;;) {
        pid_t t = waitpid(-1, &st, __WALL);
        if (t < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        int k = ct_slot(t);
        if (k < 0)
            break;
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            ct_note(k, WIFEXITED(st) ? "exited %ld" : "killed by %ld",
                    WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st), 0);
            if (t != pid && write(g_ct_gone[1], "g", 1) != 1)
                ct_note(k, "gone: failed %ld", errno, 0);
            continue;
        }
        if (!WIFSTOPPED(st))
            continue;
        int sig = WSTOPSIG(st), ev = st >> 16;
        if (sig == (SIGTRAP | 0x80)) {
            /* A thread's first syscall stop: an entry. A kernel before 5.3
             * has no PTRACE_GET_SYSCALL_INFO to say so, and the call's
             * number does: the thread's registers are its creator's at the
             * clone, so the one exit stop it could have before an entry --
             * the clone's -- is at the clone's number (clone3's, 435, came
             * with 5.3 too). */
            if (t != pid && !g_ct[k].first_sys++) {
                struct {
                    unsigned char op;
                    unsigned char pad[63];
                } info;
                memset(&info, 0, sizeof info);
                long n = ptrace(PT_GET_SYSCALL_INFO, t, (void *)sizeof info,
                                &info);
                struct uregs r;
                ct_line(k, n > 0 ? (info.op == PT_SYSCALL_INFO_ENTRY
                                        ? "first syscall stop: entry"
                                    : info.op == PT_SYSCALL_INFO_EXIT
                                        ? "first syscall stop: exit"
                                        : "first syscall stop: other")
                           : getregs(t, &r) != 0
                               ? "first syscall stop: unknown"
                           : R_SYSNO(r) == NR_CLONE || R_SYSNO(r) == 435
                               ? "first syscall stop: exit"
                               : "first syscall stop: entry");
            }
            ptrace(req, t, 0, 0);
            continue;
        }
        if (ev == 3 /* PTRACE_EVENT_CLONE */) {
            unsigned long msg = 0;
            ptrace(PTRACE_GETEVENTMSG, t, 0, &msg);
            ct_note(k, "event clone", 0, 0);
            if (g_ct_nkids < CT_MAX)
                g_ct_kids[g_ct_nkids++] = (pid_t)msg;
            ptrace(req, t, 0, 0);
            continue;
        }
        if (ev)
            ct_note(k, "event %ld sig %ld", ev, sig);
        else
            ct_note(k, "stop %ld", sig, 0);
        if (!ev && sig == SIGTERM) {
            ptrace(req, t, 0, (void *)(long)sig); /* delivered: the end */
            continue;
        }
        if (t != pid && g_ct[k].stops++ == 0) {
            struct uregs r;
            if (getregs(t, &r) == 0)
                ct_note(k, "clone's return here: %ld", R_RET(r), 0);
            else
                ct_note(k, "registers: unreadable %ld", errno, 0);
        }
        ptrace(req, t, 0, 0);
    }
    /* By part: the main thread, then the threads in the order the clone
     * events named them; a task no event named is the emulation's own. */
    int shown[CT_MAX] = {0};
    for (int i = 0; i < CT_MAX; i++)
        if (g_ct[i].tid == pid) {
            printf(" main\n%s", g_ct[i].log);
            shown[i] = 1;
        }
    for (int j = 0; j < g_ct_nkids; j++) {
        printf(" thread %d%s\n", j + 1,
               g_ct_kids[j] > 0 && g_ct_kids[j] != pid ? "" : " (no tid)");
        for (int i = 0; i < CT_MAX; i++)
            if (g_ct[i].tid && g_ct[i].tid == g_ct_kids[j] && !shown[i]) {
                printf("%s", g_ct[i].log);
                shown[i] = 1;
            }
    }
    for (int i = 0; i < CT_MAX; i++)
        if (g_ct[i].tid && !shown[i])
            printf(" a task no event named\n%s", g_ct[i].log);
    close(g_ct_hold[0]);
    close(g_ct_hold[1]);
    close(g_ct_ready[0]);
    close(g_ct_ready[1]);
    close(g_ct_gone[0]);
    close(g_ct_gone[1]);
}

/* A SEIZE of a child blocked in a call leaves the call where it is: an
 * attach is a stop, not a delivery, and no stop is asked for here. Three
 * calls the filter lets through, made raw so that no libc wrapper turns them
 * into another (Bionic's pause is an rt_sigsuspend, which is trapped): a
 * ppoll and an epoll_pwait without a mask, and a nanosleep that asks for the
 * time left. The child says on a pipe what its call came back with; the
 * tracer looks a while after the SEIZE, then lets the sleep run out and
 * kills the others. The kick the emulation attaches with cut every one of
 * them short with EINTR: strace's own start (test_ptrace_seize) SEIZEs a
 * child in pause() and kills it, and the child came out of the pause and
 * exited 0 first ("unexpected wait status 0"). */
static int sc_seizewait(void) {
    static const char *legs[] = {"ppoll", "nanosleep", "epoll"};
    for (int l = 0; l < 3; l++) {
        int fds[2];
        if (pipe(fds) != 0)
            return 1;
        pid_t pid = fork();
        if (pid == 0) {
            close(fds[0]);
            long r;
            if (l == 0) {
                r = syscall(SYS_ppoll, NULL, 0, NULL, NULL, 8);
            } else if (l == 1) {
                struct timespec ts = {0, 400000000}, rem;
                r = syscall(SYS_nanosleep, &ts, &rem);
            } else {
                int ep = epoll_create1(0);
                struct epoll_event ev;
                r = syscall(SYS_epoll_pwait, ep, &ev, 1, -1, NULL, 8);
            }
            char b[64];
            int n = snprintf(b, sizeof b, "%s %s", legs[l],
                             r == 0 ? "done" : errno == EINTR ? "EINTR" : "failed");
            ssize_t ignore = write(fds[1], b, (size_t)n);
            (void)ignore;
            _exit(0);
        }
        close(fds[1]);
        usleep(100000); /* in its call by now */
        if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0) {
            printf("%s: seize failed %d\n", legs[l], errno);
            kill(pid, SIGKILL);
            int st;
            wait_for(pid, &st);
            return 1;
        }
        usleep(100000);
        int fl = fcntl(fds[0], F_GETFL);
        fcntl(fds[0], F_SETFL, fl | O_NONBLOCK);
        char b[64];
        ssize_t n = read(fds[0], b, sizeof b - 1);
        printf("%s: %s\n", legs[l], n > 0 ? "came out" : "still in its call");
        if (l == 1) {
            fcntl(fds[0], F_SETFL, fl);
            if (n <= 0)
                n = read(fds[0], b, sizeof b - 1);
            b[n > 0 ? n : 0] = 0;
            printf("%s\n", b);
        } else {
            kill(pid, SIGKILL);
        }
        int st;
        wait_for(pid, &st);
        show(st);
        close(fds[0]);
    }
    return 0;
}

/* ---- a sleep, and a tracer's work or its tracee's stop in the middle of it ----
 *
 * The calls a process sleeps in, each cut short by nothing but a signal it
 * takes. A child that asks to be traced, or stops, is none to its parent, and
 * an attach or a stop is none to the tracee: its sleep goes on, and ends when
 * it was to. Only epoll_pwait and rt_sigtimedwait are left with EINTR by a stop
 * of their own caller, as signal(7) has it. The emulation works by signals of
 * its own, in the parent as in the child, and these came back EINTR.
 *
 * early: in the parent, or in a wait of it that a handler's runs on top of.
 * sleepcut: in the tracee, whether its sleep was over on time as well. */
#define SL_MS    800
#define SL_AT_MS 200
enum { SL_NANO, SL_NANOREM, SL_CLOCK, SL_CLOCKABS, SL_PPOLL, SL_PSELECT,
       SL_FUTEX, SL_FUTEXABS, SL_EPOLL, SL_SIGTW, SL_N };
static const char *const sl_name[SL_N] = {
    "nanosleep", "nanosleep with a rest", "clock_nanosleep",
    "clock_nanosleep to a time", "ppoll", "pselect6", "futex wait",
    "futex wait to a time", "epoll_pwait", "rt_sigtimedwait"};

static long sl_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

/* One sleep, made raw, and what it came to. */
static const char *sl_sleep(int c, int timed) {
    static int word;
    struct timespec ts = {SL_MS / 1000, SL_MS % 1000 * 1000000L}, rem, to;
    unsigned long set = 1UL << (SIGUSR2 - 1);
    struct epoll_event ev;
    long r = -1, want = 0, t = sl_now();
    clock_gettime(CLOCK_MONOTONIC, &to);
    to.tv_nsec += SL_MS * 1000000L;
    to.tv_sec += to.tv_nsec / 1000000000;
    to.tv_nsec %= 1000000000;
    switch (c) {
    case SL_NANO:
        r = syscall(SYS_nanosleep, &ts, NULL);
        break;
    case SL_NANOREM:
        r = syscall(SYS_nanosleep, &ts, &rem);
        break;
    case SL_CLOCK:
        r = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &ts, NULL);
        break;
    case SL_CLOCKABS:
        r = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, &to,
                    NULL);
        break;
    case SL_PPOLL:
        r = syscall(SYS_ppoll, NULL, 0, &ts, NULL, 8);
        break;
    case SL_PSELECT:
        r = syscall(SYS_pselect6, 0, NULL, NULL, NULL, &ts, NULL);
        break;
    case SL_FUTEX:
        want = ETIMEDOUT;
        r = syscall(SYS_futex, &word, 0 /*FUTEX_WAIT*/, 0, &ts, NULL, 0);
        break;
    case SL_FUTEXABS:
        want = ETIMEDOUT;
        r = syscall(SYS_futex, &word, 9 /*FUTEX_WAIT_BITSET*/, 0, &to, NULL, -1);
        break;
    case SL_EPOLL:
        r = syscall(SYS_epoll_pwait, epoll_create1(0), &ev, 1, SL_MS, NULL, 8);
        break;
    case SL_SIGTW:
        want = EAGAIN;
        r = syscall(SYS_rt_sigtimedwait, &set, NULL, &ts, 8);
        break;
    }
    int e = errno;
    t = sl_now() - t;
    if (r == -1 && e == EINTR)
        return "EINTR";
    if (want ? r != -1 || e != want : r != 0)
        return "another answer";
    /* One that was begun anew ends SL_MS / 2 after its time (sl_tracee). */
    return t < SL_MS - 50                 ? "over too early"
           : timed && t > SL_MS * 11 / 8 ? "over too late"
                                          : "slept";
}

static void sl_ms(int ms) { usleep((useconds_t)ms * 1000); }

static int sl_call;
static const char *sl_said;
static void *sl_thread(void *a) {
    (void)a;
    sl_said = sl_sleep(sl_call, 0);
    return NULL;
}

/* The parent's sleep: in the middle of it a child asks to be traced and stops
 * (how 0), one that is traced already stops (1), and the same with the sleep
 * in a thread while the main one waits (2). The last says nothing of the two
 * calls any signal ends, were it an ignored one: the emulation holds a thread's
 * signals back for some moments of a wait, and one sent in them is another
 * thread's to find. */
static void sl_parent(int c, int how) {
    int st = 0, stops = 0;
    pthread_t t;
    pid_t pid = fork();
    if (pid == 0) {
        if (how) {
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
        }
        sl_ms(SL_AT_MS);
        if (!how)
            ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        _exit(7);
    }
    if (how) {
        waitpid(pid, &st, 0);
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
    sl_call = c;
    if (how == 2)
        pthread_create(&t, NULL, sl_thread, NULL);
    else
        sl_said = sl_sleep(c, 0);
    while (waitpid(pid, &st, 0) == pid && WIFSTOPPED(st)) {
        stops++;
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
    if (how == 2)
        pthread_join(t, NULL);
    printf("tracer %d, %s: %s, %d stop, exit %d\n", how, sl_name[c], sl_said,
           stops, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

static pid_t sl_inner;
static void sl_on_alarm(int s) {
    int st, e = errno;
    (void)s;
    waitpid(sl_inner, &st, 0);
    errno = e;
}

/* A wait, a handler on top of it that waits for another child, and the child
 * the outer one waits for asks to be traced during that, or after. */
static void sl_nest(int c) {
    int st = 0, stops = 0, cut = 0;
    pid_t pid = fork();
    if (pid == 0) {
        sl_ms(2 * SL_AT_MS);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        _exit(7);
    }
    sl_inner = fork();
    if (sl_inner == 0) {
        sl_ms(c & 1 ? SL_AT_MS : 3 * SL_AT_MS);
        _exit(1);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = sl_on_alarm;
    sa.sa_flags = c & 2 ? SA_RESTART : 0;
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval iv = {{0, 0}, {0, SL_AT_MS / 2 * 1000}};
    setitimer(ITIMER_REAL, &iv, NULL);
    for (;;) {
        pid_t r = waitpid(pid, &st, 0);
        if (r == -1 && errno == EINTR && !cut) {
            cut = 1;
            continue;
        }
        if (r != pid || !WIFSTOPPED(st))
            break;
        stops++;
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
    printf("wait in a wait %d: %s, %d stop, exit %d\n", c,
           cut ? "EINTR once" : "restarted", stops,
           WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

static void sl_usr1(int s) { (void)s; }

/* The tracee's sleep: a SEIZE in the middle of it (how 0), ATTACH and DETACH
 * (1), SEIZE and INTERRUPT (2), the same gone on from by syscall stops (3) or
 * interrupted twice (4); and of one seized before it, an INTERRUPT (5) or a
 * signal with a handler that its tracer keeps from it (6). */
static void sl_tracee(int c, int how) {
    int st = 0, go[2], said[2];
    char b[64];
    if (pipe(go) != 0 || pipe(said) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGUSR1, sl_usr1);
        if (how >= 5 && read(go[0], b, 1) != 1)
            _exit(1);
        if (write(said[1], "!", 1) != 1)
            _exit(1);
        const char *w = sl_sleep(c, 1);
        _exit(write(said[1], w, strlen(w)) > 0 ? 7 : 1);
    }
    close(said[1]);
    if (how >= 5) {
        ptrace(PTRACE_SEIZE, pid, 0, 0);
        if (write(go[1], "!", 1) != 1)
            return;
    }
    if (read(said[0], b, 1) != 1)
        return;
    sl_ms(SL_MS / 2);
    int next = how == 3 ? PTRACE_SYSCALL : PTRACE_CONT;
    if (how == 1) {
        ptrace(PTRACE_ATTACH, pid, 0, 0);
        waitpid(pid, &st, 0);
        ptrace(PTRACE_DETACH, pid, 0, 0);
    } else if (how < 5) {
        ptrace(PTRACE_SEIZE, pid, 0, 0);
    }
    for (int i = 0; i < (how == 4 ? 2 : how == 2 || how == 3 || how == 5); i++) {
        if (i)
            sl_ms(SL_AT_MS / 2);
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        waitpid(pid, &st, 0);
        ptrace(next, pid, 0, 0);
    }
    if (how == 6)
        kill(pid, SIGUSR1);
    while (waitpid(pid, &st, 0) == pid && WIFSTOPPED(st))
        ptrace(next, pid, 0, 0);
    ssize_t n = read(said[0], b, sizeof b - 1);
    b[n > 0 ? n : 0] = 0;
    printf("tracee %d, %s: %s, exit %d\n", how, sl_name[c], b,
           WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

/* Every leg in a process of its own, all of them side by side, and what they
 * say in their order. */
static int sl_all(int tracee) {
    enum { LEGS = 7 * SL_N + 4 };
    static int out[LEGS];
    static pid_t leg[LEGS];
    int n = 0;
    for (int how = 0; how < (tracee ? 7 : 4); how++)
        for (int c = 0; c < SL_N; c++) {
            int p[2];
            if (tracee ? how == 0 && c >= SL_EPOLL /* (native.md) */
                       : (how == 2 && c >= SL_EPOLL) || (how == 3 && c >= 4))
                continue;
            fflush(stdout);
            if (pipe(p) != 0)
                return 1;
            leg[n] = fork();
            if (leg[n] == 0) {
                for (int i = 0; i < n; i++)
                    close(out[i]);
                dup2(p[1], 1);
                close(p[0]);
                close(p[1]);
                if (tracee)
                    sl_tracee(c, how);
                else if (how < 3)
                    sl_parent(c, how);
                else
                    sl_nest(c);
                exit(0);
            }
            close(p[1]);
            out[n++] = p[0];
        }
    for (int i = 0; i < n; i++) {
        char b[256];
        ssize_t r;
        int st;
        while ((r = read(out[i], b, sizeof b)) > 0)
            fwrite(b, 1, (size_t)r, stdout);
        close(out[i]);
        waitpid(leg[i], &st, 0);
        if (!WIFEXITED(st))
            printf("leg %d died: %x\n", i, st);
    }
    return 0;
}

/* ---- what comes right behind a SEIZE ----
 *
 * A SEIZE leaves the tracee asleep in its call, and what its tracer does next
 * finds it there, however soon that is. The emulation's attach takes the thread
 * out of the call for a moment, to be made again, and what came in that moment
 * found no call to cut short: it was made after that, and slept its whole time
 * again, or for good.
 *
 * The moment is made to last: both are on one CPU, and the tracee has it only
 * when nobody else wants it (SCHED_IDLE), so the tracer runs from when it is
 * told of the attach to its next wait. Nothing here goes by time: each call
 * waits for a byte on a pipe, which is written once what was to cut it short is
 * over, or (1) before.
 *
 * And the same one stop later, of a tracee asleep in its call again: a signal
 * sent it in the INTERRUPT's stop (6), or behind one that its tracer keeps from
 * it (7), finds it in the call as well. */
enum { SN_EPOLL, SN_PPOLL, SN_PSELECT, SN_READ, SN_N };
static const char *const sn_name[SN_N] = {"epoll_pwait", "ppoll", "pselect6",
                                          "read"};
enum { SN_INTR, SN_READY, SN_HANDLER, SN_RESTART, SN_KEPT, SN_BOTH, SN_LATER,
       SN_TWO, SN_HOWS };
static const char *const sn_how[SN_HOWS] = {
    "INTERRUPT", "a byte and INTERRUPT", "a signal",
    "a signal, SA_RESTART", "a signal its tracer keeps",
    "INTERRUPT and a signal", "asleep again, INTERRUPT and a signal",
    "asleep again, a signal its tracer keeps and one more"};

static int sn_call(int c, int fd) {
    struct epoll_event ev = {.events = EPOLLIN};
    struct pollfd p = {fd, POLLIN, 0};
    fd_set rd;
    char b;
    int ep = epoll_create1(0);
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    FD_ZERO(&rd);
    FD_SET(fd, &rd);
    switch (c) {
    case SN_EPOLL:
        return (int)syscall(SYS_epoll_pwait, ep, &ev, 1, -1, NULL, 8);
    case SN_PPOLL:
        return (int)syscall(SYS_ppoll, &p, 1, NULL, NULL, 8);
    case SN_PSELECT:
        return (int)syscall(SYS_pselect6, fd + 1, &rd, NULL, NULL, NULL, NULL);
    default:
        return (int)syscall(SYS_read, fd, &b, 1);
    }
}

/* Asleep, and so in its call: nothing before it sleeps. */
static void sn_asleep(pid_t pid) {
    char path[64], b[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    for (int i = 0, seen = 0; i < 5000 && seen < 3; i++) {
        int fd = open(path, O_RDONLY);
        ssize_t n = read(fd, b, sizeof b - 1);
        close(fd);
        b[n > 0 ? n : 0] = 0;
        char *p = strrchr(b, ')');
        seen = p && p[1] == ' ' && p[2] == 'S' ? seen + 1 : 0;
        usleep(2000);
    }
}

static void sn_leg(int c, int how) {
    int in[2], said[2], st = 0;
    char b[64];
    if (pipe(in) != 0 || pipe(said) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        struct sigaction sa;
        struct sched_param sp = {0};
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = sl_usr1;
        sa.sa_flags = how == SN_RESTART ? SA_RESTART : 0;
        sigaction(SIGUSR1, &sa, NULL);
        sigaction(SIGUSR2, &sa, NULL);
        sched_setscheduler(0, 5 /*SCHED_IDLE*/, &sp);
        if (write(said[1], "!", 1) != 1)
            _exit(1);
        int r = sn_call(c, in[0]);
        int n = snprintf(b, sizeof b, "%s", r == 1           ? "its answer"
                                            : errno == EINTR ? "EINTR"
                                                             : "another answer");
        _exit(write(said[1], b, (size_t)n) == n ? 7 : 1);
    }
    close(said[1]);
    if (read(said[0], b, 1) != 1)
        return;
    sn_asleep(pid);
    printf("%s, then %s:", sn_name[c], sn_how[how]);
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0)
        printf(" seize failed %d", errno);
    if (how == SN_READY && write(in[1], "x", 1) != 1)
        return;
    if (how >= SN_LATER)
        sn_asleep(pid);
    if (how == SN_HANDLER || how == SN_RESTART || how == SN_KEPT ||
        how == SN_TWO)
        kill(pid, SIGUSR1);
    else
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
    for (int i = 0; i < (how >= SN_BOTH ? 2 : 1); i++) {
        struct uregs r;
        if (waitpid(pid, &st, 0) != pid || !WIFSTOPPED(st))
            break;
        int sig = WSTOPSIG(st);
        printf(" stop %d%s,", sig,
               getregs(pid, &r) == 0 && R_RET(r) == -EINTR ? " past it" : "");
        if (how >= SN_BOTH && i == 0)
            kill(pid, SIGUSR2);
        int keep = sig == SIGTRAP || how == SN_KEPT || (how == SN_TWO && !i);
        ptrace(PTRACE_CONT, pid, 0, (void *)(long)(keep ? 0 : sig));
    }
    if (how != SN_READY && write(in[1], "x", 1) != 1)
        return;
    while (waitpid(pid, &st, 0) == pid && WIFSTOPPED(st))
        ptrace(PTRACE_CONT, pid, 0, 0);
    ssize_t n = read(said[0], b, sizeof b - 1);
    b[n > 0 ? n : 0] = 0;
    printf(" %s, exit %d\n", b, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    close(in[0]);
    close(in[1]);
    close(said[0]);
}

static int sc_seizenext(void) {
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(sched_getcpu(), &one);
    sched_setaffinity(0, sizeof one, &one);
    for (int how = 0; how < SN_HOWS; how++)
        for (int c = 0; c < SN_N; c++) {
            sn_leg(c, how);
            fflush(stdout);
        }
    return 0;
}

static int sc_clonethr(const char *self) {
    signal(SIGALRM, ss_alarm);
    alarm(40);
    ct_leg("seize, TRACECLONE, exit_group", 1, 0, 0, self);
    ct_leg("attach, TRACECLONE, exit_group", 0, 0, 0, self);
    ct_leg("seize, TRACECLONE, PTRACE_SYSCALL, exit_group", 1, 1, 0, self);
    ct_leg("seize, TRACECLONE, SIGTERM", 1, 0, 1, self);
    ct_leg("seize, TRACECLONE, exec", 1, 0, 2, self);
    return 0;
}

/* A tracee that is one thread of a process, SEIZE'd by its tid, ended by
 * its group's death, which another thread makes: an exit_group, a fatal
 * signal it takes, an exec. The kernel's do_group_exit ends it with the
 * group's status -- the exit_group's code, the signal, or 0 for an exec --
 * and its tracer's wait reports that. The native tier reported it killed by
 * SIGKILL, the one status nobody had published, and an exit_group of a
 * thread nobody traced did not come to it at all. */
static int g_ge_tid[2];

static void *ge_thr(void *a) {
    (void)a;
    int tid = (int)syscall(SYS_gettid);
    if (write(g_ge_tid[1], &tid, sizeof tid) != sizeof tid)
        return 0;
    for (;;)
        pause();
}

static void ge_leg(const char *name, int how, const char *self) {
    printf("%s\n", name);
    int go[2];
    if (pipe(go) != 0 || pipe(g_ge_tid) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        close(go[1]);
        pthread_t b;
        if (pthread_create(&b, 0, ge_thr, 0) != 0)
            _exit(4);
        char c;
        while (read(go[0], &c, 1) < 0 && errno == EINTR)
            ;
        if (how == 1)
            raise(SIGTERM);
        else if (how == 2) {
            /* Its hello would race the tracer's lines: not shown. */
            int nul = open("/dev/null", O_WRONLY);
            if (nul >= 0)
                dup2(nul, 1);
            execl(self, self, "hello", (char *)0);
        }
        _exit(7);
    }
    g_ss_kid = pid;
    close(go[0]);
    int tid = 0;
    while (read(g_ge_tid[0], &tid, sizeof tid) < 0 && errno == EINTR)
        ;
    if (tid <= 0 || ptrace(PTRACE_SEIZE, tid, 0, 0) != 0) {
        printf("  seize failed %d\n", errno);
        kill(pid, SIGKILL);
        return;
    }
    if (write(go[1], "g", 1) != 1)
        printf("  go: failed\n");
    close(go[1]);
    int st;
    for (;;) {
        pid_t t = waitpid(tid, &st, __WALL);
        if (t < 0) {
            if (errno == EINTR)
                continue;
            printf("  wait: errno %d\n", errno);
            break;
        }
        if (WIFEXITED(st)) {
            printf("  thread exited %d\n", WEXITSTATUS(st));
            break;
        }
        if (WIFSIGNALED(st)) {
            printf("  thread killed by %d\n", WTERMSIG(st));
            break;
        }
        printf("  thread stop %d event %d\n", WSTOPSIG(st), st >> 16);
        ptrace(PTRACE_CONT, tid, 0, 0);
    }
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    if (WIFEXITED(st))
        printf("  process exited %d\n", WEXITSTATUS(st));
    else if (WIFSIGNALED(st))
        printf("  process killed by %d\n", WTERMSIG(st));
    close(g_ge_tid[0]);
    close(g_ge_tid[1]);
}

static int sc_groupexit(const char *self) {
    signal(SIGALRM, ss_alarm);
    alarm(40);
    ge_leg("another thread's exit_group", 0, self);
    ge_leg("a SIGTERM another thread takes", 1, self);
    ge_leg("another thread's exec", 2, self);
    return 0;
}

/* ---- handlers: what a handler finds of its thread's own ----
 *
 * A handler runs on the thread's own thread pointer: its errno and every other
 * thread-local variable are the ones the thread has outside it, whoever calls
 * the handler -- with a tracer, and for SIGSYS and the last real-time signal
 * without one, the tier does, from a handler of its own that runs on another
 * thread pointer. So each asks it inside, what was changed there is looked for
 * outside, and the tracer reads the register at a stop in the middle. */
static __thread volatile int hd_var;
static __thread unsigned long hd_in;
static __thread int hd_deep;
static __thread sigjmp_buf hd_jb;
static int hd_fork, hd_stop;

static void hd_look(const char *what) {
    printf("  %s: thread %s, var %d, errno %d\n", what,
           hd_in == (unsigned long)pthread_self() ? "same" : "another's", hd_var,
           errno);
    hd_var++;
    errno = 99;
}

static void hd_plain(int sig) {
    hd_look("handler");
    if (hd_deep && hd_deep--)
        raise(sig == SIGUSR1 ? SIGUSR2 : SIGUSR1);
    if (hd_stop) {
        hd_stop = 0;
        raise(SIGSTOP);
    }
    if (hd_fork) {
        hd_fork = 0;
        fflush(stdout);
        pid_t p = fork();
        if (!p) {
            hd_look("forked in the handler");
            _exit(0);
        }
        int st;
        while (waitpid(p, &st, 0) < 0 && errno == EINTR)
            ;
        errno = 99;
    }
}

static void hd_info(int sig, siginfo_t *si, void *uc) {
    hd_look(si->si_signo == sig && uc ? "siginfo handler"
                                      : "siginfo handler, no siginfo");
}

static void hd_jump(int sig) {
    (void)sig;
    hd_var++;
    siglongjmp(hd_jb, 1);
}

static void hd_take(int sig, int deep, int dofork, int stop, int info) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    if (info) {
        sa.sa_flags = SA_SIGINFO;
        sa.sa_sigaction = hd_info;
    } else {
        sa.sa_handler = hd_plain;
    }
    sigaction(sig, &sa, 0);
    if (sig == SIGUSR1)
        sigaction(SIGUSR2, &sa, 0);
    hd_var = 10;
    hd_deep = deep;
    hd_fork = dofork;
    hd_stop = stop;
    errno = 5;
    syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sig);
    printf("  after: thread %s, var %d, errno %d\n",
           hd_in == (unsigned long)pthread_self() ? "same" : "another's", hd_var,
           errno);
}

static void *hd_all(void *arg) {
    int traced = arg != 0, thread = syscall(SYS_gettid) != getpid();
    hd_in = (unsigned long)pthread_self();
    int sigs[] = {SIGSYS, SIGRTMAX, SIGUSR1};
    for (unsigned k = 0; k < sizeof sigs / sizeof sigs[0]; k++) {
        printf(" signal %u\n", k);
        hd_take(sigs[k], 0, 0, 0, 0);
        hd_take(sigs[k], 0, 0, 0, 1);
        hd_take(sigs[k], 0, 1, 0, 0);
        hd_take(sigs[k], 0, 0, traced, 0);
        /* Out of it by a jump, over and over, and what the thread is after.
         * Not in a second thread for the two signals the tier takes itself:
         * their handlers run on its own alternate stack there, which glibc's
         * checked longjmp, told of none, refuses to leave (native.md). */
        if (thread && sigs[k] != SIGUSR1)
            continue;
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = hd_jump;
        sigaction(sigs[k], &sa, 0);
        hd_var = 0;
        for (volatile int i = 0; i < 100; i++)
            if (!sigsetjmp(hd_jb, 1))
                syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sigs[k]);
        printf("  jumped out of %d\n", hd_var);
        fflush(stdout);
        pid_t p = fork();
        if (!p) {
            errno = 5;
            hd_look("forked after");
            _exit(0);
        }
        int st = -1;
        while (waitpid(p, &st, 0) < 0 && errno == EINTR)
            ;
        printf("  child %#x\n", st);
    }
    hd_take(SIGUSR1, 4, 0, 0, 0); /* one inside the other */
    return 0;
}

static int sc_handlers(void) {
    alarm(40);
    printf("untraced\n");
    fflush(stdout);
    hd_all(0);
    printf("a second thread\n");
    pthread_t t;
    if (!pthread_create(&t, 0, hd_all, 0))
        pthread_join(t, 0);
    printf("traced\n");
    fflush(stdout);
    int fd[2];
    if (pipe(fd))
        return 1;
    pid_t pid = fork();
    if (!pid) {
        unsigned long tp = 0;
#ifdef __aarch64__
        __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
#endif
        if (write(fd[1], &tp, sizeof tp) != sizeof tp)
            _exit(1);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        hd_all("");
        _exit(7);
    }
    unsigned long own = 1;
    if (read(fd[0], &own, sizeof own) != sizeof own)
        printf("no thread pointer\n");
    int st, stops = 0, same = 0;
    for (;;) {
        if (waitpid(pid, &st, 0) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (!WIFSTOPPED(st))
            break;
        int sig = WSTOPSIG(st);
        if (sig == SIGSTOP) {
            unsigned long tp = 0;
#ifdef __aarch64__
            struct iovec io = {&tp, sizeof tp};
            ptrace(PTRACE_GETREGSET, pid, (void *)NT_ARM_TLS, &io);
#endif
            stops++;
            same += tp == own;
            sig = 0;
        }
        ptrace(PTRACE_CONT, pid, 0, (void *)(long)sig);
    }
    printf("stopped in %d handlers, the thread pointer there its own in %d\n",
           stops, same);
    printf("status %#x\n", st);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "hello")) {
        printf("hello\n");
        return 0;
    }
    if (argc < 2) {
        fprintf(stderr, "usage: pt_probe <scenario> [arg]\n");
        return 2;
    }
    const char *s = argv[1];
    if (!strcmp(s, "basic"))
        return sc_basic();
    if (!strcmp(s, "sysstop"))
        return sc_sysstop();
    if (!strcmp(s, "cancel"))
        return sc_cancel();
    if (!strcmp(s, "poke"))
        return sc_poke();
    if (!strcmp(s, "signal"))
        return sc_signal();
    if (!strcmp(s, "deliver"))
        return sc_deliver();
    if (!strcmp(s, "fork"))
        return sc_fork();
    if (!strcmp(s, "exec"))
        return sc_exec(argc > 2 ? argv[2] : argv[0]);
    if (!strcmp(s, "execstart"))
        return sc_execstart(argc > 2 ? argv[2] : argv[0]);
    if (!strcmp(s, "sysinfo"))
        return sc_sysinfo();
    if (!strcmp(s, "exitstop"))
        return sc_exitstop();
    if (!strcmp(s, "patharg"))
        return sc_patharg();
    if (!strcmp(s, "break"))
        return sc_break();
    if (!strcmp(s, "step"))
        return sc_step();
    if (!strcmp(s, "step2"))
        return sc_step2();
    if (!strcmp(s, "attach"))
        return sc_attach();
    if (!strcmp(s, "attachmany"))
        return sc_attachmany();
    if (!strcmp(s, "vmrw"))
        return sc_vmrw();
    if (!strcmp(s, "sigact"))
        return sc_sigact();
    if (!strcmp(s, "sigchld"))
        return sc_sigchld(0);
    if (!strcmp(s, "sigchldw"))
        return sc_sigchld(1);
    if (!strcmp(s, "waitid"))
        return sc_waitid();
    if (!strcmp(s, "waitnowait"))
        return sc_waitnowait();
    if (!strcmp(s, "options"))
        return sc_options();
    if (!strcmp(s, "fpregs"))
        return sc_fpregs();
#if defined(__aarch64__)
    if (!strcmp(s, "tls"))
        return sc_tls();
#endif
    if (!strcmp(s, "blocked"))
        return sc_blocked(0);
    if (!strcmp(s, "blockedmask"))
        return sc_blocked(1);
    if (!strcmp(s, "blockspin"))
        return sc_blockspin(argc > 2 ? argv[2] : argv[0]);
    if (!strcmp(s, "sigafter"))
        return sc_sigafter();
    if (!strcmp(s, "sigdeath"))
        return sc_sigdeath();
    if (!strcmp(s, "sigpair"))
        return sc_sigpair();
    if (!strcmp(s, "subst"))
        return sc_subst();
#if defined(__aarch64__)
    if (!strcmp(s, "scnum"))
        return sc_scnum();
    if (!strcmp(s, "restart"))
        return sc_restart();
#endif
    if (!strcmp(s, "execsys"))
        return sc_execsys(argc > 2 ? argv[2] : argv[0], 1);
    if (!strcmp(s, "execsys0"))
        return sc_execsys(argc > 2 ? argv[2] : argv[0], 0);
    if (!strcmp(s, "forksys"))
        return sc_forksys();
    if (!strcmp(s, "waitrestart"))
        return sc_waitrestart();
    if (!strcmp(s, "jobctl"))
        return sc_jobctl();
    if (!strcmp(s, "seizestop"))
        return sc_seizestop();
    if (!strcmp(s, "seizewait"))
        return sc_seizewait();
    if (!strcmp(s, "early"))
        return sl_all(0);
    if (!strcmp(s, "sleepcut"))
        return sl_all(1);
    if (!strcmp(s, "seizenext"))
        return sc_seizenext();
    if (!strcmp(s, "handlers"))
        return sc_handlers();
    if (!strcmp(s, "clonethr"))
        return sc_clonethr(argc > 2 ? argv[2] : argv[0]);
    if (!strcmp(s, "groupexit"))
        return sc_groupexit(argc > 2 ? argv[2] : argv[0]);
    if (!strcmp(s, "threadafter"))
        return sc_threadafter();
    if (!strcmp(s, "forkafter"))
        return sc_forkafter();
    if (!strcmp(s, "stopdeath"))
        return sc_stopdeath();
    if (!strcmp(s, "entrysig"))
        return sc_entrysig(argv[0]);
    if (!strcmp(s, "spinafter"))
        return sc_spinafter(argc > 2 ? argv[2] : argv[0]);
    fprintf(stderr, "unknown scenario %s\n", s);
    return 2;
}
