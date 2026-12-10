/* Self-checking test: a call the kernel never left is one entry and one
 * exit to its tracer.
 *
 * The emulator gets a thread out of a host call with signals of its own, and
 * the host's SIGCHLD reaches it even for a guest that ignores SIGCHLD, a
 * parent the kernel sends none at all (do_notify_parent). Either way it hides
 * the EINTR by rewinding the SVC and running it again -- which a tracer saw:
 * under PTRACE_SYSCALL the call's exit stop with -ERESTARTSYS and the rewound
 * SVC's entry, strace's `read(...) = ? ERESTARTSYS` and the read again; under
 * a filter that traces the call, a second PTRACE_EVENT_SECCOMP for it.
 *
 *   unseen       a child of a tracee that ignores SIGCHLD dies while the
 *                tracee is in read(2) under PTRACE_SYSCALL: read's entry and
 *                its exit with the byte, and nothing in between;
 *   filtered     the same under PTRACE_CONT with a filter that traces read:
 *                one PTRACE_EVENT_SECCOMP stop;
 *   interrupted  a tracer's PTRACE_INTERRUPT of the read does take the
 *                tracee out of the call: its exit stop with -ERESTARTSYS --
 *                which is the trap the INTERRUPT asked for, any trap
 *                clearing a pending one (ptrace_stop) -- then the restart's
 *                entry and the byte. Untraced calls (PTRACE_CONT) have no
 *                exit stop: the INTERRUPT's own trap there.
 *
 * Every sequence was taken from a native kernel running this program built
 * for the host.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/ptrace.h>
#include <linux/seccomp.h>

#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}

/* Until `k` sleeps in the call it is making (interrupt_blocked.c has the
 * story): a fixed nap is no promise of that on a loaded host. */
static void asleep(pid_t k) {
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)k);
    for (int i = 0; i < 2000; i++) {
        FILE *f = fopen(path, "r");
        if (!f) return;
        size_t n = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[n] = 0;
        char *r = strrchr(buf, ')');
        if (r && r[1] == ' ' && r[2] == 'S') return;
        nap(10);
    }
}

/* The syscall stop `k` is at: 'e' with the number, 'x' with the result. */
static int scinfo(pid_t k, long long *v) {
    struct ptrace_syscall_info si;
    memset(&si, 0, sizeof si);
    if (ptrace(PTRACE_GET_SYSCALL_INFO, k, sizeof si, &si) <= 0) return '?';
    if (si.op == PTRACE_SYSCALL_INFO_ENTRY) { *v = (long long)si.entry.nr; return 'e'; }
    if (si.op == PTRACE_SYSCALL_INFO_EXIT) { *v = (long long)si.exit.rval; return 'x'; }
    return '?';
}

/* The child that dies: of the tracee, which ignores SIGCHLD, once told to. */
static void doomed_child(int go) {
    pid_t g = fork();
    if (g == 0) {
        char b;
        if (read(go, &b, 1) != 1) _exit(1);
        _exit(0);
    }
}

static int unseen(void) {
    int feed[2], go[2];
    if (pipe(feed) || pipe(go)) return 1;
    pid_t t = fork();
    if (t == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        signal(SIGCHLD, SIG_IGN);
        doomed_child(go[0]);
        char b;
        ssize_t n = read(feed[0], &b, 1);
        _exit(n == 1 ? 0 : 3);
    }
    int st;
    if (waitpid(t, &st, 0) != t || !WIFSTOPPED(st)) { printf("FAIL unseen: no stop\n"); return 1; }
    ptrace(PTRACE_SETOPTIONS, t, 0, PTRACE_O_TRACESYSGOOD);
    char seen[256];
    size_t n = 0;
    int in_read = 0, fed = 0;
    seen[0] = 0;
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, t, 0, 0)) break;
        if (in_read && !fed) {
            /* In the read: the child dies, and then the byte comes. */
            asleep(t);
            if (write(go[1], "g", 1) != 1) return 1;
            nap(300);
            if (write(feed[1], "x", 1) != 1) return 1;
            fed = 1;
        }
        if (waitpid(t, &st, 0) != t || !WIFSTOPPED(st)) break;
        if (WSTOPSIG(st) != (SIGTRAP | 0x80)) {
            n += (size_t)snprintf(seen + n, sizeof seen - n, " sig%d", WSTOPSIG(st));
            continue;
        }
        long long v;
        int k = scinfo(t, &v);
        if (k == 'e' && v == SYS_read) {
            in_read = 1;
            n += (size_t)snprintf(seen + n, sizeof seen - n, " entry");
        } else if (k == 'x' && in_read) {
            n += (size_t)snprintf(seen + n, sizeof seen - n, " exit=%lld", v);
            if (v != -512) in_read = 0;   /* an ERESTARTSYS would be followed by an entry */
        } else if (in_read) {
            n += (size_t)snprintf(seen + n, sizeof seen - n, " %c%lld", k, v);
        }
        if (n >= sizeof seen - 32) break;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || strcmp(seen, " entry exit=1")) {
        printf("FAIL unseen: read showed%s (status %#x)\n", seen, st);
        return 1;
    }
    close(feed[0]); close(feed[1]); close(go[0]); close(go[1]);
    return 0;
}

static int filtered(void) {
    int feed[2], go[2];
    if (pipe(feed) || pipe(go)) return 1;
    pid_t t = fork();
    if (t == 0) {
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_read, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { sizeof f / sizeof f[0], f };
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        signal(SIGCHLD, SIG_IGN);
        doomed_child(go[0]);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
            _exit(4);
        char b;
        ssize_t n = read(feed[0], &b, 1);
        _exit(n == 1 ? 0 : 3);
    }
    int st;
    if (waitpid(t, &st, 0) != t || !WIFSTOPPED(st)) { printf("FAIL filtered: no stop\n"); return 1; }
    ptrace(PTRACE_SETOPTIONS, t, 0, PTRACE_O_TRACESECCOMP);
    int traps = 0, other = 0;
    for (;;) {
        if (ptrace(PTRACE_CONT, t, 0, 0)) break;
        if (traps == 1 && other == 0) {
            asleep(t);
            if (write(go[1], "g", 1) != 1) return 1;
            nap(300);
            if (write(feed[1], "x", 1) != 1) return 1;
            other = -1;   /* fed */
        }
        if (waitpid(t, &st, 0) != t || !WIFSTOPPED(st)) break;
        if (st >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) traps++;
        else if (other >= 0) other++;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || traps != 1 || other > 0) {
        printf("FAIL filtered: %d seccomp stop(s), %d other, status %#x\n",
               traps, other > 0 ? other : 0, st);
        return 1;
    }
    close(feed[0]); close(feed[1]); close(go[0]); close(go[1]);
    return 0;
}

static int interrupted(void) {
    int feed[2], ready[2];
    if (pipe(feed) || pipe(ready)) return 1;
    pid_t k = fork();
    if (k == 0) {
        if (write(ready[1], "r", 1) != 1) _exit(2);
        char b;
        ssize_t n = read(feed[0], &b, 1);
        _exit(n == 1 ? 0 : 3);
    }
    char b;
    if (read(ready[0], &b, 1) != 1) return 1;
    asleep(k);
    if (ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACESYSGOOD) ||
        ptrace(PTRACE_INTERRUPT, k, 0, 0)) {
        printf("FAIL interrupted: seize\n");
        return 1;
    }
    char seen[256];
    size_t n = 0;
    int st, fed = 0, interrupts = 1;
    seen[0] = 0;
    for (;;) {
        if (waitpid(k, &st, __WALL) != k || !WIFSTOPPED(st)) break;
        long long v = 0;
        int what;
        if (st >> 8 == (SIGTRAP | (PTRACE_EVENT_STOP << 8))) what = 't';
        else if (WSTOPSIG(st) == (SIGTRAP | 0x80)) what = scinfo(k, &v);
        else what = 's';
        if (what == 't')
            n += (size_t)snprintf(seen + n, sizeof seen - n, " trap");
        else if (what == 'e')
            n += (size_t)snprintf(seen + n, sizeof seen - n, " entry%s", v == SYS_read ? "" : "?");
        else if (what == 'x')
            n += (size_t)snprintf(seen + n, sizeof seen - n, " exit=%lld", v);
        else
            n += (size_t)snprintf(seen + n, sizeof seen - n, " sig%d", WSTOPSIG(st));
        if (n >= sizeof seen - 32) break;
        /* After the first trap the read is restarted, traced: at its entry,
         * interrupt it again once it sleeps; at the second restart's entry,
         * feed it. */
        if (what == 'e' && interrupts == 1) {
            if (ptrace(PTRACE_SYSCALL, k, 0, 0)) break;
            asleep(k);
            nap(20);
            if (ptrace(PTRACE_INTERRUPT, k, 0, 0)) break;
            interrupts = 2;
            continue;
        }
        if (what == 'e' && interrupts == 2 && !fed) {
            if (ptrace(PTRACE_SYSCALL, k, 0, 0)) break;
            nap(50);
            if (write(feed[1], "x", 1) != 1) return 1;
            fed = 1;
            continue;
        }
        if (ptrace(what == 'x' && fed ? PTRACE_CONT : PTRACE_SYSCALL, k, 0, 0)) break;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 ||
        strcmp(seen, " trap entry exit=-512 entry exit=1")) {
        printf("FAIL interrupted: read showed%s (status %#x)\n", seen, st);
        return 1;
    }
    close(feed[0]); close(feed[1]); close(ready[0]); close(ready[1]);
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (unseen() || filtered() || interrupted()) return 1;
    printf("OK\n");
    return 0;
}
