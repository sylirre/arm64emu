/* A thread made without CLONE_FILES has a descriptor table of its own, a copy
 * of its creator's (copy_files): what it closes, opens and dup2s is its own
 * affair, and what the creator does meanwhile is the creator's. Bionic's crash
 * handler starts one and closes every descriptor in it; the emulator's threads
 * all shared one table, so the process was left without any, the emulator's
 * own included.
 * unshare(CLONE_FILES) in a thread that shares the table does the same.
 *
 * What is opened is the working directory: any directory does, and Android
 * refuses an app "/".
 *
 * Self-checking: qemu-user refuses such a clone. Every line was taken from a
 * native kernel running this program built for the host. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define BASE (CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | \
              CLONE_CHILD_CLEARTID)

static volatile int gone, up, go;
static int keep, opened = -1, sees_late = -1;

static void wait_on(volatile int *w, int not_this) {
    while (*w == not_this)
        syscall(SYS_futex, w, FUTEX_WAIT, not_this, NULL, NULL, 0);
}
static void set(volatile int *w, int v) {
    *w = v;
    syscall(SYS_futex, w, FUTEX_WAKE, 1, NULL, NULL, 0);
}
static int is_open(int fd) { return fcntl(fd, F_GETFD) >= 0; }

enum { ONE, ALL, UNSHARE };

static int child(void *a) {
    int how = *(int *)a;
    if (how == UNSHARE && unshare(CLONE_FILES) != 0) opened = -2;
    if (how == ALL) {
        for (int i = 0; i < 1024; i++) close(i);
        opened = open(".", O_RDONLY | O_DIRECTORY);
    } else {
        close(keep);
    }
    set(&up, 1);
    wait_on(&go, 0);
    sees_late = is_open(900);
    syscall(SYS_exit, 0);
    return 0;
}

static void run(const char *name, int flags, int how) {
    static char stack[64 * 1024] __attribute__((aligned(16)));
    keep = open(".", O_RDONLY | O_DIRECTORY);
    gone = 1; up = go = 0;
    if (clone(child, stack + sizeof stack, BASE | flags, &how, NULL, NULL, &gone) < 0) {
        printf("%s: no thread\n", name);
        return;
    }
    wait_on(&up, 0);
    int had = is_open(keep);
    dup2(1, 900);
    set(&go, 1);
    wait_on(&gone, 1);
    printf("%s: the process's descriptor %s, its later one seen %d\n", name,
           had ? "open" : "closed", sees_late);
    close(900);
    if (had) close(keep);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    run("shared", CLONE_FILES, ONE);
    run("shared, then unshared", CLONE_FILES, UNSHARE);
    run("own", 0, ONE);
    run("own, all closed", 0, ALL);
    printf("  the thread's first: %d\n", opened);

    /* The crash handler's use of it: the process still dies its own death. */
    pid_t k = fork();
    if (k == 0) {
        run("in a child", 0, ALL);
        signal(SIGSEGV, SIG_DFL);
        raise(SIGSEGV);
        _exit(1);
    }
    int st;
    waitpid(k, &st, 0);
    printf("ended by signal %d\n", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    return 0;
}
