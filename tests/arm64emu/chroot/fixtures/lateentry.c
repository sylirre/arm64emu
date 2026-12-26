/* What a second thread of a new process says about itself, or about the
 * process, before the parent is back from the fork that made it. Another
 * process reads it in /proc, which the emulator answers from its registry, and
 * the new process's entry there used to be the parent's to fill in, once the
 * fork had returned to it: a moment after the child ran, or, on a busy host,
 * long after. The child's main thread knew the entry before that; its other
 * threads looked for one that names the process, found none, and what they
 * said was lost. The thread's personality read as the one the process began
 * with, and a seccomp filter installed for the whole process as none. And
 * since the entry counts the threads that hold a personality of their own, the
 * end of one it had not counted hid the next one's.
 *
 * The suite runs this with the parent held after each fork as well
 * (ARM64EMU_FORK_PUBLISH_DELAY). Self-checking: a kernel gives each of these
 * answers. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int say[2], ask[2];      /* the child's tids to us, our "go on" to it */

static void go_on(void) {       /* ...or our end, and the child's with it */
    char c;
    if (read(ask[0], &c, 1) != 1) _exit(1);
}

static void tell(void) {
    int tid = (int)syscall(SYS_gettid);
    if (write(say[1], &tid, sizeof tid) != sizeof tid) _exit(1);
}

static int told(void) {
    int tid = -1;
    if (read(say[0], &tid, sizeof tid) != sizeof tid) exit(1);
    return tid;
}

static void *parked(void) {
    for (;;) pause();
    return NULL;
}

static void *second(void *a) {
    (void)a;
    personality(ADDR_COMPAT_LAYOUT);
    tell();
    return parked();
}

static void *first(void *a) {
    (void)a;
    struct sock_filter f = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog p = { 1, &f };
    personality(ADDR_NO_RANDOMIZE);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &p);
    tell();
    go_on();
    pthread_t t;
    if (pthread_create(&t, NULL, second, NULL)) _exit(1);
    go_on();
    personality(0);
    tell();
    return parked();
}

static unsigned pers(int pid, int tid) {
    char b[64];
    snprintf(b, sizeof b, "/proc/%d/task/%d/personality", pid, tid);
    int fd = open(b, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, b, sizeof b - 1);
    if (fd >= 0) close(fd);
    if (n <= 0) return 0xffffffff;
    b[n] = 0;
    return (unsigned)strtoul(b, NULL, 16);
}

static int seccomp_mode(int pid) {
    char b[256];
    int mode = -1;
    snprintf(b, sizeof b, "/proc/%d/status", pid);
    FILE *f = fopen(b, "r");
    while (f && fgets(b, sizeof b, f)) sscanf(b, "Seccomp: %d", &mode);
    if (f) fclose(f);
    return mode;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    personality(0);
    if (pipe(say) || pipe(ask)) return 1;
    int pid = fork();
    if (!pid) {
        pthread_t t;
        close(ask[1]);
        if (pthread_create(&t, NULL, first, NULL)) _exit(1);
        parked();
    }
    close(say[1]);
    int a = told();
    printf("a thread's personality: %08x\n", pers(pid, a));
    printf("its filter for every thread: Seccomp %d\n", seccomp_mode(pid));
    if (write(ask[1], "", 1) != 1) return 1;
    int b = told();
    printf("another's: %08x\n", pers(pid, b));
    if (write(ask[1], "", 1) != 1) return 1;
    told();
    printf("the first back to the process's: %08x\n", pers(pid, a));
    printf("the other's then: %08x\n", pers(pid, b));
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return 0;
}
