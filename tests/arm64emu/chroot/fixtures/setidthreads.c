/* setgid(getgid()), over and over, while another thread starts threads and
 * joins them.
 *
 * Without --fake-id the emulator puts the call to the host's libc, whose
 * setgid has every thread of the process make it, in a signal handler
 * (glibc's setxid broadcast). A thread that is just starting, or is in any
 * other place where the emulator holds all signals off, still takes that one.
 * Where a filter refuses the call with a SIGSYS (Android's does, and
 * seccomp_wrap.c here), the thread got its SIGSYS blocked, and the whole
 * process was killed: 200 of these calls were enough every time.
 *
 * The call is made by number, since a guest libc's setgid is a broadcast of
 * its own. Self-checking: "refused=0", from a process that lives. */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static atomic_int over;

static void *brief(void *a) { return a; }

static void *starter(void *a) {
    while (!over) {
        pthread_t t;
        if (pthread_create(&t, 0, brief, 0) == 0) pthread_join(t, 0);
    }
    return a;
}

int main(void) {
    pthread_t t;
    int refused = 0;
    if (pthread_create(&t, 0, starter, 0) != 0) return 2;
    for (int i = 0; i < 2000; i++)
        if (syscall(SYS_setgid, getgid()) != 0) refused++;
    over = 1;
    pthread_join(t, 0);
    printf("refused=%d\n", refused);
    return 0;
}
