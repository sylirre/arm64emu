/* getppid() answers another process only once the parent is dead: an exiting
 * task's children are handed on in the same step in which it becomes a zombie
 * (exit_notify), so whoever learns of the one finds the other. The emulator
 * told a child that its parent was gone while the parent was alive, and just
 * not on its list of guest processes yet, its own parent being slow to put it
 * there: a child in a background process group that took itself for an orphan
 * then stopped the group, and its parent with it, for good.
 *
 * A child waits for getppid() to change and says so through shared memory; its
 * grandparent looks at once whether the parent can be waited for.
 *
 * Self-checking: a kernel prints early=0. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 300

int main(void) {
    volatile int *gone = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int early = 0;
    for (int i = 0; i < ROUNDS; i++) {
        __atomic_store_n(gone, 0, __ATOMIC_SEQ_CST);
        pid_t mid = fork();
        if (mid == 0) {
            pid_t me = getpid();
            if (fork() == 0) {
                while (getppid() == me) sched_yield();
                __atomic_store_n(gone, 1, __ATOMIC_SEQ_CST);
            }
            _exit(0);
        }
        while (!__atomic_load_n(gone, __ATOMIC_SEQ_CST)) sched_yield();
        siginfo_t si;
        memset(&si, 0, sizeof si);
        waitid(P_PID, (id_t)mid, &si, WEXITED | WNOHANG | WNOWAIT);
        if (si.si_pid != mid) early++;
        waitpid(mid, NULL, 0);
    }
    printf("early=%d\n", early);
    return 0;
}
