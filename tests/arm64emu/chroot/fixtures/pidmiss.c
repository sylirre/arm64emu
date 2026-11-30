/* A lookup of a process the guest-PID registry does not hold costs what one
 * of a process it holds does. Self-checking (the host's kernel has no
 * registry, and on it the two cost the same, so the expectation is the same
 * line under every oracle).
 *
 * The registry (proctab.c) is one shared table of 4096 slots, each some 19 KB
 * long, so every slot's pid is on a page of its own. A search that walked
 * every slot to answer "not a guest process" -- getpgid(1), kill(0, 0)'s walk
 * of the group, a /proc listing's every host pid -- touched 4096 pages each
 * time: 16 MB of shared memory brought in, the first time in each process,
 * and a TLB miss a slot every time. The searches stop at the slots ever used
 * now, which in this run is two or three.
 *
 * Measured as page faults, from wait4's rusage: a fault is charged to the
 * task that takes it, so nothing outside the process -- a reader of its
 * /proc/<pid>/mem, which GitHub's runners have -- can add to the count, as
 * it can to the resident set. Two children of the same parent run the same
 * loop, one at pid 1 (the host's init, never a guest process) and one at
 * their parent; the smallest difference of three pairs has to stay under 256
 * faults, where a walk of the whole table takes over a thousand (4096 with no
 * fault-around). */
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static long faults(int miss) {
    pid_t c = fork();
    if (c < 0) return -1;
    if (c == 0) {
        pid_t at = miss ? 1 : getppid();
        for (int i = 0; i < 64; i++) {
            (void)getpgid(at);                 /* one pid, looked up */
            (void)kill(miss ? 0 : at, 0);      /* miss: the group, walked */
        }
        _exit(0);
    }
    struct rusage ru;
    int st;
    if (wait4(c, &st, 0, &ru) != c || !WIFEXITED(st)) return -1;
    return ru.ru_minflt;
}

int main(void) {
    long best = -1;
    for (int k = 0; k < 3; k++) {
        long m = faults(1), h = faults(0);
        if (m < 0 || h < 0) { puts("faults=error"); return 1; }
        if (best < 0 || m - h < best) best = m - h;
    }
    if (best < 256) puts("faults=ok");
    else printf("faults=+%ld\n", best);
    return 0;
}
