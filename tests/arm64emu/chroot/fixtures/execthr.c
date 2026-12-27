/* Threads that call execve at the same time. A call that is refused leaves its
 * thread where it was, whatever the others are doing, and one that is not ends
 * them all and takes its turn like any other: the kernel lets one through after
 * the other. Under --native a thread whose call came second was ended there and
 * then, as the first call's de_thread would have done -- but the first was
 * refused, and the thread was gone for nothing, with the program it was to run.
 *
 * So: four threads whose calls are all refused, and each comes to its end. Then
 * a program that executes itself, from a thread, from its main thread, or from
 * both at once, beside two threads whose calls are refused all the while.
 *
 * And the last program of those has as many mappings as the first one had, or
 * nearly. The thread that had asked for an execve used to leave its stack
 * behind, and all that the host's libc had mapped for it, five mappings or more
 * each time. (Their number, not their size: Android's linker leaves gaps of a
 * random size between libraries, tens of megabytes from one run to the next.)
 *
 * Self-checking. */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define THREADS  4
#define CALLS    200
#define PROGRAMS 30
#define PATIENCE 40 /* seconds the programs have before they count as hung */

static char *none[] = { "none", NULL };

static int refused(void) {
    return execve("/nowhere/at/all", none, none + 1) == -1 && errno == ENOENT;
}

static volatile int go;
static int ended, wrong;

static void *calls(void *a) {
    while (!go) usleep(100);
    for (int i = 0; i < CALLS; i++)
        if (!refused()) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&ended, 1, __ATOMIC_RELAXED);
    return a;
}

static void *calls_on(void *a) {
    while (refused()) ;
    return a;
}

static int mappings(void) {
    int n = 0, c;
    FILE *f = fopen("/proc/self/maps", "r");
    while (f && (c = getc(f)) != EOF) n += c == '\n';
    if (f) fclose(f);
    return n;
}

static char next[2][16];

static void *exec_next(void *a) {
    execl("/proc/self/exe", "execthr", next[0], next[1], (char *)NULL);
    _exit(9);
    return a;
}

static int program(int left, int first) {
    pthread_t t;
    if (!left) {
        int more = mappings() - first;
        if (more < PROGRAMS)
            printf("programs executed beside refused calls: each ran, and left nothing behind\n");
        else
            printf("programs executed beside refused calls: %d mappings LEFT BEHIND\n", more);
        return 0;
    }
    snprintf(next[0], sizeof next[0], "%d", left - 1);
    snprintf(next[1], sizeof next[1], "%d", first);
    for (int i = 0; i < 2; i++)
        if (pthread_create(&t, NULL, calls_on, NULL) != 0) return 3;
    usleep(300 * (left % 5));
    if (left % 3 != 1 && pthread_create(&t, NULL, exec_next, NULL) != 0) return 3;
    if (left % 3 != 0) exec_next(NULL);
    for (;;) pause();
}

int main(int argc, char **argv) {
    if (argc > 2) return program(atoi(argv[1]), atoi(argv[2]));
    setvbuf(stdout, NULL, _IOLBF, 0);

    pthread_t t[THREADS];
    for (int i = 0; i < THREADS; i++) pthread_create(&t[i], NULL, calls, NULL);
    go = 1;
    for (int i = 0; i < THREADS; i++) pthread_join(t[i], NULL);
    printf("refused, %d threads at once: %d of them came to their end, %d wrong answers\n",
           THREADS, ended, wrong);

    pid_t p = fork();
    if (p == 0) {
        snprintf(next[0], sizeof next[0], "%d", PROGRAMS);
        snprintf(next[1], sizeof next[1], "%d", mappings());
        exec_next(NULL);
    }
    int st = 0, ms = 0;
    while (waitpid(p, &st, WNOHANG) == 0 && ms++ < PATIENCE * 1000) usleep(1000);
    if (ms > PATIENCE * 1000) {
        printf("programs executed beside refused calls: HUNG\n");
        kill(p, SIGKILL);
        waitpid(p, &st, 0);
    } else if (st) {
        printf("programs executed beside refused calls: ended with status %x\n", st);
    }
    return 0;
}
