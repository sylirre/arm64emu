/* A thread that ends while a real-time signal every thread blocks is pending
 * for the process, or comes just then. The signal is not the ending thread's
 * to take: it stays pending for whoever asks. Here the thread's host stack has
 * to be taken back too, and on a 32-bit Android the host libc did that with
 * the real-time signals opened: the ending thread took the signal, which was
 * lost with it, and one that came after the stack was unmapped killed the
 * process (sys_proc.c, gthread_over).
 *
 * Self-checking: a kernel loses none, and the process lives. */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void on_sig(int s) { (void)s; }
static void *thr(void *a) { return a; }

static int one_thread(void) {
    pthread_t p;
    return pthread_create(&p, NULL, thr, NULL) == 0 && pthread_join(p, NULL) == 0;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int sig = SIGRTMIN + 2;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigaction(sig, &sa, NULL);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, sig);
    pthread_sigmask(SIG_BLOCK, &set, NULL);

    /* Sent before the thread, and asked for after it has ended (a moment
     * after: its host thread may outlast the join). */
    int lost = 0, refused = 0;
    for (int i = 1; i <= 20; i++) {
        union sigval v = { .sival_int = i };
        sigqueue(getpid(), sig, v);
        refused += !one_thread();
        usleep(2000);
        siginfo_t si;
        struct timespec none = { 0, 0 };
        if (sigtimedwait(&set, &si, &none) != sig || si.si_value.sival_int != i) lost++;
    }
    printf("lost: %d\n", lost);

    /* ...and one that keeps coming, as thread after thread ends. */
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = sig;
    timer_t t;
    timer_create(CLOCK_MONOTONIC, &sev, &t);
    struct itimerspec it = { { 0, 100000 }, { 0, 100000 } };
    timer_settime(t, 0, &it, NULL);
    for (double end = now() + 1.0; now() < end;) refused += !one_thread();
    timer_delete(t);
    printf("alive, threads refused: %d\n", refused);
    return 0;
}
