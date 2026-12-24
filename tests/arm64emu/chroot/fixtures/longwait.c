/* A wait of 2^32 seconds is a long one. The guest's seconds are 64 bits wide;
 * a 32-bit Bionic's time_t has 32, and so have the calls of a 32-bit kernel
 * before 5.1: there the span was cut to its low half, none at all, and every
 * wait here was over at once. The same for a timer's: setitimer disarmed it.
 *
 * Self-checking: a kernel gives "waits" and "armed" for all of them. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#define SPAN ((time_t)1 << 32)

static void on_alarm(int s) { (void)s; }

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* The wait is ended by a timer signal 40 ms after it began, or it was none. */
#define WAIT(name, call) do { \
        struct itimerspec in = { { 0, 0 }, { 0, 40 * 1000 * 1000 } }; \
        int64_t t0 = now_ms(); \
        timer_settime(tm, 0, &in, NULL); \
        errno = 0; \
        long r_ = (long)(call); \
        int e_ = errno; \
        int64_t d_ = now_ms() - t0; \
        printf("%s: %s\n", name, (r_ == -1 && e_ == EINTR && d_ >= 30) ? "waits" : "over at once"); \
        if (!(r_ == -1 && e_ == EINTR && d_ >= 30)) \
            fprintf(stderr, "  %s: %ld errno %d after %d ms\n", name, r_, e_, (int)d_); \
        nanosleep(&(struct timespec){ 0, 50 * 1000 * 1000 }, NULL); \
    } while (0)

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGUSR1, &sa, NULL);
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    timer_t tm;
    if (timer_create(CLOCK_MONOTONIC, &ev, &tm)) { puts("no timer"); return 1; }

    struct timespec span = { SPAN, 0 }, t;
    int word = 0, sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)) return 1;

    t = span; WAIT("nanosleep", nanosleep(&t, NULL));
    t = span; WAIT("clock_nanosleep", syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &t, NULL));
    clock_gettime(CLOCK_MONOTONIC, &t);
    t.tv_sec += SPAN;
    WAIT("clock_nanosleep, a deadline",
         syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL));
    t = span; WAIT("futex", syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, &t, NULL, 0));
    clock_gettime(CLOCK_MONOTONIC, &t);
    t.tv_sec += SPAN;
    WAIT("futex, a deadline",
         syscall(SYS_futex, &word, FUTEX_WAIT_BITSET_PRIVATE, 0, &t, NULL, -1));
    t = span; WAIT("ppoll", syscall(SYS_ppoll, NULL, 0, &t, NULL, 0));
    t = span; WAIT("pselect6", syscall(SYS_pselect6, 0, NULL, NULL, NULL, &t, NULL));
    uint64_t set = 1ULL << (SIGUSR2 - 1);
    t = span; WAIT("rt_sigtimedwait", syscall(SYS_rt_sigtimedwait, &set, NULL, &t, 8));

    char b[8];
    struct iovec iov = { b, sizeof b };
    struct mmsghdr m;
    memset(&m, 0, sizeof m);
    m.msg_hdr.msg_iov = &iov;
    m.msg_hdr.msg_iovlen = 1;
    t = span; WAIT("recvmmsg", syscall(SYS_recvmmsg, sv[0], &m, 1, 0, &t));

    /* Timers: what is left of one just set. */
    struct itimerval iv = { { 0, 0 }, { SPAN, 0 } }, iq;
    setitimer(ITIMER_REAL, &iv, NULL);
    memset(&iq, 0, sizeof iq);
    getitimer(ITIMER_REAL, &iq);
    printf("setitimer: %s\n", iq.it_value.tv_sec > 1000000 ? "armed" : "not armed");
    struct itimerspec is = { { 0, 0 }, { SPAN, 0 } }, ig;
    timer_settime(tm, 0, &is, NULL);
    memset(&ig, 0, sizeof ig);
    timer_gettime(tm, &ig);
    printf("timer_settime: %s\n", ig.it_value.tv_sec > 1000000 ? "armed" : "not armed");
    int tf = timerfd_create(CLOCK_MONOTONIC, 0);
    timerfd_settime(tf, 0, &is, NULL);
    memset(&ig, 0, sizeof ig);
    timerfd_gettime(tf, &ig);
    printf("timerfd_settime: %s\n", ig.it_value.tv_sec > 1000000 ? "armed" : "not armed");
    puts("done");
    return 0;
}
