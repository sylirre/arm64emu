/* A thread whose personality is not the one its process began with: what the
 * emulator does before clone() returns such a thread's tid. Other processes
 * read the value in /proc/<pid>/task/<tid>/personality, and the emulator keeps
 * it with its broker, a process of its own that is started when there is none:
 * by a fork, for which every other thread is held -- the creator too, which
 * was waiting for the new thread and was not to be held there. So the first
 * such thread took two seconds, after which the fork gave the creator up.
 *
 * And /proc/thread-self is the thread that asks, on a host whose own /proc is
 * too old to have it as well: followed as a directory, and by *at.
 *
 * Self-checking: a kernel gives each of these answers. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* The first number in a file, in base `base`; -1 for no file. */
static long num(int dfd, const char *path, int base) {
    char b[64];
    int fd = openat(dfd, path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    return strtol(b, NULL, base);
}

static void *thr(void *a) {
    (void)a;
    long tid = syscall(SYS_gettid);
    printf("thread: personality %08x\n", (unsigned)personality(0xffffffff));
    printf("thread-self/stat is its own: %d\n",
           num(AT_FDCWD, "/proc/thread-self/stat", 10) == tid);
    int d = open("/proc/thread-self", O_RDONLY | O_DIRECTORY);
    printf("...and by its directory: %d\n", num(d, "stat", 10) == tid);
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("begins with %08x\n", (unsigned)personality(0xffffffff));
    personality(ADDR_NO_RANDOMIZE);
    pthread_t t;
    long a = ms();
    pthread_create(&t, NULL, thr, NULL);
    long took = ms() - a;
    pthread_join(t, NULL);
    printf("made at once: %d\n", took < 1500);
    printf("main: thread-self/stat is its own: %d\n",
           num(AT_FDCWD, "/proc/thread-self/stat", 10) == getpid());
    return 0;
}
