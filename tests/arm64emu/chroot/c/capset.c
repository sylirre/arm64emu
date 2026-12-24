/* capset(2): any process may drop its capabilities, one that has none included
 * (cap_capset judges the new sets against the old). Bionic's crash handler and
 * Chrome's zygote both do, and take a refusal for the end of the world.
 *
 * Only what does not depend on who runs the test is printed: the drop, the
 * header's protocol, whom the call may be for -- the calling thread, by its
 * own id --, and an effective set outside the permitted one, which nobody may
 * have. Each row in a child of its own, since a drop is for good. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct caphdr { unsigned version; int pid; };
struct capdat { unsigned eff, perm, inh; };

#define VER_1 0x19980330u
#define VER_2 0x20071026u
#define VER_3 0x20080522u

static int set(unsigned ver, int pid, unsigned e0, unsigned p0, unsigned hi) {
    struct caphdr h = { ver, pid };
    struct capdat d[2] = { { e0, p0, 0 }, { hi, hi, hi } };
    int r = (int)syscall(SYS_capset, &h, d);
    return r < 0 ? -errno : r;
}

static int thread_pid;
static void *in_thread(void *a) {
    *(int *)a = set(VER_3, thread_pid ? getpid() : (int)syscall(SYS_gettid), 0, 0, 0);
    return NULL;
}

static int row(int i) {
    struct caphdr h = { VER_3, 0 };
    pthread_t t;
    int r = -1000;
    switch (i) {
    case 0: return set(VER_3, 0, 0, 0, 0);
    case 1: return set(VER_2, 0, 0, 0, 0);
    case 2: return set(VER_1, 0, 0, 0, 0);
    case 3: return set(VER_3, getpid(), 0, 0, 0);
    case 4: return set(VER_3, getppid(), 0, 0, 0);
    case 5: return set(VER_3, -1, 0, 0, 0);
    case 6: return set(VER_3, 0, 1, 0, 0);
    case 7: return set(VER_3, 0, 0, 0, 1u << 31);   /* capability 63: none */
    case 8: r = (int)syscall(SYS_capset, &h, NULL); return r < 0 ? -errno : r;
    case 9: r = (int)syscall(SYS_capset, NULL, NULL); return r < 0 ? -errno : r;
    case 10: case 11:
        thread_pid = i == 11;
        pthread_create(&t, NULL, in_thread, &r);
        pthread_join(t, NULL);
        return r;
    case 12: {
        struct capdat d[2] = { { 0, 0, 0 }, { 0, 0, 0 } };
        h.version = 0x12345678;
        r = (int)syscall(SYS_capset, &h, d) < 0 ? -errno : 0;
        printf("  version now %#x\n", h.version);
        return r;
    }
    }
    return -1000;
}

int main(void) {
    static const char *const name[] = {
        "drop", "drop, version 2", "drop, version 1", "by my pid", "my parent's",
        "pid -1", "effective, not permitted", "a capability there is not",
        "no data", "no header", "a thread, by its tid", "a thread, by its pid",
        "bad version",
    };
    for (int i = 0; i < (int)(sizeof name / sizeof name[0]); i++) {
        fflush(stdout);
        pid_t k = fork();
        if (k == 0) {
            int r = row(i);
            printf("%s: %d\n", name[i], r);
            fflush(stdout);
            _exit(0);
        }
        waitpid(k, NULL, 0);
    }
    return 0;
}
