/* The held rootfs (src/arm64emu/chroot/native/include/cng/held.h), as a
 * guest meets it: heldfd <N> <dir> [exec], N the number the session holds
 * the rootfs at (the harness reads it off ARM64EMU_NATIVE_DEBUG), <dir> a
 * directory of the guest's with a file "f" holding "held\n" and a directory
 * "x" in it.
 *
 * To the guest the number is a descriptor that is not open -- every call and
 * every /proc view agrees -- until it dup3s one of its own onto it: then the
 * number is the guest's, and path calls go on as before (made from whole
 * paths now), including those other threads had in flight while it was
 * taken. One line per question, "tag=answer"; where the session holds the
 * rootfs the descriptor at the number pushes F_DUPFD(N) to N + 1 ("held"),
 * where it does not the kernel's N comes back ("kernel"). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int N;
static const char *D;

static const char *err(long r) {
    if (r >= 0)
        return "ok";
    switch (errno) {
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case ENOENT: return "ENOENT";
    default: {
        static char b[32];
        snprintf(b, sizeof b, "errno%d", errno);
        return b;
    }
    }
}

/* Is the number free, or held (F_DUPFD skips it), as F_DUPFD from it says? */
static const char *dupfd_n(void) {
    int fd = fcntl(0, F_DUPFD, N);
    if (fd < 0)
        return err(fd);
    close(fd);
    return fd == N ? "kernel" : fd == N + 1 ? "held" : "other";
}

/* Does the listing of `dir` name the number (and name fd 0, which it must)? */
static const char *listed(const char *dir) {
    DIR *d = opendir(dir);
    if (!d)
        return err(-1);
    int n = 0, zero = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (atoi(e->d_name) == N && e->d_name[0] != '.')
            n = 1;
        if (strcmp(e->d_name, "0") == 0)
            zero = 1;
    }
    closedir(d);
    return !zero ? "nozero" : n ? "present" : "absent";
}

static int reads_held(const char *p) {
    char b[8] = {0};
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return 0;
    int ok = read(fd, b, 5) == 5 && memcmp(b, "held\n", 5) == 0;
    close(fd);
    return ok;
}

static char F[512], X[512];

static volatile int stop;
static int bad, iters;

static void *worker(void *a) {
    (void)a;
    struct stat st;
    while (!stop) {
        if (!reads_held(F) || stat(X, &st) != 0 || !S_ISDIR(st.st_mode))
            __atomic_add_fetch(&bad, 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&iters, 1, __ATOMIC_RELAXED);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3)
        return 2;
    N = atoi(argv[1]);
    D = argv[2];
    snprintf(F, sizeof F, "%s/f", D);
    snprintf(X, sizeof X, "%s/x", D);
    setvbuf(stdout, 0, _IONBF, 0);
    char lk[64], buf[512];
    if (argc > 3 && strcmp(argv[3], "cr") == 0) {
        /* Has the host the call at all? A first past the last is EINVAL
         * where it has, before anything is looked at. */
        long cr = syscall(SYS_close_range, ~0u, 0u, 0u);
        printf("%s\n", cr < 0 && errno == ENOSYS ? "nosys" : "ok");
        return 0;
    }
    if (argc > 3) { /* after an exec */
        printf("exec_close=%s\n", err(close(N)));
        printf("exec_dupfd_n=%s\n", dupfd_n());
        printf("exec_path=%s\n", reads_held(F) ? "ok" : "bad");
        return 0;
    }

    /* The descriptor calls. */
    printf("close=%s\n", err(close(N)));
    printf("dup=%s\n", err(dup(N)));
    printf("fcntl=%s\n", err(fcntl(N, F_GETFD)));
    printf("dup3_from=%s\n", err(dup3(N, 100, 0)));
    printf("dup3_from_made=%s\n", fcntl(100, F_GETFD) < 0 ? "no" : "yes");
    printf("dup3_same=%s\n", err(dup3(N, N, 0)));
    printf("dup3_badflags=%s\n", err(dup3(0, N, 0x1234)));

    /* As the directory of a name. */
    char rel[512];
    snprintf(rel, sizeof rel, "%s/f", D + 1);
    printf("openat_rel=%s\n", err(openat(N, rel, O_RDONLY)));
    int fd = openat(N, F, O_RDONLY);
    printf("openat_abs=%s\n", err(fd));
    if (fd >= 0)
        close(fd);
    struct stat st;
    printf("fstatat_empty=%s\n", err(fstatat(N, "", &st, AT_EMPTY_PATH)));
    printf("fchdir=%s\n", err(fchdir(N)));

    /* /proc's account of the table. */
    snprintf(lk, sizeof lk, "/proc/self/fd/%d", N);
    printf("proc_fd_link=%s\n", err(readlink(lk, buf, sizeof buf)));
    snprintf(lk, sizeof lk, "/proc/self/fdinfo/%d", N);
    printf("proc_fdinfo=%s\n", err(open(lk, O_RDONLY)));
    snprintf(lk, sizeof lk, "/dev/fd/%d", N);
    printf("dev_fd=%s\n", err(open(lk, O_RDONLY)));
    printf("list_fd=%s\n", listed("/proc/self/fd"));
    printf("list_fdinfo=%s\n", listed("/proc/self/fdinfo"));
    snprintf(lk, sizeof lk, "/proc/self/task/%ld/fd", (long)gettid());
    printf("list_task_fd=%s\n", listed(lk));

    /* A closefrom of everything past stdio leaves it held, and the next
     * open gets the lowest number. A host without the call (a kernel before
     * 5.9, a filter that refuses it, chroot mode's emulator) answers ENOSYS,
     * and the descriptors are closed one by one, as a libc falls back. */
    for (int i = 0; i < 3; i++)
        if (dup(0) < 0)
            break;
    long cr = syscall(SYS_close_range, 3u, ~0u, 0u);
    if (cr < 0 && errno == ENOSYS) {
        printf("close_range=nosys\n");
        for (int i = 3; i < 6; i++)
            close(i);
    } else {
        printf("close_range=%s\n", err(cr));
    }
    fd = open(F, O_RDONLY);
    printf("after_range_open=%s\n", fd == 3 ? "ok" : "bad");
    if (fd >= 0)
        close(fd);
    printf("dupfd_n=%s\n", dupfd_n());

    /* Another process's table, as this one lists it. */
    int up[2], down[2];
    if (pipe(up) || pipe(down))
        return 3;
    pid_t c = fork();
    if (c == 0) {
        char r = dupfd_n()[0];
        if (write(up[1], &r, 1) != 1 || read(down[0], &r, 1) != 1)
            _exit(9);
        _exit(0);
    }
    char r = 0;
    if (read(up[0], &r, 1) != 1)
        r = '?';
    printf("child=%s\n", r == 'h' ? "held" : r == 'k' ? "kernel" : "other");
    snprintf(lk, sizeof lk, "/proc/%d/fd", (int)c);
    printf("child_list=%s\n", listed(lk));
    snprintf(lk, sizeof lk, "/proc/%d/fd/%d", (int)c, N);
    printf("child_link=%s\n", err(readlink(lk, buf, sizeof buf)));
    if (write(down[1], "x", 1) != 1)
        return 4;
    waitpid(c, 0, 0);

    /* An exec keeps it. */
    c = fork();
    if (c == 0) {
        execl("/proc/self/exe", argv[0], argv[1], argv[2], "exec", (char *)0);
        _exit(127);
    }
    waitpid(c, 0, 0);

    /* The guest takes the number, while two threads go on resolving. */
    int dfd = open(X, O_RDONLY | O_DIRECTORY);
    pthread_t t[2];
    for (int i = 0; i < 2; i++)
        pthread_create(&t[i], 0, worker, 0);
    usleep(30000);
    printf("giveup=%s\n", dup3(dfd, N, 0) == N ? "ok" : err(-1));
    usleep(30000);
    stop = 1;
    for (int i = 0; i < 2; i++)
        pthread_join(t[i], 0);
    printf("race=%s\n", bad ? "bad" : iters ? "ok" : "idle");
    close(dfd);

    /* ...and has it, as any descriptor of its own. */
    printf("after_fcntl=%s\n", err(fcntl(N, F_GETFD)));
    snprintf(lk, sizeof lk, "/proc/self/fd/%d", N);
    long n = readlink(lk, buf, sizeof buf - 1);
    if (n > 0)
        buf[n] = 0;
    printf("after_link=%s\n", n > 0 && strcmp(buf, X) == 0 ? "ok" : "bad");
    printf("after_list=%s\n", listed("/proc/self/fd"));
    printf("after_path=%s\n", reads_held(F) ? "ok" : "bad");
    c = fork();
    if (c == 0)
        _exit(fcntl(N, F_GETFD) >= 0 && reads_held(F) ? 0 : 1);
    int ws = 0;
    waitpid(c, &ws, 0);
    printf("child_after=%s\n", WIFEXITED(ws) && !WEXITSTATUS(ws) ? "ok" : "bad");
    printf("after_close=%s\n", err(close(N)));
    printf("after_dupfd_n=%s\n", dupfd_n());
    return 0;
}
