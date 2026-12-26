/* Names, looked up by threads -- the main one, others beside it, one with a
 * descriptor table of its own, and one that runs on after the main thread has
 * ended.
 *
 * Both of chroot mode's tiers read back what they have opened through /proc,
 * and the native tier reads the program's memory as another process's would be
 * read, by number. /proc/self and the process's number stand for its MAIN
 * thread there, whichever thread asks: what they lead to is that one's table
 * of descriptors, which is not the asking thread's where that has unshared its
 * own (a link read there names another file, or none), and nothing at all once
 * the main thread has called exit(2) while others run on -- main() ending in
 * pthread_exit -- and is a zombie. Every call of the native tier's that names a
 * file was EFAULT from then on, an execve among them.
 *
 * So the same calls are made by each: by a name, below a directory descriptor,
 * through a descriptor's own link, relative to a directory just changed to, and
 * for a socket's address, which is to read back as it was bound, by the socket
 * and by its peer, and after another bind too. In a child forked by the last
 * thread, which has a main thread again, once more.
 *
 * WANTS-SCRATCH */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char dir[160];

static void say(const char *what, long r) {
    printf("  %s: %s\n", what, r < 0 ? strerror(errno) : "ok");
}

static int named(int fd, const char *want, int peer) {
    struct sockaddr_un g;
    socklen_t gl = sizeof g;
    memset(&g, 0, sizeof g);
    if ((peer ? getpeername : getsockname)(fd, (struct sockaddr *)&g, &gl) < 0) return -1;
    if (!strcmp(g.sun_path, want)) return 0;
    errno = ENOMSG;
    return -1;
}

static void look(const char *who) {
    char p[256], b[256];
    struct stat a, c;
    printf("%s:\n", who);
    int d = open(dir, O_RDONLY | O_DIRECTORY);
    say("open the directory", d);
    int f = openat(d, "file", O_RDWR | O_CREAT | O_EXCL, 0600);
    say("openat, a new file", f);
    say("fstatat", fstatat(d, "file", &a, 0));
    say("fstat", fstat(f, &c));
    printf("  the same file: %d\n", a.st_ino == c.st_ino && a.st_dev == c.st_dev);
    say("symlinkat", symlinkat("file", d, "link"));
    ssize_t n = readlinkat(d, "link", b, sizeof b);
    printf("  readlinkat: %.*s\n", n < 0 ? 7 : (int)n, n < 0 ? "refused" : b);

    snprintf(p, sizeof p, "/proc/thread-self/fd/%d", d);
    n = readlink(p, b, sizeof b - 1);
    b[n > 0 ? n : 0] = 0;
    printf("  the descriptor's link: %s\n", strcmp(b, dir) ? "another name" : "the directory");
    snprintf(p, sizeof p, "/proc/thread-self/fd/%d/link", d);
    say("access through it", access(p, R_OK));

    struct sockaddr_un u = { .sun_family = AF_UNIX }, v = u;
    snprintf(u.sun_path, sizeof u.sun_path, "%.100s/sock", dir);
    snprintf(v.sun_path, sizeof v.sun_path, "%.100s/dgram", dir);
    int s = socket(AF_UNIX, SOCK_STREAM, 0), k = socket(AF_UNIX, SOCK_STREAM, 0);
    int t = socket(AF_UNIX, SOCK_DGRAM, 0);
    say("bind", bind(s, (struct sockaddr *)&u, sizeof u));
    say("its name", named(s, u.sun_path, 0));
    say("listen", listen(s, 1));
    say("connect", connect(k, (struct sockaddr *)&u, sizeof u));
    say("its peer's name", named(k, u.sun_path, 1));
    say("another bind", bind(t, (struct sockaddr *)&v, sizeof v));
    say("the first one's name", named(s, u.sun_path, 0));

    say("chdir", chdir(dir));
    say("getcwd", getcwd(b, sizeof b) ? 0 : -1);
    printf("  it is the directory: %d\n", !strcmp(b, dir));
    say("access, a relative name", access("link", R_OK));
    say("rename", rename("file", "moved"));
    say("access, a link to nothing", access("link", R_OK));
    say("unlink", unlink("link") | unlink("moved") | unlink("sock") | unlink("dgram"));
    say("chdir /", chdir("/"));
    close(d); close(f); close(s); close(k); close(t);
}

static volatile pid_t tid;              /* of the thread run() has made */

static void *another(void *a) {
    tid = (pid_t)syscall(SYS_gettid);
    look(a);
    return NULL;
}

static void *own_table(void *a) {
    tid = (pid_t)syscall(SYS_gettid);
    say("unshare(CLONE_FILES)", unshare(CLONE_FILES));
    /* Its numbers and the others' part here: what is opened below is no
     * number of theirs, or another file's. */
    int x = open("/", O_RDONLY | O_DIRECTORY);
    look(a);
    close(x);
    return NULL;
}

/* A thread, until it is gone and not joined alone: that is a little sooner, and
 * a process forked in between has a lock of qemu-user's, the oracle, that the
 * ending thread holds (clone_lock), which its own first thread waits for and
 * never gets. */
static void run(void *(*f)(void *), const char *who) {
    pthread_t t;
    if (pthread_create(&t, NULL, f, (void *)who)) { printf("no thread\n"); return; }
    pthread_join(t, NULL);
    for (int i = 0; i < 20000 && syscall(SYS_tgkill, getpid(), tid, 0) == 0; i++)
        nanosleep(&(struct timespec){ 0, 1000000 }, NULL);
}

static char main_state(void) {
    char p[64], b[512];
    snprintf(p, sizeof p, "/proc/self/task/%d/stat", (int)getpid());
    int fd = open(p, O_RDONLY);
    if (fd < 0) return '?';
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    char *s = strrchr(b, ')');
    return s && s[1] ? s[2] : '?';
}

static void *runs_on(void *a) {
    (void)a;
    for (int i = 0; i < 400 && main_state() != 'Z'; i++)
        nanosleep(&(struct timespec){ 0, 5000000 }, NULL);
    look("a thread, the main one having ended");
    fflush(stdout);
    pid_t k = fork();
    if (k == 0) {
        look("its child");
        fflush(stdout);
        _exit(0);
    }
    int st = -1;
    pid_t w = waitpid(k, &st, 0);
    printf("  waited: %d, status %x\n", w == k, (unsigned)st);
    fflush(stdout);
    _exit(0);
    return NULL;
}

int main(void) {
    const char *t = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%.100s/thrpaths.%d", t ? t : "/tmp", (int)getpid());
    if (mkdir(dir, 0700)) { printf("no scratch directory: %s\n", strerror(errno)); return 1; }
    /* By the name /proc has of it: the scratch directory's may lead there
     * through a link. */
    if (chdir(dir) || !getcwd(dir, sizeof dir) || chdir("/")) return 1;

    look("the main thread");
    run(another, "another thread");
    run(own_table, "a thread with a table of its own");
    run(another, "another thread, with one about");
    fflush(stdout);
    pid_t k = fork();
    if (k == 0) {
        pthread_t th;
        if (pthread_create(&th, NULL, runs_on, NULL)) _exit(8);
        syscall(SYS_exit, 0);
    }
    int st = -1;
    pid_t w = waitpid(k, &st, 0);
    printf("waited: %d, status %x\n", w == k, (unsigned)st);
    say("rmdir", rmdir(dir));
    return 0;
}
