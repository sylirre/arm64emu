/* What /proc says of a process a fork has just made: the directory it is in,
 * and the program it runs.
 *
 * A kernel's child is whole before anyone can ask about it. The emulator
 * answers for another process out of its registry, where the child's entry
 * used to be written by the parent once it was back from the fork, the child
 * running meanwhile: a directory the child had changed to by then was written
 * over with the one it began in, and /proc/<pid>/cwd went on naming that for
 * as long as the child stayed where it was. A sibling thread's chdir that came
 * between the parent's note of its directory and the host's fork did the same
 * the other way round: the entry named a directory the child had never been
 * in, or had never left.
 *
 * The suite runs this with the parent held after each fork as well
 * (ARM64EMU_FORK_PUBLISH_DELAY), and with the child held before its first
 * instruction (ARM64EMU_FORK_CHILD_DELAY). Self-checking: a kernel gives each
 * of these answers. WANTS-SCRATCH: a directory for its own. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char top[PATH_MAX], self[PATH_MAX];
static int up[2], down[2];              /* the child's word to us, ours to it */

static const char *link_of(int pid, const char *what) {
    static char b[PATH_MAX];
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", pid, what);
    ssize_t n = readlink(p, b, sizeof b - 1);
    if (n < 0) return "none";
    b[n] = 0;
    size_t l = strlen(top);
    return !strncmp(b, top, l) ? b[l] == '/' ? b + l + 1 : "top" :
           !strcmp(b, self) ? "itself" : b;
}

/* The second word of the command line: the name a case is known by. */
static const char *arg_of(int pid) {
    static char b[256];
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/cmdline", pid);
    int fd = open(p, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, b, sizeof b - 1);
    if (fd >= 0) close(fd);
    if (n <= 0) return "none";
    b[n] = 0;
    size_t l = strlen(b) + 1;
    return l < (size_t)n ? b + l : "no second word";
}

static void said(void) { char c; if (read(up[0], &c, 1) != 1) exit(3); }
static void say(void) { if (write(up[1], "", 1) != 1) _exit(3); }
static void wait_go(void) { char c; if (read(down[0], &c, 1) != 1) _exit(3); }
static void go(void) { if (write(down[1], "", 1) != 1) exit(3); }

static int child(void) {                /* the child's half of a fork: 0 */
    int pid = fork();
    if (pid < 0) exit(4);
    if (!pid) { close(up[0]); close(down[1]); }
    return pid;
}
static void done(int pid) {
    go();
    int st;
    if (waitpid(pid, &st, 0) != pid || st) printf("a child ended with %#x\n", st);
}

static void *mover(void *a) {
    if (chdir(a)) _exit(5);
    say();
    return NULL;
}

/* A thread that changes the directory without a pause while there is a fork
 * to be made beside it, and rests otherwise. */
static volatile int stop, forking;
static volatile long moves;
static void *flip(void *a) {
    (void)a;
    while (!stop) {
        if (!forking) { usleep(100); continue; }
        if (chdir(moves & 1 ? "../one" : "../two")) _exit(6);
        moves++;
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc > 2) {                     /* the program a child has gone on to */
        up[1] = atoi(argv[2]);
        down[0] = atoi(argv[3]);
        say();
        wait_go();
        return 0;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(120);                         /* a word that never comes */
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = 0;
    const char *tmp = getenv("TMPDIR");
    snprintf(top, sizeof top, "%s/forkcwd.%d", tmp && *tmp ? tmp : "/tmp", (int)getpid());
    if (mkdir(top, 0755) || chdir(top) || !getcwd(top, sizeof top) ||
        mkdir("one", 0755) || mkdir("two", 0755) || pipe(up) || pipe(down))
        return 2;

    int pid = child();                  /* one that has done nothing yet */
    if (!pid) { wait_go(); _exit(0); }
    printf("a new child: cwd %s, ", link_of(pid, "cwd"));
    printf("exe %s\n", link_of(pid, "exe"));
    done(pid);

    if (!(pid = child())) {
        if (chdir("one")) _exit(5);
        say();
        wait_go();
        _exit(0);
    }
    said();
    printf("after its chdir: %s\n", link_of(pid, "cwd"));
    done(pid);

    if (!(pid = child())) {
        int fd = open("two", O_RDONLY | O_DIRECTORY);
        if (fd < 0 || fchdir(fd)) _exit(5);
        say();
        wait_go();
        if (chdir("..")) _exit(5);
        say();
        wait_go();
        _exit(0);
    }
    said();
    printf("after its fchdir: %s\n", link_of(pid, "cwd"));
    go();
    said();
    printf("and back: %s\n", link_of(pid, "cwd"));
    done(pid);

    if (!(pid = child())) {
        pthread_t t;
        if (pthread_create(&t, NULL, mover, "one")) _exit(5);
        wait_go();
        _exit(0);
    }
    said();
    printf("after its second thread's: %s\n", link_of(pid, "cwd"));
    done(pid);

    if (!(pid = child())) {             /* a child's child, before the child has */
        if (chdir("two")) _exit(5);     /* an entry of its own, as may be */
        int kid = fork();
        if (kid < 0) _exit(4);
        if (!kid) {
            if (chdir("../one")) _exit(5);
            say();
            alarm(120);
            for (;;) pause();
        }
        char b[16];
        int l = snprintf(b, sizeof b, "%d", kid);
        int fd = open("../kid", O_WRONLY | O_CREAT, 0600);
        if (fd < 0 || write(fd, b, (size_t)l) != l || close(fd)) _exit(5);
        say();
        wait_go();
        kill(kid, SIGKILL);
        waitpid(kid, NULL, 0);
        _exit(0);
    }
    said();
    said();
    {
        char b[16];
        int fd = open("kid", O_RDONLY);
        ssize_t r = fd < 0 ? -1 : read(fd, b, sizeof b - 1);
        if (r <= 0) return 3;
        b[r] = 0;
        close(fd);
        unlink("kid");
        printf("a child in %s, ", link_of(pid, "cwd"));
        printf("its own in %s\n", link_of(atoi(b), "cwd"));
    }
    done(pid);

    if (!(pid = child())) {             /* the program, too, is the child's */
        char a[12], b[12];
        snprintf(a, sizeof a, "%d", up[1]);
        snprintf(b, sizeof b, "%d", down[0]);
        if (chdir("one")) _exit(5);
        execl(self, "forkcwd", "gone-on", a, b, (char *)NULL);
        _exit(5);
    }
    said();
    printf("after its exec: cwd %s, ", link_of(pid, "cwd"));
    printf("word %s\n", arg_of(pid));
    done(pid);

    /* A sibling changing the directory as the fork is made: wherever the child
     * began, its /proc names that place. */
    if (chdir("one")) return 2;
    pthread_t t;
    if (pthread_create(&t, NULL, flip, NULL)) return 2;
    int bad = 0;
    for (int i = 0; i < 40; i++) {
        long was = moves;
        forking = 1;
        while (moves == was) usleep(10);
        pid = child();
        forking = 0;
        if (!pid) {
            char b[PATH_MAX];
            if (!getcwd(b, sizeof b)) _exit(5);
            const char *base = strrchr(b, '/') + 1;
            if (write(up[1], base, 3) != 3) _exit(5);
            wait_go();
            _exit(0);
        }
        char in[4] = "";
        if (read(up[0], in, 3) != 3) return 3;
        const char *says = link_of(pid, "cwd");
        if (strcmp(says, in) && !bad++) printf("a child in %s: %s\n", in, says);
        done(pid);
    }
    stop = 1;
    pthread_join(t, NULL);
    printf("a sibling changing it meanwhile: %d wrong of 40\n", bad);

    if (chdir(top) || rmdir("one") || rmdir("two") || chdir("/") || rmdir(top)) return 2;
    return 0;
}
