/* A chroot(2)'d process holds its root as a directory, not as a name: take
 * the search permission off a directory on the host path to it and the
 * process goes on working, because nothing it does walks that path again.
 * The emulator holds its rootfs the same way, as a descriptor (src/arm64emu/
 * chroot/path.c, "the rootfs, held"), and this is what says so -- every
 * lookup that named a host path under the rootfs whole, from the host's
 * root, fails here with EACCES.
 *
 * The harness runs this as the whole rootfs of a scratch directory
 * <gate>/r, waits for /ready, takes the search permission off <gate>, and
 * makes /go from inside. From then on every kind of lookup is asked once:
 * stat, open and read, a directory listing, mkdir and rename, a symlink
 * read back and followed, an execve (of this program, which prints
 * "child=ok"), unlink and rmdir.
 *
 * Self-checking: prints "gate=ok", or the first operation that failed. Not
 * meaningful for root, which needs no search permission (the harness skips
 * it there). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fail(const char *what) {
    printf("gate=%s errno=%d\n", what, errno);
    return 0;
}

static int has(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *e;
    int found = 0;
    while ((e = readdir(d)))
        if (!strcmp(e->d_name, name)) found = 1;
    closedir(d);
    return found;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "child")) { puts("child=ok"); return 0; }

    int fd = open("/ready", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return fail("ready");
    close(fd);
    /* Until /go is there -- or a lookup is refused for any reason but its
     * absence, which is the gate closing on a lookup that walks it. */
    struct stat st;
    int r;
    for (int i = 0; i < 2000 && (r = stat("/go", &st)) != 0 && errno == ENOENT; i++) {
        struct timespec ts = { 0, 10 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    if (r != 0) return fail("go");

    char b[16] = { 0 };
    if (stat("/data", &st) != 0 || !S_ISREG(st.st_mode)) return fail("stat");
    fd = open("/data", O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof b - 1) != 4 || strcmp(b, "gate")) return fail("read");
    close(fd);
    if (!has("/", "data")) return fail("readdir");
    if (mkdir("/d", 0755) != 0) return fail("mkdir");
    if (rename("/d", "/e") != 0) return fail("rename");
    if (symlink("data", "/l") != 0) return fail("symlink");
    memset(b, 0, sizeof b);
    if (readlink("/l", b, sizeof b - 1) != 4 || strcmp(b, "data")) return fail("readlink");
    memset(b, 0, sizeof b);
    fd = open("/l", O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof b - 1) != 4 || strcmp(b, "gate")) return fail("follow");
    close(fd);
    if (chdir("/e") != 0 || chdir("..") != 0 || access("data", R_OK) != 0)
        return fail("chdir");

    fflush(stdout);
    pid_t c = fork();
    if (c == 0) {
        char *av[] = { argv[0], "child", NULL };
        execv("/rootgate", av);
        _exit(127);
    }
    int ws;
    if (c < 0 || waitpid(c, &ws, 0) != c || !WIFEXITED(ws) || WEXITSTATUS(ws))
        return fail("exec");

    if (unlink("/l") != 0) return fail("unlink");
    if (rmdir("/e") != 0) return fail("rmdir");
    puts("gate=ok");
    return 0;
}
