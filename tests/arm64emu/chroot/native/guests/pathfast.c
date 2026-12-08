/* What a name resolves to, for names the resolver's optimistic route must
 * decline and names it may answer.
 *
 * The native tier answers a path with no link and nothing of its own in it by
 * one open of the directory it is in, and leaves the rest to the component
 * walk (monitor/dispatch.c, "the optimistic route"). Run under the default,
 * under ARM64EMU_PATHFAST_OFF (the walk always) and under
 * ARM64EMU_PATHFAST_VERIFY (both, the tier dying where they differ), this
 * prints the same lines every time or the route has changed an answer: links
 * to directories absolute, relative and chained, one below a link, a link as
 * the last component (followed and not), trailing slashes, dangling links,
 * names that do not exist, a file used as a directory, dirfd-relative names
 * and the cwd.
 *
 * usage: pathfast <dir>   (<dir> must exist and be writable)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char base[512];

static const char *at(const char *rel) {
    static char buf[4][1024];
    static int i;
    char *b = buf[i++ & 3];
    snprintf(b, sizeof buf[0], "%s/%s", base, rel);
    return b;
}

static const char *kind(mode_t m) {
    return S_ISREG(m) ? "file" : S_ISDIR(m) ? "dir" : S_ISLNK(m) ? "link" : "other";
}

/* One name: stat, lstat, an open of it and what it reads, and its link. */
static void probe(int dfd, const char *name) {
    struct stat st;
    char out[512], lk[256];
    size_t o = 0;
    o += (size_t)snprintf(out + o, sizeof out - o, "%s%s:", dfd == AT_FDCWD ? "" : "@d/", name);
    o += (size_t)snprintf(out + o, sizeof out - o, " stat=%s",
                          fstatat(dfd, name, &st, 0) == 0 ? kind(st.st_mode) : strerror(errno));
    o += (size_t)snprintf(out + o, sizeof out - o, " lstat=%s",
                          fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 ? kind(st.st_mode)
                                                                           : strerror(errno));
    int fd = openat(dfd, name, O_RDONLY);
    if (fd < 0) {
        o += (size_t)snprintf(out + o, sizeof out - o, " open=%s", strerror(errno));
    } else {
        char b[32];
        long n = read(fd, b, sizeof b - 1);
        if (n < 0)
            o += (size_t)snprintf(out + o, sizeof out - o, " read=%s", strerror(errno));
        else {
            b[n] = '\0';
            if (n && b[n - 1] == '\n')
                b[n - 1] = '\0';
            o += (size_t)snprintf(out + o, sizeof out - o, " read=%s", b);
        }
        close(fd);
    }
    fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW);
    o += (size_t)snprintf(out + o, sizeof out - o, " nofollow=%s", fd < 0 ? strerror(errno) : "ok");
    if (fd >= 0)
        close(fd);
    long n = readlinkat(dfd, name, lk, sizeof lk - 1);
    if (n >= 0)
        lk[n] = '\0';
    snprintf(out + o, sizeof out - o, " readlink=%s", n < 0 ? strerror(errno) : lk);
    puts(out);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    snprintf(base, sizeof base, "%s/pf", argv[1]);
    if (mkdir(base, 0755) != 0) {
        perror("mkdir");
        return 1;
    }
    char abs[1024];
    mkdir(at("real"), 0755);
    mkdir(at("real/sub"), 0755);
    int fd = open(at("real/sub/file"), O_CREAT | O_WRONLY, 0644);
    if (fd < 0 || write(fd, "data\n", 5) != 5)
        return 1;
    close(fd);
    snprintf(abs, sizeof abs, "%s/real", base);
    if (symlink(abs, at("abs")) || symlink("real", at("rel")) ||
        symlink("abs", at("chain")) || symlink("/nowhere/at/all", at("dangle")) ||
        symlink("../real/sub", at("real/up")) || symlink("file", at("real/sub/flink")) ||
        symlink("sub", at("real/sublink")))
        return 1;

    static const char *names[] = {
        "real/sub/file", "abs/sub/file", "rel/sub/file", "chain/sub/file",
        "real/up/file", "real/sublink/file", "abs/sub/flink", "real/sub/flink",
        "abs/sub/", "chain/", "real/sublink/", "dangle", "dangle/x",
        "real/sub/file/", "real/sub/file/x", "real/sub/nothing", "nodir/x",
        "real/sub/./file", "real//sub///file", "real/sub/flink/", "real/sub",
        "real/sub/.", "abs", "rel/",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        probe(AT_FDCWD, at(names[i]));

    /* The same names relative to a dirfd, and to the cwd. */
    int d = open(base, O_PATH | O_DIRECTORY);
    if (d < 0)
        return 1;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        probe(d, names[i]);
    if (chdir(at("rel/sub")) != 0)
        return 1;
    probe(AT_FDCWD, "file");
    probe(AT_FDCWD, "flink");
    probe(AT_FDCWD, "../up/file");
    probe(AT_FDCWD, "./flink/");
    return 0;
}
