/* roname RO RW -- what a call with one name answers where the name is under a
 * read-only mount, or leads there.
 *
 * The mount is asked about late. The flags come first, then the way to the
 * name -- every directory on it has to be there, be one and be one that may be
 * searched, the one a ".." leaves and the one a final "." names included -- and
 * then, to a call that works on a file, the file itself; to one that makes a
 * name, that the name is free; to an open, all it has to say of what it found.
 * EROFS is for what is left, and some of what is left is no write at all:
 * O_RDONLY|O_CREAT opens a file that is there, as lock files are opened, and a
 * FIFO, a socket and a device are not on the mount at all.
 *
 * Both of chroot mode's tiers hold a :ro bind themselves, the host seeing the
 * writable directory it is made of, and asked about it too early (EROFS for a
 * name that was not there, for a directory, for that lock file) or not at all:
 * access(W_OK) said yes, and an AF_UNIX bind made its socket there. The native
 * one went by a name's last component where the way to it led through nothing
 * or through a file ("thru" is a link to "none/../f"), and neither looked
 * whether the directory before a ".." may be searched.
 *
 * Self-checking, a kernel's answers for a read-only bind mount (7.0, a user's
 * and root's): the suites' oracles have no bind of the program's. A call that
 * is not there (ENOSYS) is not asked. Run with "setup" for a third argument,
 * and RO writable, it makes the tree:
 *
 *   f, ro (0444), wo (0200)   files       lf -> f    ld -> d    dang -> none
 *   d                         directory   loop -> loop    thru -> none/../f
 *   ns (0600), in in it       no search   out -> RW/out, which is not there
 *   p, s                      FIFO, socket
 *
 * and in RW links into RO: toro to f, tonew to none, tod to d, tonone to
 * none/x, made anew after a call that worked on one of them or on "out".
 * Prints the rows that differ, and a total. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#define C AT_FDCWD
#define NOFOLLOW AT_SYMLINK_NOFOLLOW
#define S(nr, ...) syscall(nr, __VA_ARGS__)

static char ro[200], rw[200];

static const char *at_ro(const char *n) {
    static char b[600];
    snprintf(b, sizeof b, "%s%s", ro, n);
    return b;
}
static const char *at_rw(const char *n) {
    static char b[600];
    snprintf(b, sizeof b, "%s%s", rw, n);
    return b;
}

/* LONG is one component of 299 bytes. */
static const char *path(const char *n, char *out, size_t sz) {
    char l[301];
    if (!strcmp(n, "r/LONG")) {
        memset(l, 'L', 300);
        l[0] = '/';
        l[300] = 0;
        snprintf(out, sz, "%s%s", ro, l);
    } else
        snprintf(out, sz, "%s%s", n[0] == 'r' ? ro : rw, n + 1);
    return out;
}

struct how { unsigned long long flags, mode, resolve; };

static long closed(long fd) {
    if (fd < 0) return fd;
    close((int)fd);
    return 0;
}
static long o(const char *p, int fl) {
    return closed(S(SYS_openat, C, p, fl | O_NONBLOCK, 0644));
}
static long o2(int d, const char *p, int fl, unsigned long long res) {
    struct how h = {(unsigned)fl | O_NONBLOCK, fl & O_CREAT ? 0644 : 0, res};
    return closed(S(SYS_openat2, d, p, &h, sizeof h));
}
/* The name against a descriptor of RO (or RW), which it may not leave. */
static long scoped(const char *n, int fl, unsigned long long res) {
    char p[600];
    int d = open(n[0] == 'r' ? ro : rw, O_PATH | O_DIRECTORY);
    long r = o2(d, path(n, p, sizeof p) + strlen(n[0] == 'r' ? ro : rw) + 1, fl, res);
    int e = errno;
    close(d);
    errno = e;
    return r;
}
static long sun(const char *p, int conn) {
    struct sockaddr_un u = {.sun_family = AF_UNIX};
    if (strlen(p) >= sizeof u.sun_path) return 0;
    strcpy(u.sun_path, p);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    long r = conn ? connect(s, (void *)&u, sizeof u) : bind(s, (void *)&u, sizeof u);
    int e = errno;
    close(s);
    errno = e;
    return r;
}

static const char *const names[] = {
    "r/f", "r/f/", "r/f/x", "r/f/.", "r/f/..", "r/d", "r/d/", "r/d/.", "r/d/..", "r/none",
    "r/none/", "r/none/x", "r/none/.", "r/none/..", "r/lf", "r/lf/", "r/ld", "r/ld/",
    "r/ld/.", "r/dang", "r/dang/", "r/loop", "r/thru", "r/p", "r/s", "r/.", "r/LONG",
    "r/out", "w/toro", "w/tonew", "w/tod", "w/tonone",
    "r/ro", "r/wo", "r/ns", "r/ns/", "r/ns/.", "r/ns/..", "r/ns/../f", "r/ns/in",
    "r/ns/none",
};
#define NN ((int)(sizeof names / sizeof names[0]))

/* name, call, the answers: for the names before "r/ro", one for all of them if
 * there is but one, and for the rest a user's and root's. */
#define OPS(X) \
    X(rdonly, o(p, O_RDONLY), ".DDDD....NNNNN.D...NNLN.X.GN.N.N", ".A..AAAAA", "........N") \
    X(wronly, o(p, O_WRONLY), "RDDDDSSSSNNNNNRDSSSNNLNXXSGNRNSN", "ARSSAAAAA", "RRSSSSRRN") \
    X(rdwr, o(p, O_RDWR), "RDDDDSSSSNNNNNRDSSSNNLN.XSGNRNSN", "AASSAAAAA", "RRSSSSRRN") \
    X(acc3, o(p, 3), ".DDDDSSSSNNNNN.DSSSNNLNIXSGN.NSN", "AASSAAAAA", "..SSSS..N") \
    X(creat_rd, o(p, O_RDONLY | O_CREAT), \
      ".SDDDSSSSRSNNN.SSSSRSLN.XSG..RSN", ".ASSAAAAA", "..SSSS..R") \
    X(creat_wr, o(p, O_WRONLY | O_CREAT), \
      "RSDDDSSSSRSNNNRSSSSRSLNXXSG.RRSN", "ARSSAAAAA", "RRSSSSRRR") \
    X(creat_tr, o(p, O_RDWR | O_CREAT | O_TRUNC), \
      "RSDDDSSSSRSNNNRSSSSRSLN.XSG.RRSN", "RRSSAAAAA", "RRSSSSRRR") \
    X(rd_trunc, o(p, O_RDONLY | O_TRUNC), \
      "RDDDDSSSSNNNNNRDSSSNNLN.XSGNRNSN", "RRSSAAAAA", "RRSSSSRRN") \
    X(excl, o(p, O_RDONLY | O_CREAT | O_EXCL), \
      "ESDDDESEERSNNNESESEESEEEEEGEEEEE", "EEESAAAAA", "EEESEEEER") \
    X(excl_wr, o(p, O_RDWR | O_CREAT | O_EXCL), \
      "ESDDDESEERSNNNESESEESEEEEEGEEEEE", "EEESAAAAA", "EEESEEEER") \
    X(creat_nf, o(p, O_RDONLY | O_CREAT | O_NOFOLLOW), \
      ".SDDDSSSSRSNNNLSLSSLSLL.XSGLLLLL", ".ASSAAAAA", "..SSSS..R") \
    X(wr_nf, o(p, O_WRONLY | O_NOFOLLOW), \
      "RDDDDSSSSNNNNNLDLSSLNLLXXSGLLLLL", "ARSSAAAAA", "RRSSSSRRN") \
    X(wr_dir, o(p, O_WRONLY | O_DIRECTORY), \
      "DDDDDSSSSNNNNNDDSSSNNLNDDSGNDNSN", "DDSSAAAAA", "DDSSSSDDN") \
    X(tmpfile, o(p, O_TMPFILE | O_RDWR), \
      "DDDDDRRRRNNNNNDDRRRNNLNDDRGNDNRN", "DDRRAAAAA", "DDRRRRDDN") \
    X(tmpfile_rd, o(p, O_TMPFILE | O_RDONLY), "I", "", "") \
    X(opath_rw, o(p, O_PATH | O_RDWR), \
      ".DDDD....NNNNN.D...NNLN...GN.N.N", "....AAAAA", "........N") \
    X(opath_cr, o(p, O_PATH | O_CREAT | O_TRUNC), \
      ".DDDD....NNNNN.D...NNLN...GN.N.N", "....AAAAA", "........N") \
    X(o2_wr, o2(AT_FDCWD, p, O_WRONLY, 0), \
      "RDDDDSSSSNNNNNRDSSSNNLNXXSGNRNSN", "ARSSAAAAA", "RRSSSSRRN") \
    X(o2_creat, o2(AT_FDCWD, p, O_CREAT, 0), \
      ".SDDDSSSSRSNNN.SSSSRSLN.XSG..RSN", ".ASSAAAAA", "..SSSS..R") \
    X(o2_nosym, o2(AT_FDCWD, p, O_CREAT | O_WRONLY, 4), \
      "RSDDDSSSSRSNNNLSLSLLSLLXXSGLLLLL", "ARSSAAAAA", "RRSSSSRRR") \
    X(o2_bad, o2(AT_FDCWD, p, O_WRONLY, 0x1000), "I", "", "") \
    X(in_wr, scoped(n, O_WRONLY, 0x10), \
      "RDDDDSSSSNNNNNRDSSSNNLNXXSGNNNNN", "ARSSAAAAA", "RRSSSSRRN") \
    X(in_creat, scoped(n, O_CREAT, 0x10), \
      ".SDDDSSSSRSNNN.SSSSRSLN.XSGNNNNN", ".ASSAAAAA", "..SSSS..R") \
    X(in_excl, scoped(n, O_CREAT | O_EXCL, 0x10), \
      "ESDDDESEERSNNNESESEESEEEEEGEEEEE", "EEESAAAAA", "EEESEEEER") \
    X(be_wr, scoped(n, O_WRONLY, 8), "RDDDDSSSSNNNNNRDSSSNNLNXXSGVVVVV", "ARSSAAAAA", "RRSSSSRRN") \
    X(be_creat, scoped(n, O_CREAT, 8), \
      ".SDDDSSSSRSNNN.SSSSRSLN.XSGVVVVV", ".ASSAAAAA", "..SSSS..R") \
    X(mkdir, mkdir(p, 0755), "EEDDDEEEERRNNNEEEEEEEEEEEEGEEEEE", "EEEEAAAAA", "EEEEEEEER") \
    X(mkfifo, mknod(p, S_IFIFO | 0644, 0), \
      "EEDDDEEEERNNNNEEEEEEEEEEEEGEEEEE", "EEEEAAAAA", "EEEEEEEER") \
    X(mknoddir, S(SYS_mknodat, C, p, S_IFDIR | 0755, 0), "P", "", "") \
    X(mknodbad, S(SYS_mknodat, C, p, 0070755, 0), "I", "", "") \
    X(symlink, symlink("t", p), "EEDDDEEEERNNNNEEEEEEEEEEEEGEEEEE", "EEEEAAAAA", "EEEEEEEER") \
    X(symlink0, S(SYS_symlinkat, "", C, p), "N", "", "") \
    X(link_new, link(at_rw("/src"), p), \
      "EEDDDEEEERNNNNEEEEEEEEEEEEGEEEEE", "EEEEAAAAA", "EEEEEEEER") \
    X(bind, sun(p, 0), "UUDDDUUUURNNNNUUUUUUUUUUUU?UUUUU", "UUUUAAAAA", "UUU??????") \
    X(connect, sun(p, 1), "CDDDDCCCCNNNNNCDCCCNNLNCCC?NCNCN", "ACCCAAAAA", "?CC??????") \
    X(unlink, unlink(p), "RRDDDRRSSRRNNNRRRRSRRRRRRSRR....", "RRRRAAAAA", "RRRRSSRRR") \
    X(rmdir, rmdir(p), "RRDDDRRITRRNNNRRRRIRRRRRRIRRDDDD", "RRRRAAAAA", "RRRRITRRR") \
    X(unlinkbad, S(SYS_unlinkat, C, p, 0x100), "I", "", "") \
    X(truncate, truncate(p, 0), "RDDDDSSSSNNNNNRDSSSNNLNIISGNRNSN", "?RSSAAAAA", "RRSSSSRRN") \
    X(truncneg, S(SYS_truncate, p, -1L), "I", "", "") \
    X(chmod, S(SYS_fchmodat, C, p, 0644), \
      "RDDDDRRRRNNNNNRDRRRNNLNRRRGNRNRN", "RRRRAAAAA", "RRRRRRRRN") \
    X(chmod2, S(SYS_fchmodat2, C, p, 0644, 0), \
      "RDDDDRRRRNNNNNRDRRRNNLNRRRGNRNRN", "RRRRAAAAA", "RRRRRRRRN") \
    X(chmod2bad, S(SYS_fchmodat2, C, p, 0644, 0x400), "I", "", "") \
    X(chown, S(SYS_fchownat, C, p, getuid(), getgid(), 0), \
      "RDDDDRRRRNNNNNRDRRRNNLNRRRGNRNRN", "RRRRAAAAA", "RRRRRRRRN") \
    X(lchown, S(SYS_fchownat, C, p, getuid(), getgid(), NOFOLLOW), \
      "RDDDDRRRRNNNNNRDRRRRNRRRRRGR....", "RRRRAAAAA", "RRRRRRRRN") \
    X(chownbad, S(SYS_fchownat, C, p, getuid(), getgid(), 0x400), "I", "", "") \
    X(utimes, S(SYS_utimensat, C, p, one, 0), \
      "RDDDDRRRRNNNNNRDRRRNNLNRRRGNRNRN", "RRRRAAAAA", "RRRRRRRRN") \
    X(utimesnf, S(SYS_utimensat, C, p, one, NOFOLLOW), \
      "RDDDDRRRRNNNNNRDRRRRNRRRRRGR....", "RRRRAAAAA", "RRRRRRRRN") \
    X(utimesomit, S(SYS_utimensat, C, p, omit, 0), ".", "", "") \
    X(utimesbad, S(SYS_utimensat, C, p, bad, 0), \
      "IDDDDIIIINNNNNIDIIINNLNIIIGNININ", "IIIIAAAAA", "IIIIIIIIN") \
    X(utimesflag, S(SYS_utimensat, C, p, one, 0x400), "I", "", "") \
    X(utimesptr, S(SYS_utimensat, C, p, 1L, 0), "F", "", "") \
    X(setxattr, S(SYS_setxattr, p, "user.x", "v", 1L, 0), \
      "RDDDDRRRRNNNNNRDRRRNNLNRRRGNRNRN", "RRRRAAAAA", "RRRRRRRRN") \
    X(lsetxattr, S(SYS_lsetxattr, p, "user.x", "v", 1L, 0), \
      "RDDDDRRRRNNNNNRDRRRRNRRRRRGR????", "RRRRAAAAA", "RRRRRRRRN") \
    X(rmxattr, S(SYS_removexattr, p, "user.x"), \
      "RDDDDRRRRNNNNNRDRRRNNLNRRRGNRNRN", "RRRRAAAAA", "RRRRRRRRN") \
    X(access_w, S(SYS_faccessat, C, p, W_OK), \
      "RDDDDRRRRNNNNNRDRRRNNLN..RGNRNRN", "ARRRAAAAA", "RRRRRRRRN") \
    X(access_xw, S(SYS_faccessat, C, p, X_OK | W_OK), \
      "ADDDDRRRRNNNNNADRRRNNLNAARGNANRN", "AAAAAAAAA", "AARRRRAAN") \
    X(access_bad, S(SYS_faccessat, C, p, 0x40 | W_OK), "I", "", "") \
    X(access2_nf, S(SYS_faccessat2, C, p, W_OK, NOFOLLOW), \
      "RDDDDRRRRNNNNNRDRRRRNRR..RGR....", "ARRRAAAAA", "RRRRRRRRN") \
    X(access2_bad, S(SYS_faccessat2, C, p, W_OK, 0x400), "I", "", "") \
    X(stat, S(SYS_newfstatat, C, p, &st, 0), \
      ".DDDD....NNNNN.D...NNLN...GN.N.N", "....AAAAA", "........N") \
    X(lstat, S(SYS_newfstatat, C, p, &st, NOFOLLOW), \
      ".DDDD....NNNNN.D....N.....G.....", "....AAAAA", "........N") \
    X(statbad, S(SYS_newfstatat, C, p, &st, 0x400), "I", "", "") \
    X(chdir, chdir(p), "DDDDD....NNNNNDD...NNLNDD.GNDN.N", "DDAAAAAAA", "DD....DDN") \
    X(readlink, readlink(p, buf, sizeof buf) < 0 ? -1 : 0, \
      "IDDDDIIIINNNNN.D.II.N..IIIG.....", "IIIIAAAAA", "IIIIIIIIN") \
    X(exec, execve(p, none, none), "ADDDDAAAANNNNNADAAANNLNAAAGNANAN", "AAAAAAAAA", "AAA??????")

static const struct { int e; char c; } let[] = {
    {ENOENT, 'N'}, {ENOTDIR, 'D'}, {EEXIST, 'E'}, {EROFS, 'R'},  {EINVAL, 'I'},
    {EISDIR, 'S'}, {EACCES, 'A'},  {EPERM, 'P'},  {ELOOP, 'L'},  {ENXIO, 'X'},
    {EXDEV, 'V'},  {EFAULT, 'F'},  {ENOTEMPTY, 'T'}, {ENAMETOOLONG, 'G'},
    {EADDRINUSE, 'U'}, {ECONNREFUSED, 'C'}};

static int ncalls, nbad;

/* Two of the answers depend on the host's kernel, which gives them: an older
 * one (3.18 and 4.19, measured; 5.15 answers as 7.0) says EISDIR of a
 * directory named with a final "." or ".." under O_EXCL, and judges the times
 * before it looks at the name. Asked of it outside the mount. */
static int excl_isdir, times_first;

static void judge(const char *op, const char *want, const char *user, const char *root,
                  int i, long r, int e) {
    int nshared = NN - 9;
    char w = !want[1] ? want[0] : i < nshared ? want[i] : (geteuid() ? user : root)[i - nshared];
    if (excl_isdir && w == 'E' && strstr(op, "excl") && names[i][strlen(names[i]) - 1] == '.')
        w = 'S';
    if (times_first && !strcmp(op, "utimesbad")) w = 'I';
    char got = r >= 0 ? '.' : '!';
    if (r < 0)
        for (unsigned k = 0; k < sizeof let / sizeof let[0]; k++)
            if (let[k].e == e) got = let[k].c;
    if (w == '?' || got == w || (r < 0 && e == ENOSYS)) return;
    nbad++;
    printf("%s %s: %c (%d), not %c\n", op, names[i], got, r < 0 ? e : 0, w);
}

static int cannot(const char *n) {
    printf("cannot make %s: %d\n", n, errno);
    return 1;
}

static int setup(void) {
    int bad = 0;
    static const struct { const char *n; int mode; } f[] = {
        {"/f", 0644}, {"/ro", 0444}, {"/wo", 0200}, {"/ns/in", 0644}};
    static const char *const l[][2] = {
        {"f", "/lf"}, {"d", "/ld"}, {"none", "/dang"}, {"loop", "/loop"}, {"none/../f", "/thru"}};
    mkdir(at_ro("/d"), 0755);
    mkdir(at_ro("/ns"), 0755);
    for (int i = 0; i < 4; i++) {
        int fd = open(at_ro(f[i].n), O_WRONLY | O_CREAT, 0600);
        if (fd < 0 || write(fd, "hi\n", 3) != 3 || fchmod(fd, f[i].mode)) bad = cannot(f[i].n);
        close(fd);
    }
    for (int i = 0; i < 5; i++)
        if (symlink(l[i][0], at_ro(l[i][1]))) bad = cannot(l[i][1]);
    if (symlink(at_rw("/out"), at_ro("/out"))) bad = cannot("/out");
    if (mknod(at_ro("/p"), S_IFIFO | 0644, 0)) bad = cannot("/p");
    if (sun(at_ro("/s"), 0) || chmod(at_ro("/s"), 0644)) bad = cannot("/s");
    chmod(at_ro("/ns"), 0600);
    close(open(at_rw("/src"), O_WRONLY | O_CREAT, 0644));
    printf("tree=%s\n", bad ? "bad" : "ok");
    return bad;
}

int main(int argc, char **argv) {
    static const char *const l[][2] = {
        {"/toro", "/f"}, {"/tonew", "/none"}, {"/tod", "/d"}, {"/tonone", "/none/x"}};
    static struct timespec one[2] = {{1, 0}, {1, 0}}, omit[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}},
                           bad[2] = {{0, -5}, {0, -5}};
    static struct stat st;
    static char buf[4096];
    char *none[] = {NULL};
    if (argc < 3) return 2;
    snprintf(ro, sizeof ro, "%s", argv[1]);
    snprintf(rw, sizeof rw, "%s", argv[2]);
    if (argc > 3) return setup();
    int cwd = open(".", O_PATH | O_DIRECTORY);
    int relink = 1;
    excl_isdir = open(at_rw("/."), O_RDONLY | O_CREAT | O_EXCL, 0644) < 0 && errno == EISDIR;
    times_first = S(SYS_utimensat, C, at_rw("/gone/x"), bad, 0) < 0 && errno == EINVAL;
#define X(op, call, want, user, root)                          \
    for (int i = 0; i < NN; i++) {                             \
        char pb[600];                                          \
        const char *n = names[i], *p = path(n, pb, sizeof pb); \
        (void)n, (void)p;                                      \
        for (int k = 0; relink && k < 4; k++) {                \
            unlink(at_rw(l[k][0]));                            \
            if (symlink(at_ro(l[k][1]), at_rw(l[k][0]))) perror(l[k][0]); \
        }                                                      \
        if (relink) unlink(at_rw("/out"));                     \
        errno = 0;                                             \
        long r = call;                                         \
        int e = errno;                                         \
        if (r >= 0 && fchdir(cwd)) perror("fchdir");           \
        relink = r >= 0 && (*n == 'w' || !strcmp(n, "r/out")); \
        ncalls++;                                              \
        judge(#op, want, user, root, i, r, e);                 \
    }
    OPS(X)
    printf("calls=%d bad=%d\n", ncalls, nbad);
    return nbad != 0;
}
