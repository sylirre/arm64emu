/* access(2) under --fake-id (self-checking; no oracle can answer this -- qemu
 * models no fake identity, and a native run has none either).
 *
 * With --fake-id the guest's credentials are the fake ones, and the host, which
 * knows the emulator's alone, cannot answer "may I read this" for them. The
 * rows below are the kernel's generic_permission over the fake identity: root's
 * bypass (read/write always, execute only where an execute bit is set), and the
 * one place access(2) and faccessat2(AT_EACCESS) part company -- the first asks
 * about the real uid, the second about the effective one.
 *
 * A guest that has dropped root is judged by the OWNER's bits on every file the
 * invoking user owns, though the owner it is shown for one is always fake root:
 * no record is kept of which fake identity made a file, so the owner shown is no
 * ground to refuse one. It was: a file the guest had just made 0600 opened, and
 * access(R_OK) of it said EACCES, on which gpgv dropped the keyring apt had made
 * for it and no repository verified. The "own" row makes such files after the
 * drop and asks access, open, execve and the reopen of a memfd. The mode still
 * decides: what the owner's bits do not give is refused.
 *
 * The last rows are /proc/self/status, which has to name the credentials the id
 * syscalls answer from and not the identity the run began with. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <grp.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#define G_AT_EACCESS 0x200

static const char *F000 = "/tmp/ci_fa000";
static const char *F400 = "/tmp/ci_fa400";
static const char *F600 = "/tmp/ci_fa600";
static const char *F640 = "/tmp/ci_fa640";
static const char *F644 = "/tmp/ci_fa644";
static const char *F755 = "/tmp/ci_fa755";

static int acc(const char *p, int m) { return access(p, m) == 0; }
static int acc_eff(const char *p, int m) {
    return syscall(SYS_faccessat2, AT_FDCWD, p, m, G_AT_EACCESS) == 0;
}

static int make(const char *p, mode_t m) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    close(fd);
    return chmod(p, m);
}

/* A copy of this program at `p`, mode `m`, run: "ran", or the errno. */
static const char *run_copy(const char *p, mode_t m) {
    static char ans[16];
    char b[65536];
    ssize_t n;
    int in = open("/proc/self/exe", O_RDONLY);
    int out = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0700);
    while ((n = read(in, b, sizeof b)) > 0)
        if (write(out, b, (size_t)n) != n) return "setup";
    close(in);
    if (fchmod(out, m) != 0) return "setup";
    close(out);
    pid_t pid = fork();
    if (pid == 0) {
        execl(p, p, "child", (char *)NULL);
        _exit(errno);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return "died";
    if (WEXITSTATUS(st) == 200) return "ran";
    snprintf(ans, sizeof ans, "%d", WEXITSTATUS(st));
    return ans;
}

/* May a memfd of mode `m` be opened again through its fd link? */
static int memfd_reopens(mode_t m) {
    char l[64];
    int fd = memfd_create("fakeidacc", 0);
    if (fd < 0 || fchmod(fd, m) != 0) return -1;
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    int r = open(l, O_RDONLY);
    if (r >= 0) close(r);
    close(fd);
    return r >= 0;
}

static void status_ids(void) {
    char l[4096];
    FILE *f = fopen("/proc/self/status", "r");
    while (f && fgets(l, sizeof l, f)) {
        if (strncmp(l, "Uid:", 4) && strncmp(l, "Gid:", 4) && strncmp(l, "Groups:", 7))
            continue;
        const char *sep = "";
        for (char *t = strtok(l, " \t\n"); t; t = strtok(NULL, " \t\n"), sep = " ")
            printf("%s%s", sep, t);
        printf("\n");
    }
    if (f) fclose(f);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "child")) return 200;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (make(F000, 0) || make(F400, 0400) || make(F600, 0600) || make(F640, 0640) || make(F644, 0644) || make(F755, 0755)) {
        perror("setup");
        return 1;
    }
    /* Fake root: CAP_DAC_OVERRIDE reads and writes a 0600 file it owns and one
     * it does not, but will not execute a file with no execute bit anywhere. */
    printf("root r600=%d w600=%d x644=%d x755=%d\n",
           acc(F600, R_OK), acc(F600, W_OK), acc(F644, X_OK), acc(F755, X_OK));

    /* Real uid 0, effective 1000: access(2) asks about the real one and still
     * has root's bypass; AT_EACCESS asks about the effective one and does not. */
    if (setresuid(0, 1000, 0) != 0) { perror("setresuid"); return 1; }
    printf("euid1000 real_r600=%d eff_r600=%d real_r000=%d eff_r000=%d\n",
           acc(F600, R_OK), acc_eff(F600, R_OK), acc(F000, R_OK), acc_eff(F000, R_OK));

    /* Fully dropped: the owner's bits, on files made before the drop... */
    gid_t gs[2] = { 7, 9 };
    if (setresuid(0, 0, 0) != 0 || setgroups(2, gs) != 0 ||
        setresuid(1000, 1000, 1000) != 0) { perror("setresuid2"); return 1; }
    printf("uid1000 r600=%d r640=%d w640=%d x755=%d r000=%d w400=%d\n",
           acc(F600, R_OK), acc(F640, R_OK), acc(F640, W_OK), acc(F755, X_OK),
           acc(F000, R_OK), acc(F400, W_OK));

    /* ... and on files made since. */
    static const char *own = "/tmp/ci_fa601";
    if (make(own, 0600)) { perror("setup2"); return 1; }
    int fd = open(own, O_RDWR);
    printf("own access=%d open=%d x600=%d ", acc(own, R_OK | W_OK), fd >= 0,
           acc(own, X_OK));
    printf("exec700=%s ", run_copy("/tmp/ci_fa700", 0700));
    printf("exec600=%s ", run_copy("/tmp/ci_fa602", 0600));
    printf("memfd600=%d memfd000=%d\n", memfd_reopens(0600), memfd_reopens(0));
    status_ids();
    return 0;
}
