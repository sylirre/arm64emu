/* tmpfslife DIR [daemons] -- a session with an emulated tmpfs, for the suite to
 * start other sessions beside, to outlive and to kill.
 *
 * The files of such a tmpfs are in a directory of the host's, which has to be
 * there for as long as any process of the session is and no longer (path.c,
 * "how long a tmpfs lasts"). This is the guest's half: it mounts one on
 * DIR/mnt, leaves a file in it, says "up" and its pid, waits until the suite
 * makes DIR/go, and says whether the file is still there.
 *
 * With `daemons` it is not the first process that waits, but two that live on
 * when that has ended: `early`, begun before the mount, which the session's
 * shared mount table shows it all the same, and `late`, begun after it. Each
 * has a go of its own, DIR/go.early and DIR/go.late, and the pids of both come
 * after the first one's.
 *
 * Self-checking: qemu-user makes a real mount, which it needs root for. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/sem.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static char mnt[4096], file[4200];

/* The lock a session is known to be alive by is the emulator's own business:
 * is it in the guest's /proc/locks? (On a host that denies its user the file,
 * as Android does, there is nothing to see.) */
static const char *lock_shown(void) {
    struct stat st;
    char line[256], zero[64];
    int shown = 0;
    FILE *f = fopen("/proc/locks", "r");
    if (!f) return "";
    if (stat("/dev/zero", &st) == 0) {
        snprintf(zero, sizeof zero, " %02x:%02x:%lu ", major(st.st_dev),
                 minor(st.st_dev), (unsigned long)st.st_ino);
        while (fgets(line, sizeof line, f)) shown |= strstr(line, zero) != NULL;
    }
    fclose(f);
    return shown ? ", and the emulator's lock shown" : "";
}

static int wait_and_look(const char *dir, const char *who) {
    char go[4200], said[256], got[8] = "";
    snprintf(go, sizeof go, "%s/go%s%s", dir, *who ? "." : "", who);
    alarm(60);                       /* never left behind, whatever goes wrong */
    while (access(go, F_OK) != 0) usleep(5000);
    int fd = open(file, O_RDONLY), e = errno;
    int ok = fd >= 0 && read(fd, got, sizeof got) == 4 && !memcmp(got, "kept", 4);
    int n = snprintf(said, sizeof said, "%s%s%s%s\n", who, *who ? " " : "",
                     ok ? "kept" : fd < 0 ? strerror(e) : "changed", lock_shown());
    return write(1, said, (size_t)n) == n && ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int daemons = argc > 2;
    pid_t early = 0, late = 0;
    snprintf(mnt, sizeof mnt, "%s/mnt", argv[1]);
    snprintf(file, sizeof file, "%s/f", mnt);
    if (daemons && (early = fork()) == 0) return wait_and_look(argv[1], "early");

    if (mount("none", mnt, "tmpfs", 0, NULL) != 0) { perror("mount"); return 2; }
    int fd = open(file, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || write(fd, "kept", 4) != 4) { perror(file); return 2; }
    close(fd);
    /* The System V IPC broker, a process the emulator starts at the first use
     * and that lingers when the session has ended: it is not one of it. */
    int sem = semget(IPC_PRIVATE, 1, 0600);
    if (sem >= 0) semctl(sem, 0, IPC_RMID);

    if (daemons && (late = fork()) == 0) return wait_and_look(argv[1], "late");
    char up[64];
    int n = snprintf(up, sizeof up, "up %d", (int)getpid());
    if (daemons) n += snprintf(up + n, sizeof up - (size_t)n, " %d %d", (int)early, (int)late);
    up[n++] = '\n';
    if (write(1, up, (size_t)n) != n) return 2;
    return daemons ? 0 : wait_and_look(argv[1], "");
}
