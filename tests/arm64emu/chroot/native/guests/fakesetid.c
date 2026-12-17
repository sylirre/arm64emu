/* What the uid and gid setters make of root's ids, and of a dropped root's:
 * every call prints its answer and the four ids it leaves. Under --fake-id the
 * rules are the program's own, in each tier (sys_proc.c ids_rule; the native
 * tier's monitor/cred.c), and the expected lines are what a 7.0 kernel gave
 * this program run as root. Two of them were wrong: setuid(-1) made every uid
 * 4294967295 where a kernel says EINVAL, -1 being "leave unchanged" to the
 * setreuid and setresuid families only; and a setresuid with nothing to change
 * moved the fs id back to the effective one, where a kernel returns at once. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static void u(const char *what, long r) {
    int e = r < 0 ? errno : 0;
    uid_t a = 9, b = 9, c = 9;
    getresuid(&a, &b, &c);
    printf("%s=%ld/%d uid %d %d %d %d\n", what, r, e, (int)a, (int)b, (int)c,
           (int)syscall(SYS_setfsuid, -1));
}

static void g(const char *what, long r) {
    int e = r < 0 ? errno : 0;
    gid_t a = 9, b = 9, c = 9;
    getresgid(&a, &b, &c);
    printf("%s=%ld/%d gid %d %d %d %d\n", what, r, e, (int)a, (int)b, (int)c,
           (int)syscall(SYS_setfsgid, -1));
}

/* Raw calls: a libc's setter may have a protocol of its own across threads. */
#define U(nr, ...) u(#nr " " #__VA_ARGS__, syscall(SYS_set##nr, __VA_ARGS__))
#define G(nr, ...) g(#nr " " #__VA_ARGS__, syscall(SYS_set##nr, __VA_ARGS__))

int main(void) {
    U(uid, -1);
    G(gid, -1);
    G(regid, 5, 6);
    G(resgid, 7, -1, 8);
    G(fsgid, 9);
    G(resgid, -1, -1, -1);
    G(resgid, 7, 6, 8);
    G(fsgid, 9);
    G(gid, 5);
    U(reuid, -1, 1000);
    U(fsuid, 0);
    U(resuid, 0, -1, 1000);
    U(fsuid, 77);
    G(gid, 0);
    U(uid, -1);
    U(uid, 0);
    U(resuid, 1000, 1001, 0);
    U(uid, 1001);
    U(uid, 1000);
    U(reuid, 1000, 0);
    U(reuid, 1000, 1000);
    U(uid, 0);
    return 0;
}
