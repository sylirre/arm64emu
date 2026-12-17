/* Run a program under a filter of a host that refuses more than this one
 * (M29). Two refuse what the native tier's preflight asks for, so that the
 * fallback it takes, and the reason it gives, can be seen on a host that
 * would grant all of it; the third is Android's way of refusing a call:
 *
 *   denyfilter seccomp PROG ARGS...   a further seccomp filter is EACCES (the
 *                                     prctl and the seccomp syscall alike), as
 *                                     a policy that forbids one answers
 *   denyfilter exec PROG ARGS...      memory may not become executable: an
 *                                     mprotect or mmap with PROT_EXEC is
 *                                     EACCES, as SELinux's execmem denial and
 *                                     a noexec mount answer together
 *   denyfilter trap PROG ARGS...      a call newer than an app's filter is a
 *                                     SIGSYS, which ends a process that has
 *                                     no handler for it (the calls here are
 *                                     ones no libc makes as it starts)
 *
 * Started outside arm64emu, so the filter is in place when it starts, as an
 * ambient one is on a device. Where no filter can be installed (qemu-user) it
 * says SKIP instead. */
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define ARG_LO(n) (offsetof(struct seccomp_data, args) + 8 * (n))
#define DENY (SECCOMP_RET_ERRNO | EACCES)

int main(int argc, char **argv) {
    if (argc < 3)
        return 2;
    struct sock_filter seccomp_f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_seccomp, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG_LO(0)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECCOMP, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, DENY),
    };
    struct sock_filter exec_f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG_LO(2)),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, DENY),
    };
    /* Each call jumps to the last instruction, past the ones still to come. */
    static const int trapped[] = {
        437 /* openat2 */,     439 /* faccessat2 */,  452 /* fchmodat2 */,
        434 /* pidfd_open */,  438 /* pidfd_getfd */, 436 /* close_range */,
        264 /* name_to_handle_at */,
    };
    enum { NT = sizeof trapped / sizeof *trapped };
    struct sock_filter trap_f[NT + 3] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    };
    for (int i = 0; i < NT; i++)
        trap_f[1 + i] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, trapped[i], NT - i, 0);
    trap_f[NT + 1] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    trap_f[NT + 2] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    struct sock_fprog p;
    if (!strcmp(argv[1], "seccomp"))
        p = (struct sock_fprog){sizeof seccomp_f / sizeof *seccomp_f, seccomp_f};
    else if (!strcmp(argv[1], "exec"))
        p = (struct sock_fprog){sizeof exec_f / sizeof *exec_f, exec_f};
    else if (!strcmp(argv[1], "trap"))
        p = (struct sock_fprog){sizeof trap_f / sizeof *trap_f, trap_f};
    else
        return 2;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p) != 0) {
        printf("SKIP: no seccomp filter can be installed here\n");
        return 0;
    }
    execv(argv[2], argv + 2);
    perror("denyfilter: execv");
    return 127;
}
