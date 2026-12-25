/* Linked, with -Wl,--wrap=kill, into a test that M30 runs on the host's kernel
 * by itself (m30_parity.sh, parity_kernel).
 *
 * Nothing is around it there, and a pid of -1, which is what a clone the kernel
 * refused leaves in a test's variable, means every process of the user's: this
 * kill finds none.
 *
 * On Android the app filter ends a process at a call it does not know. A guest
 * is told ENOSYS there, by either tier, and so is this test. */
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <ucontext.h>

int __real_kill(pid_t pid, int sig);
int __wrap_kill(pid_t pid, int sig);

int __wrap_kill(pid_t pid, int sig) {
    if (pid == -1) {
        errno = ESRCH;
        return -1;
    }
    return __real_kill(pid, sig);
}

#ifdef __ANDROID__
static void refused(int sig, siginfo_t *si, void *uc) {
    if (si->si_code != 1 /* SYS_SECCOMP */) {
        signal(sig, SIG_DFL); /* a SIGSYS somebody sent */
        raise(sig);
        return;
    }
    ((ucontext_t *)uc)->uc_mcontext.regs[0] = (unsigned long)-ENOSYS;
}

__attribute__((constructor)) static void answer_refusals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = refused;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSYS, &sa, 0);
}
#endif
