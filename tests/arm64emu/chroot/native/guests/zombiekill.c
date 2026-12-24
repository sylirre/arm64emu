/* A child that has exited and not been reaped is still a task: a signal finds
 * it, alone and by its group, and an attach is refused as a zombie's is, not
 * as a pid nobody has. Run once with the host's /proc hiding it
 * (ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE), as Android's does before kernel 4.10. */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

static int err(long r) { return r < 0 ? errno : 0; }

int main(void) {
    pid_t p = fork();
    if (p == 0) {
        setpgid(0, 0);
        _exit(0);
    }
    siginfo_t si;
    waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT);
    printf("kill=%d", err(kill(p, 0)));
    printf(" group=%d", err(kill(-p, 0)));
    printf(" attach=%d", err(ptrace(PTRACE_ATTACH, p, 0, 0)));
    printf(" reaped=%d", waitpid(p, NULL, 0) == p);
    printf(" kill=%d\n", err(kill(p, 0)));
    return 0;
}
