/* What a call the host's filter refuses answers where its arguments are wrong
 * as well (M29, under denyfilter trap): nothing but ENOSYS. The call is not
 * there, so neither its flags nor the name are judged -- libc falls back from
 * ENOSYS alone, and ENOENT from a call that was never made is an answer to a
 * question nobody asked. Prints the errno of each, for a name that is there
 * and for two the tier's own walk turns down (a ".." after what is not there,
 * a "." after a file), with flags that are flags and with one that is none. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char file[256];
    snprintf(file, sizeof file, "%s/.", argv[argc - 1]);
    static const struct { const char *what; long nr; long mode; } call[] = {
        {"faccessat2", 439, R_OK}, {"fchmodat2", 452, 0644}};
    const char *const name[] = {"/", "/nothere/..", file};
    for (int i = 0; i < 2; i++) {
        printf("%s:", call[i].what);
        for (int n = 0; n < 3; n++)
            for (int bad = 0; bad < 2; bad++) {
                long r = syscall(call[i].nr, AT_FDCWD, name[n], call[i].mode, bad ? 0x400 : 0);
                printf(" %d", r < 0 ? errno : 0);
            }
        printf("\n");
    }
    return 0;
}
