/* The emulator's own notices and the guest's fd 2 (src/arm64emu/chroot/
 * machine.h, "the emulator's own notices"). A guest descriptor is the host
 * descriptor of the same number, so the emulator's stderr is the guest's
 * fd 2: a notice goes to the stream the session was started with only while
 * fd 2 still names it, never into a file the guest put there.
 *
 *   noticefd               ask once: the line is on the session's stderr
 *   noticefd closed PATH   run with fd 2 closed: PATH, opened, lands at fd 2;
 *                          ask, and say what the file holds (nothing)
 *   noticefd moved PATH    put PATH at fd 2 and ask (number 244), put the
 *                          saved stderr back and ask again (245): the file
 *                          holds nothing, and the session's stderr has the
 *                          second line and not the first
 *
 * What is asked is a number no kernel has given a call -- the arm64
 * arch-specific window, 244..259 -- which the emulator reports, once per
 * number and process, as an unimplemented syscall. A kernel says nothing at
 * all: the row reads the emulator's stderr, so there is no oracle leg. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static long size_of(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

int main(int argc, char **argv) {
    if (argc == 1) {
        syscall(244);
        return 0;
    }
    if (argc != 3) return 2;
    const char *path = argv[2];
    if (!strcmp(argv[1], "closed")) {
        int f = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
        syscall(244);
        printf("fd=%d size=%ld\n", f, size_of(path));
        return 0;
    }
    if (!strcmp(argv[1], "moved")) {
        int saved = dup(2);
        int f = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
        if (saved < 0 || f < 0 || dup2(f, 2) != 2) return 3;
        close(f);
        syscall(244);
        if (dup2(saved, 2) != 2) return 4;
        close(saved);
        syscall(245);
        printf("size=%ld\n", size_of(path));
        return 0;
    }
    return 2;
}
