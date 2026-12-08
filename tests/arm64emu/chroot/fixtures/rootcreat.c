/* An O_CREAT open of the root ("/", "//") finds a directory that is there:
 * EEXIST with O_EXCL, EISDIR without (do_open). The root is no name, so the
 * rule for a name written with a trailing slash -- EISDIR before any lookup
 * (open_last_lookups, which returns before it for a LAST_ROOT) -- is not its;
 * the emulator's resolver applied it to "/" all the same, and answered
 * EISDIR for O_EXCL too (src/arm64emu/chroot/path.c, path_root_last).
 *
 * Self-checking, the answers a kernel's own: qemu-user cannot be asked, as
 * under QEMU_LD_PREFIX it opens an absolute "/" as its sysroot's path, a
 * name with a trailing slash, and answers EISDIR (without a prefix it hands
 * "/" to the host, which answers as below). c/dotlast is the rest of the
 * family, differential. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

static void ask(const char *what, const char *p, int fl) {
    errno = 0;
    int fd = open(p, fl, 0644);
    printf("%s=%d\n", what, fd < 0 ? errno : 0);
    if (fd >= 0) close(fd);
}

int main(void) {
    ask("excl", "/", O_RDONLY | O_CREAT | O_EXCL);
    ask("excl2", "//", O_RDONLY | O_CREAT | O_EXCL);
    ask("creat", "/", O_RDONLY | O_CREAT);
    ask("creat_write", "/", O_WRONLY | O_CREAT);
    return 0;
}
