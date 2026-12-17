/* A path whose final component is no name -- ".", "..", or the root itself --
 * is judged by that kind before anything is looked up under it: the kernel's
 * parent lookup reports it (LAST_DOT, LAST_DOTDOT, LAST_ROOT) and the calls
 * that change a directory refuse it as such. rmdir answers EINVAL for ".",
 * ENOTEMPTY for "..", EBUSY for the root; unlink EISDIR for all three;
 * rename EBUSY at either end (EEXIST for the target under RENAME_NOREPLACE),
 * after the flags and before the mount; the creates EEXIST; an O_CREAT open
 * finds the directory (EISDIR, or EEXIST with O_EXCL; the root's O_EXCL is
 * fixtures/rootcreat's, since qemu-user under QEMU_LD_PREFIX opens "/" as its
 * sysroot's path and cannot answer it). And the directory a "." or ".." is
 * looked up in has to be there, whatever the call: "nope/." is ENOENT.
 *
 * The emulator's resolver folds such a component into the directory it
 * names, and handed the host that directory instead: rename("d/.", "x")
 * MOVED d, mkdir("nope/.") MADE nope, and rmdir("d/.") answered ENOTEMPTY.
 * Every row's directory is checked to be where it was afterwards, and nope
 * never to have been made. The root's renames name their other end in the
 * root too: across mounts (the host's /tmp, often) EXDEV comes first. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void say(const char *what, long r) {
    printf("%s=%d\n", what, r < 0 ? errno : 0);
    errno = 0;
}

static long ren2(const char *a, const char *b, unsigned fl) {
    return syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, fl);
}

/* The scratch directory's template, under $TMPDIR if it is set and the name
 * fits, /tmp otherwise: Android has no /tmp an app may write in, so the
 * harness names one (WANTS-SCRATCH). */
static void scratch_template(char *out, size_t n, const char *tag) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp || (size_t)snprintf(out, n, "%s/%sXXXXXX", tmp, tag) >= n)
        snprintf(out, n, "/tmp/%sXXXXXX", tag);
}

int main(void) {
    char dir[256];
    scratch_template(dir, sizeof dir, "dotlast");
    if (!mkdtemp(dir) || chdir(dir) != 0) return 1;
    mkdir("d", 0755);
    mkdir("d/e", 0755);
    mkdir("m", 0755);
    close(open("f", O_WRONLY | O_CREAT, 0644));

    say("rmdir_dot", rmdir("d/."));
    say("rmdir_dot_slash", rmdir("d/./"));
    say("rmdir_dotdot", rmdir("d/e/.."));
    say("rmdir_bare_dot", rmdir("."));
    say("rmdir_root", rmdir("/"));
    say("rmdir_root2", rmdir("//"));
    say("unlink_dot", unlink("d/."));
    say("unlink_dotdot", unlink("d/e/.."));
    say("unlink_root", unlink("/"));

    say("rename_src_dot", rename("d/.", "x"));
    say("rename_src_dotdot", rename("d/e/..", "x"));
    say("rename_src_root", rename("/", "/dotlast-none"));
    say("rename_dst_dot", rename("m", "d/."));
    say("rename_dst_dotdot", rename("m", "d/e/.."));
    say("rename_dst_root", rename("/dotlast-none", "/"));
    say("rename_file_dst_dot", rename("f", "d/."));
    say("rename2_noreplace_dst_dot", ren2("m", "d/.", 1));
    say("rename2_noreplace_src_dot", ren2("d/.", "x", 1));
    say("rename2_exchange_dot", ren2("m", "d/.", 2));
    say("rename2_badflags", ren2("d/.", "x", 0x100));
    say("rename2_exch_noreplace", ren2("d/.", "x", 3));
    say("rename2_missing_parent", ren2("nope/.", "x", 0));
    say("rename2_missing_parent_dst", ren2("m", "nope/.", 1));
    say("rename_into_file_dot", rename("m", "f/."));

    say("mkdir_dot", mkdir("d/.", 0755));
    say("mkdir_dotdot", mkdir("d/e/..", 0755));
    say("link_dst_dot", link("f", "d/."));
    say("symlink_dst_dot", symlink("f", "d/."));
    say("mknod_dst_dot", mknod("d/..", S_IFIFO | 0644, 0));
    say("mkdir_missing_dot", mkdir("nope/.", 0755));
    say("mkdir_missing_dot_slash", mkdir("nope/./", 0755));
    say("mkdir_file_dot", mkdir("f/.", 0755));
    say("rmdir_missing_dot", rmdir("nope/."));
    say("rmdir_file_dot", rmdir("f/."));
    say("unlink_missing_dot", unlink("nope/."));
    say("symlink_missing_dot", symlink("f", "nope/."));
    say("link_missing_dot", link("f", "nope/."));
    say("mknod_missing_dot", mknod("nope/.", S_IFIFO | 0644, 0));
    say("open_creat_dot", open("d/.", O_RDONLY | O_CREAT, 0644));
    say("open_creat_excl_dot", open("d/.", O_RDONLY | O_CREAT | O_EXCL, 0644));
    say("open_creat_missing_dot", open("nope/.", O_RDONLY | O_CREAT, 0644));
    say("open_creat_root", open("/", O_RDONLY | O_CREAT, 0644));

    struct stat st;
    printf("kept d=%d d/e=%d m=%d f=%d x=%d nope=%d\n",
           stat("d", &st) == 0 && S_ISDIR(st.st_mode), stat("d/e", &st) == 0,
           stat("m", &st) == 0, stat("f", &st) == 0, lstat("x", &st) == 0,
           lstat("nope", &st) == 0);
    rmdir("x"); unlink("x"); rmdir("nope"); unlink("nope");
    rmdir("d/e"); rmdir("d"); rmdir("m"); unlink("f");
    if (chdir("/")) return 1;
    rmdir(dir);
    return 0;
}
