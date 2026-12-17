/* /proc/self/maps names a mapped file by its path, device and inode
 * (show_map_vma). The emulator printed plain file mappings as anonymous
 * memory -- no name, 00:00 0 -- so a program looking itself up there (its
 * own library, a mapped database) found nothing; and a long path is printed
 * whole, a newline in it escaped. Paths are compared, never printed: the directory differs per run. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/* A mapping of fd that does not start at the program break. qemu-user, the
 * suite's oracle, names whatever mapping starts at the guest's initial break
 * "[heap]" (open_self_maps_4: start == info->brk), a file's as well, where
 * the kernel names a file mapping by its path wherever it lies
 * (show_map_vma). Under qemu 10 a dynamic (PIE) guest's break never grows --
 * the hole after the executable is too short -- so that address stays free,
 * and in about one run in ten a mapping below landed on it: the oracle then
 * said named=0 and escaped=0. The first mapping is held while a second is
 * made, so the second cannot take the same address. Elsewhere the remap is
 * not expected to run, and changes nothing that is printed if it does. */
static void *map_off_brk(size_t len, int prot, int flags, int fd) {
    void *p = mmap(NULL, len, prot, flags, fd, 0);
    if (p != MAP_FAILED && p == sbrk(0)) {
        void *q = mmap(NULL, len, prot, flags, fd, 0);
        munmap(p, len);
        p = q;
    }
    return p;
}

static void check(const char *label, const char *path) {
    int fd = open(path, O_RDONLY);
    struct stat st;
    fstat(fd, &st);
    char *p = map_off_brk(4096, PROT_READ, MAP_PRIVATE, fd);
    close(fd);
    char key[32];
    snprintf(key, sizeof key, "%lx-", (unsigned long)p);
    FILE *f = fopen("/proc/self/maps", "r");
    static char line[16384];
    int found = 0, named = 0, ids = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, strlen(key))) continue;
        found = 1;
        line[strcspn(line, "\n")] = 0;
        char *nm = strchr(line, '/');
        named = nm && !strcmp(nm, path);
        unsigned ma, mi;
        unsigned long long ino;
        if (sscanf(line, "%*s %*s %*s %x:%x %llu", &ma, &mi, &ino) == 3)
            ids = ma == major(st.st_dev) && mi == minor(st.st_dev) && ino == st.st_ino;
    }
    fclose(f);
    printf("%s: found=%d named=%d dev_ino=%d\n", label, found, named, ids);
    munmap(p, 4096);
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
    scratch_template(dir, sizeof dir, "mapname");
    if (!mkdtemp(dir)) return 1;
    char path[3000];
    snprintf(path, sizeof path, "%s/f", dir);
    FILE *f = fopen(path, "w");
    fputs("x", f);
    fclose(f);
    check("short", path);
    /* A newline in it is printed as \\012 (seq_path), not as the end of the
     * line. */
    char nl[3000];
    snprintf(nl, sizeof nl, "%s/a\nb", dir);
    f = fopen(nl, "w");
    fputs("z", f);
    fclose(f);
    int fd = open(nl, O_RDONLY);
    char *np = map_off_brk(4096, PROT_READ, MAP_PRIVATE, fd);
    close(fd);
    FILE *mf = fopen("/proc/self/maps", "r");
    static char line[16384];
    int esc = 0, bad = 0;
    while (fgets(line, sizeof line, mf)) {
        if (strstr(line, "/a\\012b\n")) esc++;
        if (strcspn(line, "-") > 16) bad++;
    }
    fclose(mf);
    printf("newline: escaped=%d broken=%d\n", esc, bad);
    munmap(np, 4096);
    unlink(nl);
    /* A path past a page of text. */
    char deep[3000];
    snprintf(deep, sizeof deep, "%s", dir);
    for (int i = 0; i < 40; i++) {
        strcat(deep, "/deepdeepdeepdeepdeepdeepdeepdeepdeepdeepdeepdeepdeep");
        mkdir(deep, 0700);
    }
    char df[3100];
    snprintf(df, sizeof df, "%s/g", deep);
    f = fopen(df, "w");
    fputs("y", f);
    fclose(f);
    check("long", df);
    unlink(df);
    for (int i = 0; i < 40; i++) {
        rmdir(deep);
        *strrchr(deep, '/') = 0;
    }
    unlink(path);
    rmdir(dir);
    return 0;
}
