/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The state of a program at a bus error: a file truncated by another process
 * under pages it has used. The signal frame names the instruction that made
 * the access, with every one before it done, once, and nothing of its own: the
 * base register of a writeback form and the registers of a load as they were;
 * and the address is the one the access begins at, a load into XZR's too. The
 * handler steps over it, and what follows runs once.
 *
 * What is hard about it is that nothing foretells the fault. The emulator has
 * the page mapped and goes on using it, so the host's SIGBUS arrives in the
 * middle of its own load or store, whose place in the guest's program it must
 * know then: the engines keep the pc and the registers where they are quickest,
 * not where a signal handler of the host's would find them. Each case faults
 * twice, the second time on a page the emulator knows to be gone.
 *
 * The same for the page the program itself is in: a call into it, running into
 * it from the page before, and a loop that is in it as it goes (with "data" as
 * the argument, not asked: generated code does not read the page any more).
 *
 * Self-checking: qemu-user runs such a page from what it has translated. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

/* f(x0 = the address, x1 = where to leave the registers) */
#define CASE(name, insn) \
    __asm__(".text\n.balign 4\n" \
            ".global fp_" #name "\n.type fp_" #name ", %function\n" \
            "fp_" #name ":\n" \
            "    mov x9, #0\n    mov x10, #0\n    mov x11, #0\n" \
            "    mov x3, #0x33\n    mov x4, #0x44\n    mov x12, #8\n" \
            "    fmov d3, x3\n    fmov d4, x4\n" \
            "1:  add x9, x9, #1\n    cmp x9, #100\n    b.ne 1b\n" \
            "    add x10, x10, #1\n" \
            ".global at_" #name "\nat_" #name ":\n    " insn "\n" \
            "    add x11, x11, #1\n" \
            "    stp x9, x10, [x1]\n    stp x11, x0, [x1, #16]\n" \
            "    stp x3, x4, [x1, #32]\n    stp d3, d4, [x1, #48]\n    ret\n"); \
    void fp_##name(uint64_t, uint64_t *); extern const char at_##name[];
#define CASES(X) \
    X(ldr,     0,  "ldr x3, [x0]") \
    X(ldrw,    4,  "ldr w3, [x0, #4]") \
    X(ldrsb,   8,  "ldrsb x3, [x0, x12]") \
    X(ldrpre,  16, "ldr x3, [x0, #16]!") \
    X(ldrpost, 0,  "ldr x3, [x0], #16") \
    X(ldrxzr,  0,  "ldr xzr, [x0]") \
    X(ldrwzr,  4,  "ldr wzr, [x0, #4]") \
    X(ldrbzr,  8,  "ldrb wzr, [x0, x12]") \
    X(ldrswzr, 4,  "ldrsw xzr, [x0, #4]") \
    X(str,     0,  "str x3, [x0]") \
    X(strh,    8,  "strh w3, [x0, x12]") \
    X(strpre,  16, "str x3, [x0, #16]!") \
    X(strpost, 0,  "str w3, [x0], #4") \
    X(ldp,     0,  "ldp x3, x4, [x0]") \
    X(ldppost, 0,  "ldp x3, x4, [x0], #16") \
    X(ldpxzr,  0,  "ldp xzr, x4, [x0]") \
    X(ldpwzr,  8,  "ldp w3, wzr, [x0, #8]") \
    X(stppre,  16, "stp x3, x4, [x0, #16]!") \
    X(stpw,    8,  "stp w3, w4, [x0, #8]") \
    X(ldrq,    0,  "ldr q3, [x0]") \
    X(strdpre, 8,  "str d3, [x0, #8]!") \
    X(ldpq,    0,  "ldp q3, q4, [x0], #32") \
    X(stpq,    32, "stp q3, q4, [x0, #32]!") \
    X(ld1,     0,  "ld1 {v3.16b, v4.16b}, [x0], #32") \
    X(st1,     0,  "st1 {v3.2d}, [x0]") \
    X(ldar,    0,  "ldar x3, [x0]") \
    X(stlr,    0,  "stlr x3, [x0]") \
    X(ldxr,    0,  "ldxr x3, [x0]")
#define X(name, off, insn) CASE(name, insn)
CASES(X)
#undef X

static const size_t pg = 65536;        /* a page of any host's, or some */
static char *map;                      /* two of these, of a file */
static char path[128];

/* What the handler saw, and what it is to do: step over the instruction, or
 * return from the function called. */
static struct { int n, sig, code, ret; uint64_t addr, pc, x[32], d3, d4; } got;

static void on_sig(int sig, siginfo_t *si, void *uc_) {
    ucontext_t *uc = uc_;
    struct fpsimd_context *fp = (void *)uc->uc_mcontext.__reserved;
    got.n++;
    got.sig = sig;
    got.code = si->si_code;
    got.addr = (uint64_t)(uintptr_t)si->si_addr;
    got.pc = uc->uc_mcontext.pc;
    memcpy(got.x, uc->uc_mcontext.regs, sizeof uc->uc_mcontext.regs);
    if (fp->head.magic == FPSIMD_MAGIC) {
        got.d3 = (uint64_t)fp->vregs[3];
        got.d4 = (uint64_t)fp->vregs[4];
    }
    if (got.n > 4) _exit(3);           /* going round in circles */
    uc->uc_mcontext.pc = got.ret ? uc->uc_mcontext.regs[30] : got.pc + 4;
}

/* A new file of two such pages, the second one used and about to go. */
static void two_pages(int prot, const uint32_t *code, size_t ncode, size_t at) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || ftruncate(fd, (off_t)(2 * pg)) ||
        (ncode && pwrite(fd, code, ncode * 4, (off_t)at) < 0)) {
        perror(path);
        exit(1);
    }
    map = mmap(NULL, 2 * pg, prot, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) { perror("mmap"); exit(1); }
    close(fd);
}
/* Another process shortens the file, `ms` from now, and says so in *flag, a
 * while later, to a program that has not noticed. */
static pid_t shorten(int ms, volatile uint32_t *flag) {
    fflush(stdout);
    pid_t p = fork();
    if (p) return p;
    nanosleep(&(struct timespec){ 0, ms * 1000000L }, NULL);
    int rc = truncate(path, (off_t)pg);
    if (flag) {
        nanosleep(&(struct timespec){ 0, 300000000L }, NULL);
        *flag = 1;
    }
    _exit(rc != 0);
}
static void reap(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) != p || st) printf("the other process: status %#x\n", st);
}

static void one(const char *name, void (*fn)(uint64_t, uint64_t *),
                const char *at, unsigned off) {
    uint64_t out[8], arg;
    two_pages(PROT_READ | PROT_WRITE, NULL, 0, 0);
    arg = (uint64_t)(uintptr_t)map + pg;
    fn(arg, out);                      /* the page is there, and in use */
    memset(map + pg, 0, 64);
    reap(shorten(0, NULL));
    for (int i = 0; i < 2; i++) {
        memset(&got, 0, sizeof got);
        memset(out, 0, sizeof out);
        fn(arg, out);
        printf("%s%s:", name, i ? " again" : "");
        if (got.n != 1) printf(" %d signals", got.n);
        else {
            if (got.sig != SIGBUS || got.code != BUS_ADRERR)
                printf(" signal %d code %d", got.sig, got.code);
            if (got.addr != arg + off)
                printf(" si_addr %+lld", (long long)(got.addr - arg - off));
            if (got.pc != (uint64_t)(uintptr_t)at)
                printf(" pc %+lld", (long long)(got.pc - (uint64_t)(uintptr_t)at));
            if (got.x[0] != arg) printf(" base %+lld", (long long)(got.x[0] - arg));
            if (got.x[3] != 0x33 || got.x[4] != 0x44 ||
                got.d3 != 0x33 || got.d4 != 0x44)
                printf(" a register loaded");
            if (got.x[9] != 100 || got.x[10] != 1 || got.x[11] != 0)
                printf(" counts %llu %llu %llu", (unsigned long long)got.x[9],
                       (unsigned long long)got.x[10], (unsigned long long)got.x[11]);
        }
        if (out[0] != 100 || out[1] != 1 || out[2] != 1 || out[3] != arg ||
            out[4] != 0x33 || out[5] != 0x44 || out[6] != 0x33 || out[7] != 0x44)
            printf(" went on otherwise");
        printf(" done\n");
    }
    munmap(map, 2 * pg);
}

/* f(x0 = a word the loop reads) */
static const uint32_t loop[] = {
    0xd2800009, 0xd280000a,            /* mov x9, #0; mov x10, #0 */
    0x91000529, 0x9100054a,            /* add x9, x9, #1; add x10, x10, #1 */
    0xb9400001, 0x34ffffa1,            /* ldr w1, [x0]; cbz w1, .-12 */
    0xd65f03c0 };                      /* ret */
static void fetch(const char *name, size_t enter, int ms) {
    volatile uint32_t *flag = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    uint32_t code[8 + sizeof loop / 4];
    for (int i = 0; i < 8; i++) code[i] = 0xd503201f;                 /* nop */
    memcpy(code + 8, loop, sizeof loop);
    two_pages(PROT_READ | PROT_EXEC, code, sizeof code / 4, pg - 32);
    void (*fn)(volatile uint32_t *) = (void (*)(volatile uint32_t *))(void *)(map + enter);
    __builtin___clear_cache(map, map + 2 * pg);
    *flag = 1;
    fn(flag);                          /* once round */
    *flag = 0;
    memset(&got, 0, sizeof got);
    got.ret = 1;
    pid_t p = shorten(ms, flag);
    if (!ms) { reap(p); *flag = 0; }
    fn(flag);
    if (ms) reap(p);
    uint64_t at = got.pc - (uint64_t)(uintptr_t)(map + pg);
    printf("%s:", name);
    if (got.n != 1) printf(" %d signals", got.n);
    else {
        if (got.sig != SIGBUS || got.code != BUS_ADRERR)
            printf(" signal %d code %d", got.sig, got.code);
        if (got.addr != got.pc) printf(" si_addr is not the pc");
        if (ms ? at < 8 || at >= sizeof loop : at != 0)
            printf(" pc %+lld", (long long)at);
        if (ms && got.x[9] - got.x[10] != (at == 12))
            printf(" counts %llu %llu at %lld", (unsigned long long)got.x[9],
                   (unsigned long long)got.x[10], (long long)at);
    }
    printf(" done\n");
    munmap(map, 2 * pg);
    munmap((void *)flag, pg);
}

int main(int argc, char **argv) {
    struct sigaction sa;
    const char *dir = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/faultpc.%ld", dir ? dir : "/tmp", (long)getpid());
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sig;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
#define X(name, off, insn) one(#name, fp_##name, at_##name, off);
    CASES(X)
#undef X
    if (argc < 2 || strcmp(argv[1], "data")) {
        fetch("called", pg, 0);
        fetch("run into", pg - 32, 0);
        fetch("in the loop", pg, 30);
    }
    unlink(path);
    return 0;
}
