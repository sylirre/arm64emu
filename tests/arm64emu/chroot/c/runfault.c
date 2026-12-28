/* A load or store that faults among others, against qemu-aarch64.
 *
 * A translator makes one piece of code of several accesses through the same
 * register, looks their page up once, and keeps what they load and store in
 * registers of the host's own; a fault finds it anywhere in there. What the
 * guest's handler is shown, and what it returns to, is a CPU that has done
 * everything before one instruction and nothing of that one: the values loaded
 * before it, no writeback of its own, the memory written so far and no more.
 *
 * Each case is a few accesses at the end (or the start) of a page with one
 * beside it that is not there. It runs well inside its page first, for every
 * engine to have it in hand, and then over the edge, an access further in each
 * time. The handler does one of two things: step past the whole case, whose
 * registers are then the ones at the fault; or put the page there and return, so
 * that the case ends as if nothing had been. A line has the instruction each
 * fault was at, and a hash of all registers and of the memory. With the name of
 * a case for an argument, all of it.
 *
 * No store lies across the edge: whether the half that is on the page is
 * written before the other one faults is left to the CPU. qemu writes it, and
 * GitHub's AArch64 machines, which are the oracle there, do not. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

typedef struct {
    uint64_t x[16];                              /* 0: the base, x1 to x15 */
    uint64_t v[64];                              /* 128: q0 to q31 */
    uint64_t begin, end, sp;                     /* 640, 648, 656 */
} Regs;

#define Q_ALL(op, base) \
    #op " q0,q1,[" base ",#0]\n"      #op " q2,q3,[" base ",#32]\n" \
    #op " q4,q5,[" base ",#64]\n"     #op " q6,q7,[" base ",#96]\n" \
    #op " q8,q9,[" base ",#128]\n"    #op " q10,q11,[" base ",#160]\n" \
    #op " q12,q13,[" base ",#192]\n"  #op " q14,q15,[" base ",#224]\n" \
    #op " q16,q17,[" base ",#256]\n"  #op " q18,q19,[" base ",#288]\n" \
    #op " q20,q21,[" base ",#320]\n"  #op " q22,q23,[" base ",#352]\n" \
    #op " q24,q25,[" base ",#384]\n"  #op " q26,q27,[" base ",#416]\n" \
    #op " q28,q29,[" base ",#448]\n"  #op " q30,q31,[" base ",#480]\n"
#define X_ALL(op) \
    #op " x0,x1,[x16,#0]\n"    #op " x2,x3,[x16,#16]\n"    #op " x4,x5,[x16,#32]\n" \
    #op " x6,x7,[x16,#48]\n"   #op " x8,x9,[x16,#64]\n"    #op " x10,x11,[x16,#80]\n" \
    #op " x12,x13,[x16,#96]\n" #op " x14,x15,[x16,#112]\n"

/* f(x0 = the registers to load and to leave) */
#define DEFINE(name, dir, step, insns) \
    __attribute__((noinline)) static void run_##name(Regs *r) { \
        register Regs *x0 __asm__("x0") = r; \
        __asm__ volatile( \
            "mov x16,x0\n add x17,x16,#128\n" Q_ALL(ldp, "x17") \
            "adr x17,1f\n str x17,[x16,#640]\n adr x17,2f\n str x17,[x16,#648]\n" \
            "mov x17,sp\n str x17,[x16,#656]\n" X_ALL(ldp) \
            "1:\n" insns "\n2:\n" \
            "mov x17,sp\n" X_ALL(stp) "ldr x15,[x16,#656]\n mov sp,x15\n" \
            "sub x17,x17,x15\n str x17,[x16,#656]\n" \
            "add x17,x16,#128\n" Q_ALL(stp, "x17") \
            : "+r"(x0) : \
            : "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", \
              "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory", \
              "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", \
              "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", \
              "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31"); \
    }

/* Where: UP, the page above is not there and x0 comes closer to it by STEP
 * bytes each time; DOWN, the one below. */
enum { UP, DOWN };
#define CASES(X) \
    X(ldr_run, UP, 8, "ldr x1,[x0]\n ldr x2,[x0,#8]\n ldr x3,[x0,#16]\n ldr x4,[x0,#24]\n" \
                      "ldr x5,[x0,#32]\n ldr x6,[x0,#40]") \
    X(str_run, UP, 8, "str x1,[x0]\n str x2,[x0,#8]\n str x3,[x0,#16]\n str x4,[x0,#24]\n" \
                      "str x5,[x0,#32]\n str x6,[x0,#40]") \
    X(ldp_run, UP, 16, "ldp x1,x2,[x0]\n ldp x3,x4,[x0,#16]\n ldp x5,x6,[x0,#32]\n" \
                       "ldp x7,x8,[x0,#48]") \
    X(stp_run, UP, 16, "stp x1,x2,[x0]\n stp x3,x4,[x0,#16]\n stp x5,x6,[x0,#32]\n" \
                       "stp x7,x8,[x0,#48]") \
    X(ldp_half, UP, 8, "ldp x1,x2,[x0]\n add x9,x1,x2\n ldp x3,x4,[x0,#16]\n add x10,x3,x4") \
    X(backwards, UP, 8, "ldr x1,[x0,#24]\n ldr x2,[x0,#16]\n str x3,[x0,#8]\n ldr x4,[x0]") \
    X(mixed, UP, 8, "ldr x1,[x0]\n add x1,x1,#1\n str x1,[x0]\n ldr x2,[x0,#8]\n" \
                    "add x3,x1,x2\n str x3,[x0,#8]\n ldr x4,[x0,#16]\n str x4,[x0,#24]") \
    X(narrow, UP, 4, "ldrb w1,[x0]\n ldrsb x2,[x0,#1]\n ldrh w3,[x0,#2]\n ldrsh x4,[x0,#4]\n" \
                     "ldr w5,[x0,#8]\n ldrsw x6,[x0,#12]\n strb w7,[x0,#16]\n strh w8,[x0,#18]\n" \
                     "str w9,[x0,#20]") \
    X(postinc, UP, 8, "ldr x1,[x0],#8\n str x2,[x0],#8\n ldr x3,[x0],#8\n str x4,[x0],#8") \
    X(postinc_p, UP, 16, "ldp x1,x2,[x0],#16\n stp x3,x4,[x0],#16\n ldp x5,x6,[x0],#16") \
    X(preinc, UP, 8, "ldr x1,[x0,#8]!\n str x2,[x0,#8]!\n ldr x3,[x0,#8]!\n str x4,[x0,#8]!") \
    X(copy_run, UP, 16, "ldp x1,x2,[x0]\n ldp x3,x4,[x0,#16]\n stp x1,x2,[x0,#16]\n" \
                        "stp x3,x4,[x0,#32]\n ldp x5,x6,[x0,#48]") \
    X(own_base, UP, 8, "ldr x9,[x0,#8]\n mov x10,x0\n ldr x0,[x10]\n mov x0,x10\n" \
                       "ldp x0,x11,[x0,#16]\n mov x0,x10\n ldp x12,x0,[x10,#32]") \
    X(indexed, UP, 8, "mov x9,#0\n ldr x1,[x0,x9]\n add x9,x9,#8\n str x2,[x0,x9]\n" \
                      "add x9,x9,#8\n ldr w3,[x0,x9]\n mov w10,#24\n str x4,[x0,w10,uxtw]") \
    X(flags, UP, 8, "cmp x1,x2\n ldr x3,[x0]\n cset x4,hi\n adds x5,x1,x2\n str x4,[x0,#8]\n" \
                    "cset x6,vs\n cset x7,mi\n subs x8,x2,x1\n ldr x9,[x0,#16]\n csel x10,x1,x2,ge") \
    X(across, UP, 4, "ldr x1,[x0]\n add x2,x2,x1\n ldr x3,[x0,#8]\n add x4,x4,x3") \
    X(ldrq_run, UP, 16, "ldr q0,[x0]\n ldr q1,[x0,#16]\n add v2.2d,v0.2d,v1.2d\n" \
                        "str q2,[x0,#32]\n ldr q3,[x0,#48]") \
    X(ldpq_run, UP, 32, "ldp q0,q1,[x0]\n ldp q2,q3,[x0,#32]\n stp q3,q0,[x0,#64]") \
    X(ldr_ds, UP, 8, "ldr d0,[x0]\n ldr s1,[x0,#8]\n str d2,[x0,#16]\n ldr h3,[x0,#24]\n" \
                     "str b4,[x0,#33]") \
    X(postinc_q, UP, 16, "ldr q0,[x0],#16\n str q1,[x0],#16\n ldp d2,d3,[x0],#16") \
    X(ld1_st1, UP, 32, "ld1 {v0.16b,v1.16b},[x0],#32\n st1 {v1.2d,v2.2d},[x0]\n" \
                       "ld1 {v3.s}[1],[x0]\n ld1r {v4.8h},[x0]") \
    X(below, DOWN, 8, "ldr x1,[x0,#24]\n str x2,[x0,#16]\n ldr x3,[x0,#8]\n str x4,[x0]\n" \
                      "ldur x5,[x0,#-8]") \
    X(predec, DOWN, 8, "ldr x1,[x0,#-8]!\n str x2,[x0,#-8]!\n ldr x3,[x0,#-8]!\n str x4,[x0,#-8]!") \
    X(push, DOWN, 16, "mov sp,x0\n stp x1,x2,[sp,#-16]!\n str x3,[sp,#-16]!\n sub sp,sp,#32\n" \
                      "stp x4,x5,[sp,#16]\n str x6,[sp]\n ldp x7,x8,[sp],#32\n ldr x9,[sp],#16") \
    X(pushq, DOWN, 32, "mov sp,x0\n stp q0,q1,[sp,#-32]!\n stp d2,d3,[sp,#-16]!\n ldr q4,[sp],#16")
CASES(DEFINE)

#define ENTRY(name, dir, step, insns) { #name, dir, step, run_##name },
static const struct { const char *name; int dir, step; void (*run)(Regs *); } cases[] = {
    CASES(ENTRY)
};

static Regs regs;
static unsigned char *mem;                       /* three pages: not there, there, not there */
static size_t page;
static int resume;
static struct { long insn, addr; int code; } faults[8];
static int nfaults;

static void on_fault(int sig, siginfo_t *si, void *uc_) {
    ucontext_t *uc = uc_;
    const uint64_t pc = uc->uc_mcontext.pc;
    if (sig != SIGSEGV || pc < regs.begin || pc >= regs.end || nfaults == 8) {
        static const char msg[] = "another fault\n";
        (void)!write(1, msg, sizeof msg - 1);
        _exit(1);
    }
    faults[nfaults].insn = (long)(pc - regs.begin) / 4;
    faults[nfaults].addr = (long)((unsigned char *)si->si_addr - (mem + page));
    faults[nfaults++].code = si->si_code;
    if (resume) mprotect(mem, 3 * page, PROT_READ | PROT_WRITE);
    else uc->uc_mcontext.pc = regs.end;
}

static uint64_t hash(uint64_t h, const void *p, size_t n) {
    const unsigned char *b = p;
    while (n--) h = (h ^ *b++) * 0x100000001b3ULL;
    return h;
}

/* Once, with x0 at OFF of the middle page; the hash of what it left. */
static uint64_t once(unsigned k, long off, int show) {
    enum { NEAR = 256 };                         /* bytes on each side of an edge */
    unsigned char *at = mem + page + off;
    mprotect(mem, 3 * page, PROT_READ | PROT_WRITE);
    for (long i = -NEAR; i < NEAR; i++) {
        mem[page + i] = (unsigned char)(i * 7 + 3);
        mem[2 * page + i] = (unsigned char)(i * 5 + 1);
    }
    mprotect(mem, page, PROT_NONE);
    mprotect(mem + 2 * page, page, PROT_NONE);
    for (unsigned i = 0; i < 16; i++) regs.x[i] = 0x0123456789abcdefULL * (2 * i + 1);
    for (unsigned i = 0; i < 64; i++) regs.v[i] = 0x9e3779b97f4a7c15ULL * (i + 1);
    regs.x[0] = (uint64_t)(uintptr_t)at;
    nfaults = 0;
    cases[k].run(&regs);
    /* An address is another one in each run: from the page's start. */
    for (unsigned i = 0; i < 16; i++)
        if (regs.x[i] - (uint64_t)(uintptr_t)mem < 3 * page)
            regs.x[i] -= (uint64_t)(uintptr_t)(mem + page);
    if (regs.sp + 0x10000 > 0x20000)             /* moved to the case's own stack */
        regs.sp = 1;
    mprotect(mem, 3 * page, PROT_READ | PROT_WRITE);
    uint64_t h = hash(0xcbf29ce484222325ULL, &regs, sizeof regs.x + sizeof regs.v);
    h = hash(h, mem + page - NEAR, 2 * NEAR);
    h = hash(h, mem + 2 * page - NEAR, 2 * NEAR);
    if (show) {
        printf("  x0 at %ld%s:", off, resume ? ", resumed" : "");
        for (int i = 0; i < nfaults; i++)
            printf(" [insn %ld, address %ld, code %d]", faults[i].insn, faults[i].addr, faults[i].code);
        printf("\n");
        for (unsigned i = 0; i < 16; i++)
            printf("%s x%-2u %016llx", i % 4 ? "" : "   ", i, (unsigned long long)regs.x[i]),
                printf(i % 4 == 3 ? "\n" : " ");
        for (unsigned i = 0; i < 10; i += 2)
            printf("    v%u %016llx:%016llx\n", i / 2, (unsigned long long)regs.v[i + 1],
                   (unsigned long long)regs.v[i]);
        printf("    memory %016llx %016llx\n",
               (unsigned long long)hash(0, mem + page - NEAR, 2 * NEAR),
               (unsigned long long)hash(0, mem + 2 * page - NEAR, 2 * NEAR));
    }
    return h;
}

int main(int argc, char **argv) {
    static char alt[65536];
    stack_t ss = { .ss_sp = alt, .ss_size = sizeof alt };
    sigaltstack(&ss, NULL);
    struct sigaction sa = { .sa_sigaction = on_fault, .sa_flags = SA_SIGINFO | SA_ONSTACK };
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    page = (size_t)sysconf(_SC_PAGESIZE);
    mem = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap"); return 1; }
    for (unsigned k = 0; k < sizeof cases / sizeof *cases; k++) {
        if (argc > 1 && strcmp(argv[1], cases[k].name)) continue;
        uint64_t h = 0;
        printf("%s:", cases[k].name);
        for (resume = 0; resume < 2; resume++) {
            printf(resume ? " |" : "");
            for (int i = 0; i < 24; i++) once(k, (long)(page / 2), 0);
            h = h * 31 + once(k, (long)(page / 2), 0);
            for (int step = 0; step < 8; step++) {
                const long in = (long)step * cases[k].step;
                const long off = cases[k].dir == UP ? (long)page - in : in;
                const uint64_t left = once(k, off, argc > 1);
                h = h * 31 + left;
                printf(nfaults ? " " : " -");
                for (int i = 0; i < nfaults; i++) {
                    printf(i ? "+%ld" : "%ld", faults[i].insn);
                    h = hash(h, &faults[i].addr, sizeof faults[i].addr);
                    h = hash(h, &faults[i].code, sizeof faults[i].code);
                }
                if (once(k, off, 0) != left) printf("?");    /* now that it has faulted there */
            }
        }
        printf("  %016llx\n", (unsigned long long)h);
    }
    return 0;
}
