/* A program whose signals go to an alternate stack, and what it starts
 * (tests/arm64emu/chroot/native/m8_context.sh).
 *
 * The native tier serves a call in the handler of the signal it is trapped by,
 * and the kernel puts that signal's frame where the program has its signals
 * put. So a vfork's parent sleeps, and an execve is carried out, with the frame
 * they are to go on by in memory of the program's -- which a vfork child's
 * writes are brought to, and an exec gives back. Whose memory it is was told by
 * the address, and one with a tag in its top byte, as every one from Bionic's
 * malloc has, was nobody's: gdb died at its start, and clang could start no
 * linker. On the thread's own stack it was not asked at all, and a page with
 * the frame in it was the monitor's as a whole, so that what a vfork child
 * wrote beside it was lost.
 *
 * So: a signal stack in each kind of place, with a word of the program's on
 * either side of it, and from there each way to start something. Every case
 * runs in a process of its own. On a kernel all go well.
 *
 *   altstack           every case; prints those that went wrong, and a count
 *   altstack vfork     those with a vfork only
 *   altstack ran       (internal) the program that is started
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define SIZE 32768UL
#define RAN  7
#define WENT 5
#define TAG  (0xb4UL << 56)

extern char **environ;
static char *self;

/* A word below the stack and one above it, in the pages it begins and ends in. */
struct place {
    volatile unsigned long *below, *above;
    char *stack;
};

/* fn(arg) with sp at `top`. */
int on_stack(int (*fn)(void *), void *arg, char *top);
__asm__(".text\n"
        ".balign 4\n"
        "on_stack:\n"
        "	stp	x29, x30, [sp, #-32]!\n"
        "	str	x19, [sp, #16]\n"
        "	mov	x29, sp\n"
        "	mov	x19, sp\n"
        "	mov	x9, x0\n"
        "	mov	x0, x1\n"
        "	mov	sp, x2\n"
        "	blr	x9\n"
        "	mov	sp, x19\n"
        "	ldr	x19, [sp, #16]\n"
        "	ldp	x29, x30, [sp], #32\n"
        "	ret\n");

static void run_self(void) {
    char *av[] = {self, "ran", 0};
    execve(self, av, environ);
}

enum { EXITS, FAILS, EXECS };

/* A vfork whose child ends the way `how` says, after it has written to this
 * frame and on either side of the signal stack. What is wrong afterwards, a bit
 * each. */
__attribute__((noinline)) static int vforks(const struct place *p, int how,
                                            int beside) {
    volatile int mark = 1, err = 0;
    *p->below = *p->above = 1;
    pid_t pid = vfork();
    if (pid == 0) {
        mark = 2;
        *p->below = 3;
        *p->above = 4;
        if (how == FAILS) {
            char *av[] = {"x", 0};
            execve("/no/such/program", av, environ);
            err = errno;
        } else if (how == EXECS) {
            run_self();
        }
        _exit(WENT);
    }
    int st = 0, bad = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid)
        return 1;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != (how == EXECS ? RAN : WENT))
        bad |= 2;
    if (mark != 2)
        bad |= 4;
    if (beside && (*p->below != 3 || *p->above != 4))
        bad |= 8;
    if (err != (how == FAILS ? ENOENT : 0))
        bad |= 16;
    return bad;
}

static int vfork_exit(const struct place *p) { return vforks(p, EXITS, 1); }
static int vfork_fail(const struct place *p) { return vforks(p, FAILS, 1); }
static int vfork_exec(const struct place *p) { return vforks(p, EXECS, 1); }

/* With a second thread about, whose memory the child's may not be put over: the
 * frames of this one are all that is asked for. */
static void *idle(void *a) {
    for (;;)
        pause();
    return a;
}
static int vfork_threads(const struct place *p) {
    pthread_t t;
    char here;
    if (pthread_create(&t, 0, idle, 0))
        return 32;
    int mine = (unsigned long)p->stack - (unsigned long)&here < 2 * SIZE;
    return vforks(p, FAILS, mine) | vforks(p, EXECS, mine);
}

/* On a stack from malloc, as a coroutine has: sp is then such an address. */
static int vforks_there(void *p) { return vforks(p, FAILS, 1); }
static int vfork_coroutine(const struct place *p) {
    char *m = malloc(4 * SIZE);
    return m ? on_stack(vforks_there, (void *)p,
                        (char *)((unsigned long)(m + 4 * SIZE) & ~15UL))
             : 32;
}

/* In a handler that runs on the signal stack. */
static const struct place *h_place;
static volatile int h_bad = 64;
static void handler(int sig) {
    char here;
    (void)sig;
    unsigned long at = ((unsigned long)&here & ~0UL >> 8) -
                       ((unsigned long)h_place->stack & ~0UL >> 8);
    h_bad = at < SIZE ? vforks(h_place, FAILS, 1) | vforks(h_place, EXECS, 1) : 64;
}
static int vfork_handler(const struct place *p) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handler;
    sa.sa_flags = SA_ONSTACK;
    h_place = p;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    return h_bad;
}

/* With memory in every gap there is for it, a page a time: what the child writes
 * to each is there, wherever it is. The kernel leaves some between the segments
 * of a program it maps, the tier's too. */
static int vfork_gaps(const struct place *p) {
    enum { MAX = 200 };
    static volatile unsigned long *at[MAX];
    unsigned long pg = (unsigned long)getpagesize();
    int n = (int)(MAX * 4096 / pg);
    for (int i = 0; i < n; i++) {
        at[i] = mmap(0, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                     -1, 0);
        if (at[i] == MAP_FAILED)
            return 32;
        *at[i] = 1;
    }
    pid_t pid = vfork();
    if (pid == 0) {
        for (int i = 0; i < n; i++)
            *at[i] = 2;
        _exit(WENT);
    }
    int st = 0;
    int bad = pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
              WEXITSTATUS(st) != WENT;
    for (int i = 0; i < n; i++)
        if (*at[i] != 2)
            bad |= 8;
    return bad | vforks(p, EXITS, 1);
}

static int exec_fork(const struct place *p) {
    (void)p;
    int st = 0;
    pid_t pid = fork();
    if (pid == 0) {
        run_self();
        _exit(WENT);
    }
    return pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
           WEXITSTATUS(st) != RAN;
}

static int exec_self(const struct place *p) {
    (void)p;
    run_self();
    return 1;
}

/* ...and with a matrix of SME's in use, where there is one so wide that the
 * signal frame has it behind its fixed part. */
static int exec_matrix(const struct place *p) {
    (void)p;
    if ((getauxval(26 /* AT_HWCAP2 */) & (1UL << 23)) /* SME */ &&
        prctl(63 /* PR_SME_SET_VL */, 64, 0, 0, 0) >= 0)
        __asm__ volatile(".inst 0xd503457f" /* smstart za */);
    run_self();
    return 1;
}

static const struct {
    const char *name;
    int (*fn)(const struct place *);
    int want;
} ways[] = {
    {"vfork, exit", vfork_exit, 0},
    {"vfork, failed exec", vfork_fail, 0},
    {"vfork, exec", vfork_exec, 0},
    {"vfork beside a thread", vfork_threads, 0},
    {"vfork on a stack from malloc", vfork_coroutine, 0},
    {"vfork in a handler", vfork_handler, 0},
    {"vfork with memory in every gap", vfork_gaps, 0},
    {"fork, exec", exec_fork, 0},
    {"exec", exec_self, RAN},
    {"exec with a matrix", exec_matrix, RAN},
};
#define WAYS (int)(sizeof ways / sizeof *ways)

static const char *const places[] = {"none", "mapped", "tagged", "malloc", "stack"};
#define PLACES (int)(sizeof places / sizeof *places)

/* One case, in a process of its own: the signal stack at `where`. */
__attribute__((noinline)) static int one(const char *where, int w) {
    char here[SIZE + 256];
    static unsigned long words[2];
    struct place p = {&words[0], &words[1], 0};
    char *m = 0;
    if (!strcmp(where, "stack"))
        m = here;
    if (!strcmp(where, "malloc"))
        m = malloc(sizeof here);
    if (!strcmp(where, "mapped") || !strcmp(where, "tagged"))
        m = mmap(0, sizeof here, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED || (!m && strcmp(where, "none")))
        return 100;
    /* A kernel before 5.4 has no use for a tag, and refuses the call. */
    if (!strcmp(where, "tagged") &&
        prctl(55 /* PR_SET_TAGGED_ADDR_CTRL */, 1, 0, 0, 0) == 0)
        m = (char *)((unsigned long)m | TAG);
    stack_t ss;
    memset(&ss, 0, sizeof ss);
    ss.ss_flags = SS_DISABLE;
    if (m) {
        m = (char *)(((unsigned long)m + 15) & ~15UL);
        p.below = (unsigned long *)m;
        p.stack = m + 64;
        p.above = (unsigned long *)(p.stack + SIZE);
        ss.ss_sp = p.stack;
        ss.ss_size = SIZE;
        ss.ss_flags = 0;
    }
    if (sigaltstack(&ss, 0))
        return 101;
    return ways[w].fn(&p);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "ran"))
        return RAN;
    self = argv[0];
    int cases = 0, wrong = 0;
    for (int i = 0; i < PLACES; i++)
        for (int w = 0; w < WAYS; w++) {
            if (argc > 1 && strncmp(ways[w].name, argv[1], strlen(argv[1])))
                continue;
            if (!strcmp(places[i], "none") && ways[w].fn == vfork_handler)
                continue;
            fflush(stdout);
            int st = 0;
            pid_t pid = fork();
            if (pid == 0)
                _exit(one(places[i], w));
            if (pid < 0 || waitpid(pid, &st, 0) != pid)
                return 2;
            cases++;
            if (WIFEXITED(st) && WEXITSTATUS(st) == ways[w].want)
                continue;
            wrong++;
            printf("%s: %s: %s %d\n", places[i], ways[w].name,
                   WIFEXITED(st) ? "exited" : "signaled",
                   WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
        }
    printf("altstack: %d cases, %d wrong\n", cases, wrong);
    return wrong != 0;
}
