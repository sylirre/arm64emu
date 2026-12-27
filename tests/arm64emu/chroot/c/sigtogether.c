/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Signals that become deliverable together -- unblocked by one sigprocmask,
 * or by a sigsuspend -- are all on their way before the program runs on: a
 * kernel builds the frame of each before it returns to user mode, one upon the
 * other, so none of their handlers is in the middle of anything as another
 * begins. A handler that adds to a variable in several instructions is not
 * safe from a signal that comes at any time, but it is from these.
 *
 * An emulator that delivers one and looks for the next as the handler runs
 * must look before the handler has read the variable. Here it reads it, does
 * things at which an engine may stop to look -- a call, a branch, a loop,
 * arithmetic only the full decoder knows, a page's end -- and then writes. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile sig_atomic_t hits[6];
static volatile double sink = 1.5;
static int (*over_page)(int);          /* the last instructions of a page, and on */

__attribute__((noinline)) static int same(int v) { __asm__ volatile("" : "+r"(v)); return v; }
static void add_fp(int s)     { (void)s; int v = hits[0]; sink = sink * 1.25 + 1; hits[0] = v + 1; }
static void add_call(int s)   { (void)s; int v = hits[1]; hits[1] = same(v) + 1; }
static void add_loop(int s)   { (void)s; int v = hits[2]; for (int i = 0; i < 3; i++) v = same(v); hits[2] = v + 1; }
static void add_sys(int s)    { (void)s; int v = hits[3]; unsigned long x; __asm__ volatile("mrs %0, fpcr" : "=r"(x)); hits[3] = v + 1 + (x == 1); }
static void add_page(int s)   { (void)s; int v = hits[4]; hits[4] = over_page(v) + 1; }
static void add_branch(int s) { (void)s; int v = hits[5]; __asm__ volatile("b 1f\n nop\n1:" : "+r"(v)); hits[5] = v + 1; }
static void (*const handler[6])(int) = { add_fp, add_call, add_loop, add_sys, add_page, add_branch };
static const char *const name[6] = { "fp", "call", "loop", "system register", "page end", "branch" };

int main(void) {
    static const int sigs[] = { SIGUSR1, SIGUSR2, SIGTERM, 0, 1 };   /* and two real-time ones */
    size_t pg = (size_t)sysconf(_SC_PAGESIZE);
    char *m = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned *p = (unsigned *)(void *)(m + pg);
    for (int i = -4; i < 4; i++) p[i] = 0xd503201f;                  /* nop */
    p[4] = 0xd65f03c0;                                               /* ret */
    __builtin___clear_cache((char *)(p - 4), (char *)(p + 5));
    mprotect(m, 2 * pg, PROT_READ | PROT_EXEC);
    over_page = (int (*)(int))(void *)(p - 4);

    for (int n = 2; n <= 5; n++)
        for (int how = 0; how < 2; how++)
            for (int h = 0; h < 6; h++) {
                sigset_t all, none, old;
                struct sigaction sa;
                sigemptyset(&all);
                sigemptyset(&none);
                memset(&sa, 0, sizeof sa);
                sa.sa_handler = handler[h];
                hits[h] = 0;
                for (int i = 0; i < n; i++) {
                    int s = i < 3 ? sigs[i] : SIGRTMIN + sigs[i];
                    sigaction(s, &sa, NULL);
                    sigaddset(&all, s);
                }
                sigprocmask(SIG_BLOCK, &all, &old);
                for (int i = 0; i < n; i++) raise(i < 3 ? sigs[i] : SIGRTMIN + sigs[i]);
                if (how) sigsuspend(&none);
                else sigprocmask(SIG_SETMASK, &old, NULL);
                int got = hits[h];
                sigprocmask(SIG_SETMASK, &old, NULL);
                printf("%d by %s, %s: %d\n", n, how ? "sigsuspend" : "sigprocmask", name[h], got);
            }
    return 0;
}
