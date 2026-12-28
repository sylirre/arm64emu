/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Guest memory, as the shared core reaches it.
 *
 * The library's own memory interface: the typed accesses decode.c and the
 * engines make, their hit paths over the CPU's translation caches (inline,
 * here), and the slow paths behind them, which the program that runs the
 * CPU supplies (its CpuOps, cpu.h) for the memory it models -- a stage-1
 * MMU over a physical bus in a full system, a software page table over the
 * host's address space in user mode.
 *
 * The caches are part of the CPU (c->eng, cpu.h), never thread-local
 * storage: every guest load, store and instruction fetch starts here, and
 * where thread-local storage is emulated (Bionic) a thread-local access is a
 * library call. */
#ifndef A64_MEM_H
#define A64_MEM_H

#include <string.h>

#include "cpu.h"

#define GUEST_PAGE_SIZE 4096ULL
#define GUEST_PAGE_MASK (GUEST_PAGE_SIZE - 1)

/* ---- the data-side TLB ------------------------------------------------------
 * A direct-mapped cache of VA page -> host page, probed before the slow path;
 * the CPU's (cpu.h: CpuEngine, DTlbEnt). Its entry layout is an ABI shared
 * with the JIT backends, which emit this probe inline: 32 bytes on every
 * host, so an index becomes a byte offset by a shift.
 *
 * DTLB_R, DTLB_W, DTLB_X: the tag an address must have for the entry to serve
 *      a read, a write, a fetch of it, or 0. One comparison answers for the
 *      page and the permission, and a zeroed entry can never hit: no tag is 0.
 *      A tag is VA page | tagctx (cpu.h). In a full system tagctx is
 *      generation (bits 11:2) | SCTLR_EL1.M (bit 1) | EL0 (bit 0). The EL0
 *      bit is the *effective* access privilege: an LDTR/STTR at EL1
 *      (c->ldst_unpriv, set transiently by decode.c) tags as EL0, so it
 *      misses EL1-filled entries and shares the EL0-view ones, whose cached
 *      permissions are exactly the EL0 check it needs. The JIT's inline probe
 *      takes the low bits from its dispatcher (dtlb_ctxgen) with ldst_unpriv
 *      0: the fast engines never execute LDTR/STTR natively (predecode leaves
 *      them GENERIC), so compiled code only probes at its real EL. The
 *      generation lets the program invalidate every entry in O(1) by moving
 *      it (genbits). In user mode nothing distinguishes one access from
 *      another, and tagctx is all ones.
 * DTLB_ADD: the host address of a byte of the page less its VA, modulo 2^64
 *      (a 32-bit host takes the low word of the sum).
 *
 * The VA is taken as given: a program that ignores a tag byte (TBI) fills
 * entries for the untagged page, so a tagged access always misses here and
 * its slow path decides. */
_Static_assert(sizeof(DTlbEnt) == 32, "DTlbEnt layout is a JIT backend ABI");

static inline u64 dtlb_tag(const CPU *c, u64 va) {
    return (va & ~0xfffULL) | c->eng.tagctx;
}
static inline DTlbEnt *dtlb_ent(const CPU *c, u64 va) {
    return &c->eng.dtlb[(va >> 12) & c->eng.dtlb_mask];
}

/* Whether the program's mappings are another generation's by now than the one
 * the table was filled at (CpuEngine.gen_src), its entries good for nothing.
 *
 * Every access asks before it uses one (dtlb_hit). A load asks again when it
 * has been made (dtlb_moved), since its thread can be taken off its CPU in
 * between, for as long as it takes another to change the mappings and then to
 * store what is loaded: whoever has read that must go on in the code that is
 * mapped by now, and the page of code is looked up again where the table is
 * found to be old, and not otherwise (tests/arm64emu/chroot/c/codereplace.c).
 * So it is made again, the slow way, with nothing of the first one kept. A
 * plain load of the counter will do for that: on a host that reorders loads it
 * leaves what is in the pipeline, as on the CPU itself. A store that late is
 * one made before the change. */
static inline unsigned long dtlb_now(const CPU *c) {
    return __atomic_load_n(c->eng.gen_src, __ATOMIC_ACQUIRE);
}
static inline bool dtlb_moved(const CPU *c) {
    return UNLIKELY(__atomic_load_n(c->eng.gen_src, __ATOMIC_RELAXED) != c->eng.gen);
}

/* The host address of [va, va+size), of 1 to 4096 bytes, if a D-TLB entry maps
 * its page for the kind of access `need` names (DTLB_R, _W, _X) and the
 * current privilege; NULL otherwise -- a miss, an access that crosses a page,
 * or one the entry does not permit; and, for dtlb_hit, a stale table. The
 * crossing needs no test of its own: the entry is the first byte's and the tag
 * asked of it the last byte's, which is another page's then. */
static inline u8 *dtlb_look(const CPU *c, u64 va, unsigned size, unsigned need) {
    const DTlbEnt *d = dtlb_ent(c, va);
    if (UNLIKELY(d->w[need] != dtlb_tag(c, va + size - 1))) return NULL;
    return (u8 *)(uintptr_t)(va + d->w[DTLB_ADD]);
}
static inline u8 *dtlb_hit(const CPU *c, u64 va, unsigned size, unsigned need) {
    if (UNLIKELY(dtlb_now(c) != c->eng.gen)) return NULL;
    return dtlb_look(c, va, size, need);
}

/* ---- the slow paths: the program's ------------------------------------------
 * The program's ops supply them (cpu.h, CpuOps), for the memory it models.
 * Each is the whole access -- page-crossing splits, translation, faults,
 * MMIO, refilling the caches -- and returns false after raising the
 * architectural fault.
 *
 * These are calls through the CPU's table kept out of line (cpu.c), a jump
 * on, so that the accesses below, inlined at hundreds of sites in the
 * decoder, stay plain calls: a call through the table at each of them
 * reshapes the code around it (0.3 to 3% slower in the predecoded tier, when
 * its handlers had the accesses inlined too). Code that is not inlined that
 * way -- the JIT runtime's helpers -- calls through the table itself. */
bool mem_read_slow(CPU *c, u64 va, unsigned size, u64 *out);
bool mem_write_slow(CPU *c, u64 va, unsigned size, u64 val);
bool mem_read128_slow(CPU *c, u64 va, V128 *out);
bool mem_write128_slow(CPU *c, u64 va, const V128 *val);
bool mem_ifetch_slow(CPU *c, u64 va, u32 *insn_out);
/* The host address of [va, va+size) for `acc`, or NULL. Never raises: NULL
 * means the caller must make the access through mem_read/mem_write, which
 * fault where the architecture does. Where guest threads run concurrently a
 * program resolves the page here rather than answering NULL for a mere
 * miss, so that an atomic access is never demoted to a plain one. */
void *mem_host_ptr_slow(CPU *c, u64 va, unsigned size, AccType acc);

/* Invalidate the CPU's translation caches (TLBI and the writes to the
 * registers translation depends on), or one page of them (VA-form TLBI). */
void tlb_flush_all(CPU *c);
void tlb_flush_page(CPU *c, u64 va);

/* ---- the bytes of an access ---------------------------------------------------
 * At a host address, in 1 to 8 bytes or 16. Host and guest are both little-
 * endian, so a copy preserves byte order; the power-of-two sizes copy as one
 * load or store, and the others are the pieces of an access split at a page
 * boundary (1..7).
 *
 * What an access meets is the guest's to see: its page can be gone, a file cut
 * short under a mapping, and that is a bus error at the address the access
 * begins at, of a load into XZR as of any other. The compiler, which knows of
 * no such thing, drops a load nobody reads the value of, and makes accesses to
 * different addresses in the order it likes. So:
 *
 * MEM_MADE(v)  the load that v comes from is made, whatever becomes of v;
 * MEM_THEN()   what is before it is made before what is after it: the halves
 *              of a pair, and those of 8 and 16 bytes on ARM32, where they are
 *              several accesses (on i386 SSE2 makes them one, as elsewhere). */
#define MEM_MADE(v) __asm__ volatile("" : : "r" ((uintptr_t)(v)))
#define MEM_THEN()  __asm__ volatile("" : : : "memory")

static inline u64 mem_ld(const u8 *p, unsigned size) {
    switch (size) {
        case 1: return *p;
        case 2: { u16 v; memcpy(&v, p, 2); return v; }
        case 4: { u32 v; memcpy(&v, p, 4); return v; }
#ifdef __arm__
        case 8: {
            u32 lo, hi;
            memcpy(&lo, p, 4); MEM_MADE(lo); MEM_THEN(); memcpy(&hi, p + 4, 4);
            return lo | (u64)hi << 32;
        }
#else
        case 8: { u64 v; memcpy(&v, p, 8); return v; }
#endif
        default: { u64 v = 0; memcpy(&v, p, size & 7); return v; }
    }
}
static inline void mem_st(u8 *p, unsigned size, u64 v) {
    switch (size) {
        case 1: *p = (u8)v; break;
        case 2: { u16 x = (u16)v; memcpy(p, &x, 2); break; }
        case 4: { u32 x = (u32)v; memcpy(p, &x, 4); break; }
#ifdef __arm__
        case 8: mem_st(p, 4, v); MEM_THEN(); mem_st(p + 4, 4, v >> 32); break;
#else
        case 8: memcpy(p, &v, 8); break;
#endif
        default: memcpy(p, &v, size & 7); break;
    }
}
static inline void mem_ld128(const u8 *p, V128 *v) {
#ifdef __arm__
    v->d[0] = mem_ld(p, 8); MEM_THEN(); v->d[1] = mem_ld(p + 8, 8);
#else
    memcpy(v, p, 16);
#endif
}
static inline void mem_st128(u8 *p, const V128 *v) {
#ifdef __arm__
    mem_st(p, 8, v->d[0]); MEM_THEN(); mem_st(p + 8, 8, v->d[1]);
#else
    memcpy(p, v, 16);
#endif
}

/* ---- typed accesses -----------------------------------------------------------
 * Return false if a fault was raised (the caller abandons the instruction and
 * lets the exception take effect); on success *out holds the data. */
static inline bool mem_read(CPU *c, u64 va, unsigned size, u64 *out) {
    const u8 *p = dtlb_hit(c, va, size, DTLB_R);
    if (LIKELY(p != NULL)) {
        const u64 v = mem_ld(p, size);
        MEM_MADE(v); MEM_THEN();
        if (!dtlb_moved(c)) { *out = v; return true; }
    }
    return mem_read_slow(c, va, size, out);
}
static inline bool mem_write(CPU *c, u64 va, unsigned size, u64 val) {
    u8 *p = dtlb_hit(c, va, size, DTLB_W);
    if (LIKELY(p != NULL)) { mem_st(p, size, val); return true; }
    return mem_write_slow(c, va, size, val);
}
/* SIMD 128-bit accesses: one probe and one 16-byte copy inside a page; the
 * slow path's two halves are observably the same (same bytes, same fault). */
static inline bool mem_read128(CPU *c, u64 va, V128 *out) {
    const u8 *p = dtlb_hit(c, va, 16, DTLB_R);
    if (LIKELY(p != NULL)) {
        V128 v;
        mem_ld128(p, &v);
        MEM_THEN();
        if (!dtlb_moved(c)) { *out = v; return true; }
    }
    return mem_read128_slow(c, va, out);
}
static inline bool mem_write128(CPU *c, u64 va, const V128 *val) {
    u8 *p = dtlb_hit(c, va, 16, DTLB_W);
    if (LIKELY(p != NULL)) { mem_st128(p, val); return true; }
    return mem_write128_slow(c, va, val);
}

/* Host pointer for [va, va+size) if it lies within one page the CPU may
 * access with `acc`; NULL if the caller must go through mem_read/mem_write
 * (see mem_host_ptr_slow). The host-pointer seam of the shared core: the
 * MOPS copies, and host-atomic accesses where guest threads run at once. */
static inline void *mem_host_ptr(CPU *c, u64 va, unsigned size, AccType acc) {
    unsigned need = acc == ACC_WRITE ? DTLB_W : acc == ACC_EXEC ? DTLB_X : DTLB_R;
    u8 *p = dtlb_hit(c, va, size, need);
    if (LIKELY(p != NULL)) return p;
    return mem_host_ptr_slow(c, va, size, acc);
}

/* The second look (dtlb_moved) for a load that is not made again: an atomic,
 * by such an address, or the slow path's. What it has loaded may be new, so the
 * page of code is not to be taken for the one it was. */
static inline void mem_loaded(CPU *c) {
    if (dtlb_moved(c)) c->eng.fetch[0].host = c->eng.fetch[1].host = NULL;
}

/* Instruction fetch. The PC's 4-byte alignment is tested here, not only in
 * the slow path: a branch to a misaligned address inside the page already
 * cached would otherwise never reach it, so the PC-alignment exception never
 * happened -- the misparsed word was decoded instead (SIGILL, or a plausible
 * instruction, where a kernel reports SIGBUS/BUS_ADRALN), and a target in the
 * page's last three bytes read past its host backing. It is free: the cached
 * page base has no bits below 12, and the compared key keeps va's low two
 * (mask ~0xffc), so a misaligned VA misses and the slow path raises the
 * fault. */
static inline bool mem_ifetch(CPU *c, u64 va, u32 *insn_out) {
    const FetchCache *f = &c->eng.fetch[0];        /* the current EL's */
    if (LIKELY(f->host && f->page == (va & ~0xffcULL))) {
        u32 v;
        memcpy(&v, f->host + (va & 0xfffULL), 4);
        *insn_out = v;
        return true;
    }
    return mem_ifetch_slow(c, va, insn_out);
}

#endif /* A64_MEM_H */
