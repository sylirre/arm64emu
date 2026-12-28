/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* JIT internals shared between the runtime (jit.c), the host backends and
 * the program's part of the runtime (its JitCoherence, jit.h). One
 * backend compiles per host (self-selected by #ifdef in backend_*.c); jit.c
 * provides inert stubs on hosts without one, so the runtime links -- and
 * stays ILP32-clean -- everywhere. */
#ifndef A64_JIT_PRIV_H
#define A64_JIT_PRIV_H

#include <stddef.h>
#include "cpu.h"
#include "mem.h"     /* the CPU's translation caches: the probe ABI */
#include "jit.h"

/* Basic-block budget: capped length (JIT_MAX_BLOCK_INSNS, jit.h), and a
 * translation never crosses a 4 KB guest page boundary: a block is of one
 * page, which is what it is looked up and found for invalidation by.
 * JIT_INSN_MAX_BYTES is
 * the worst-case emitted host bytes per guest instruction across backends;
 * translate() reserves the full budget up front so emission cannot overrun.
 * An ILP32 backend legalizes every 64-bit guest op into 32-bit register pairs
 * and its inline memory probe compares a 64-bit tag in two halves, so the same
 * guest instruction emits several times the code — DC ZVA (an address mask plus
 * DCZVA_STORES stores, each with a helper bail arm) is the outlier that sets
 * the bound. Reserving too little does not truncate a block: emission latches
 * overflow and translate() retries with half the instructions, and a single
 * instruction that cannot fit disables the JIT outright. */
#if A64_HOST_ILP32
#define JIT_INSN_MAX_BYTES  384   /* measured: ~84 B/insn average, worst block
                                   * ~232, and a retry costs a re-translation */
#else
#define JIT_INSN_MAX_BYTES  64
#endif
#define JIT_BLOCK_MAX_BYTES (JIT_MAX_BLOCK_INSNS * JIT_INSN_MAX_BYTES + 256)

/* Largest code cache a host's direct branch can span, in MiB: the
 * exit stubs and the chain patches are plain branches from anywhere in the cache
 * to anywhere else. x86 rel32 covers any size; AArch64's B imm26 reaches
 * +-128 MiB; ARM32's imm24 only +-32 MiB. */
#if defined(__arm__)
#define JIT_CACHE_MAX_MB 32
#else
#define JIT_CACHE_MAX_MB 128
#endif

#define JIT_HASH_BITS 14                      /* block table buckets */
#define JIT_HASH_SIZE (1u << JIT_HASH_BITS)
#define JIT_PAGE_BITS 12                      /* page->blocks index buckets */
#define JIT_PAGE_TBL  (1u << JIT_PAGE_BITS)
#define JIT_MAX_BLOCKS 65536                  /* arena cap; full -> flush */
#define JIT_MAX_FIXUPS (2 * JIT_MAX_BLOCKS)   /* bus-fault fixups; full -> stop
                                               * recording (those faults stay
                                               * fatal, nothing else changes) */

/* One inline memory access: the host code range of its fast path, and the
 * entry of the slow path the D-TLB probe would have branched to, both as
 * offsets from cache_rx. A host SIGBUS inside the fast range (a file truncated
 * from outside the address space, mem.c) is repaired by resuming at `slow`:
 * that path spills the block's cached guest registers and re-runs the access
 * through the helper, which is the only way out of generated code that does
 * not lose registers living nowhere else. Appended in increasing `fast` order
 * because blocks are bump-allocated, so a lookup is a binary search. */
typedef struct { u32 fast, slow; } JFixup;

/* Exit identifiers returned by a block run: (block index << 1) | slot for a
 * chainable exit that just went back to the dispatcher, EXIT_NONE otherwise.
 * jit_run patches the exit site to jump straight to the successor block. */
#define JIT_EXIT_NONE 0xffffffffu

typedef struct JBlock {
    u64 pc;                     /* guest entry address */
    u64 tag;                    /* pc << 3 | ctx (jit.c, jit_ctx): the lookup
                                 * key, with host_page -- a block is valid
                                 * only for the context it was built in */
    const u8 *host_page;        /* host pointer of the code page at translate
                                 * time; dispatch re-resolves pc's page and
                                 * requires a match, so a VA that names other
                                 * memory now (a TTBR switch, a remap) misses */
    u64 page;                   /* the page key invalidation goes by: the
                                 * physical page in a full system, the virtual
                                 * one in user mode (resolve_code_page) */
    u32 ninsns;                 /* guest instructions covered */
    u32 in_head;                /* incoming chained-edge list (edge pool), ~0 end */
    const u8 *code;             /* entry point in the RX view */
    struct JBlock *hash_next;   /* tag-hash chain */
    struct JBlock *page_next;   /* per-page chain (invalidation) */
    u64 exit_pc[2];             /* chainable successor pcs (~0 = none) */
    u32 exit_off[2];            /* patch-site offset from code, in bytes */
    u32 stub_word0[2];          /* original first word at the patch site
                                 * (unpatch restores it; arm64 backend) */
    u8  patched[2];
} JBlock;

/* Incoming chain edges (for unpatching when a block is invalidated). */
typedef struct JEdge {
    u32 from;                   /* block index */
    u8  slot;
    u32 next;                   /* ~0 end */
} JEdge;

/* One CPU's JIT state (c->eng.jit), allocated by its first jit_run and only
 * ever touched by the host thread running the CPU -- save `interrupt`, which
 * any thread or a signal handler may raise. Generated code pins a host
 * register on this struct (x86-64: r15, arm64: x27) and addresses the fields
 * BEFORE jcache at fixed small offsets (arm64 LDR imm12 reach); keep new
 * generated-code-visible fields in that leading group, 8-aligned. */
typedef struct JitEnv {
    CPU *c;                     /* pinned second register loads this (offset 0) */
    /* Block-entry safepoint flag: generated code leaves at the next block
     * entry while it is set, and the dispatcher asks the program to resync
     * (JitCoherence.resync) before it runs another block. Raised by the
     * program: a caught signal, another thread's mapping change. */
    volatile u32 interrupt;
    u32 active;
    void *helper_exec1;         /* u32 (*)(CPU*, u64 pc, u32 insn) */
    void *helper_exec1_ic;      /* same, for IC IVAU (invalidates after) */
    void *dtlb;                 /* the CPU's D-TLB (c->eng.dtlb); the inline
                                 * probe takes the entry layout from mem.h and
                                 * the index mask, at emit time, from c->eng */
    u64 dtlb_ctxgen;            /* low 12 bits of the current dtlb_tag():
                                 * c->eng.genbits | MMU<<1 | EL0, computed
                                 * from the live state rather than taken from
                                 * c->eng.tagctx, so that a missed tagctx
                                 * refresh shows as the engines disagreeing.
                                 * Inline probes OR this into the VA page for
                                 * the tag compare; refreshed by the
                                 * dispatcher every iteration (gen/EL/MMU can
                                 * only change via block-exiting paths) */
    void *helper_ld;            /* u32 (*)(CPU*, u64 va, u64 pc, u32 desc) */
    void *helper_st;            /* u32 (*)(CPU*, u64 va, u64 val, u64 pc, u32) */
    void *helper_ldv;           /* u32 (*)(CPU*, u64 va, u64 pc, u32 desc) */
    void *helper_stv;           /* u32 (*)(CPU*, u64 va, u64 pc, u32 desc) */
    void *helper_spchk;         /* u32 (*)(CPU*, u64 pc): SP-align fault or 0;
                                 * emitted only where the check can apply
                                 * (cpu_sp_chk_possible) */
    u64 tmp_spill[4];           /* spill homes for IR temps 0-2 (generated
                                 * code); slot 3 saves a fused memory run's
                                 * base VA across its bail-path helper calls.
                                 * NOTE: the backends index this by
                                 * (vreg - VREG_TMP0), and VREG_ZERO is
                                 * VREG_TMP0+3 — so a spill of VREG_ZERO
                                 * would land on the fused-run VA. It never
                                 * happens because VREG_ZERO is never marked
                                 * dirty; keep it that way. */
    u64 vconst[2];              /* 128-bit constant staging slot: generated
                                 * code stores a translate-time constant here
                                 * and movdqu-loads it (x86 pshufb LUTs and
                                 * byte-shift masks; no RIP-relative pools) */
    u32 slowmem;                /* <prefix>JIT_SLOWMEM: every mem op takes
                                 * the helper path (fast-path codegen bisection) */
    /* Sticky union of the FP modes (FPMODE_*) this CPU's guest has asked
     * for; what it costs the inline FP surface is ir.h's vop_fpcr_blocked.
     * Sticky rather than tracking the live bits because clearing them back
     * would have to discard the cache again, and a guest that toggles the
     * mode would then flush on every toggle; one that sets flush-to-zero at
     * startup and leaves it -- which is what -ffast-math startup code does --
     * pays a single flush. */
    u8 fpmode_seen;
    /* What the backends emit only for a full system's blocks (IRBlock.sys):
     * the block ctx jcache probes OR into pc<<3 (jit_ctx: EL0 | MMU<<1 |
     * spx<<2 | fp_trapped<<4), and the block-entry icount deadline. A
     * user-mode block's jcache key is its pc, and it has no deadline --
     * signals reach it through `interrupt`. */
    u64 ctx;
    u64 icount_deadline;

    /* Indirect-branch target cache, probed inline by generated code for
     * BR/BLR/RET: key -> block entry, the key the backends emit (IRBlock.sys
     * picks it: a full system's (pc << 3) | ctx, the pc in user mode).
     * Filled by the dispatcher after a verified lookup; an entry goes with
     * its block (jit_unlink_block), every entry with a flush or with the
     * CPU's code epoch (CpuEngine.code_epoch), so a hit can never outlive
     * the translation it was verified under. An empty entry holds the
     * all-ones tag, which no full-system key can equal, and the miss entry
     * (jc_miss_rx) as its code, so a user-mode key that does equal it -- a
     * branch to the all-ones address -- just goes back to the dispatcher. */
#define JIT_JC_BITS 12
#define JIT_JC_SIZE (1u << JIT_JC_BITS)
    /* 16 bytes on every host, for the same reason as DTlbEnt: the inline
     * probe scales the index by a shift. */
    struct JCEnt { u64 tag; const u8 *code; A64_HOST_PTRPAD } jcache[JIT_JC_SIZE];

    const u8 *epilogue_rx;      /* generated blocks jump here to exit */
    const u8 *jc_miss_rx;       /* returns JIT_EXIT_NONE through the epilogue */
    u32 (*enter)(struct JitEnv *env, const u8 *code_rx);   /* returns exit id */

    /* Code cache. rw == rx unless the W^X fallback dual-mapped a memfd. */
    u8 *cache_rw, *cache_rx;
    u8 *ptr, *end;              /* bump cursor / limit, in the RW view */
    u8 *blocks_start_rw;        /* flush resets ptr here (thunks precede it) */
    size_t cache_size;

    JBlock **hash;              /* [JIT_HASH_SIZE] */
    JBlock **pages;             /* [JIT_PAGE_TBL], chained via page_next */
    JBlock *arena;
    u32 nblocks;
    JEdge *edges;               /* incoming-chain edge pool */
    u32 nedges;
    JFixup *fixups;             /* inline-memory-access fault fixups, where
                                 * guest memory can fault on the host (user
                                 * mode); NULL otherwise */
    u32 nfixups;
    u32 flush_count;            /* invalidates jit_run's chaining pointers */
    u32 jc_epoch;               /* c->eng.code_epoch the jcache was purged at */
    /* The EL1 configuration EL0 blocks were judged under (jit_el0cfg): what
     * SCTLR_EL1 and CNTKCTL_EL1 open to EL0. Blocks translated under another
     * inline what EL0 may no longer execute, or trap what it now may. */
    u64 el0cfg;
    /* Dirty-index list so a purge clears only the jcache entries actually
     * filled since the last one (a TLBI-heavy phase purges constantly but
     * fills few entries in between; a full 64 KB pass per TLBI costs as much
     * as the IC IVAU flush storm the jcache replaced). Saturation (> MAX
     * fills) falls back to the full pass. */
#define JIT_JC_DIRTY_MAX 1024
    u16 jc_dirty[JIT_JC_DIRTY_MAX];
    u32 jc_ndirty;
    unsigned long mode_gen;     /* the program's own coherence state
                                 * (JitCoherence.attach/resync) */
    struct IRBlock *ir;         /* the translator's scratch block (~17 KB) */

    /* <prefix>JIT_STATS and JIT_DUMP, jit.c: this CPU's share */
    struct JStat *jstat;        /* helper-call histogram, merged at release */
    u64 jstat_lost;
    u64 ntrans, ndisp;          /* translations, dispatcher round trips */
    int jdump_code_fd, jdump_map_fd;

    /* Self-modifying-code thrash guard: a direct-mapped count of how often
     * translated code on a page was rewritten, each time within WINDOW guest
     * instructions of the last (`at`, the CPU's icount). A page rewritten in a
     * tight loop (each rewrite = drop + retranslate) is run purely interpreted
     * instead, until it has been left alone for as long, so retranslation
     * storms can't dominate. */
#define JIT_THRASH_SLOTS 64
#define JIT_THRASH_LIMIT 32
#define JIT_THRASH_WINDOW (4u << 20)
    struct JThrash { u64 page, at; u32 count; } thrash[JIT_THRASH_SLOTS];
} JitEnv;

/* The AArch64 backend reaches these structs from generated code with
 * immediate-offset forms whose ranges are not checked at emission time:
 * enc_ldr/enc_str build an LDR/STR imm12 scaled by the access size, and the
 * jcache probe folds offsetof(JitEnv, jcache) into an ADD imm12 that it
 * masks to 12 bits — a struct that outgrew the range would not fail to
 * compile, it would silently address the wrong field. Bound them here so
 * adding a member ahead of jcache, or widening CPU, is a build error on
 * every host rather than a miscompile on one. */
_Static_assert(offsetof(JitEnv, jcache) < 4096,
               "JitEnv fields before jcache must stay in ADD/LDR imm12 reach");
_Static_assert(sizeof(struct JCEnt) == 16,
               "the jump cache is indexed by generated code with a shift");
_Static_assert(offsetof(CPU, v) + 16 * 32 <= 65520 &&
               offsetof(CPU, icount) <= 32760,
               "CPU fields generated code touches must stay in imm12 reach");

/* Emission cursor. rw is where bytes are written, rx the address the same
 * bytes will execute at; they advance in lockstep (branch displacements are
 * computed against rx). Overflow is latched, never trapped. */
typedef struct Emit {
    u8 *rw;
    const u8 *rx;
    u8 *rw_end;
    int overflow;
} Emit;

/* ---- backend surface (backend_x86_64.c / backend_a64.c /
 *      backend_x86_32.c / backend_arm32.c) ---- */

struct IRBlock;

int  be_available(void);
/* Emit the enter/exit thunks once per cache; sets env->enter, epilogue_rx
 * and jc_miss_rx. */
void be_emit_thunks(Emit *e, JitEnv *env);
/* Emit a whole block (entry safepoint, body, exit stubs). Fills b->exit_*.
 * Returns 0, or -1 on emission-buffer overflow (caller retries smaller). */
int  be_emit_block(Emit *e, JitEnv *env, JBlock *b, const struct IRBlock *ir);
/* Rewrite chainable exit `slot` of b to jump straight to target_rx, and the
 * inverse (restore the dispatcher stub). Same-thread only. */
void be_patch_chain(JitEnv *env, JBlock *b, int slot, const u8 *target_rx);
void be_unpatch_chain(JitEnv *env, JBlock *b, int slot);
/* Can this host inline the given IRO_VOP class for this insn word?
 * (Per-host fidelity/capability table; 0 = keep the exec_fpsimd helper.) */
int  be_vop_ok(unsigned vclass, u32 insn);
/* Make [rx, rx+len) (written via rw) visible to instruction fetch. */
void be_flush_icache(const u8 *rx, const u8 *rw, size_t len);
/* Record one inline memory access for bus-fault recovery (see JFixup). */
void be_fixup_add(JitEnv *env, u32 fast_off, u32 slow_off);

/* ---- helpers called from generated code (jit.c) ---- */

/* exec_fpsimd.c: mirror the guest's FZ/FZ16 into the host's own FPCR where
 * the host has them, so generated code flushes to zero as the guest asked.
 * A no-op on every other host. See the block comment there. */
void fpcr_host_sync(CPU *c);

u32 jit_exec1(CPU *c, u64 pc, u32 insn);
u32 jit_exec1_ic(CPU *c, u64 pc, u32 insn);

/* Memory slow paths. desc packs the access shape (see jit.c). Each sets
 * cur_insn_pc = pc for a precise fault and returns 1 if the access faulted
 * (block must exit), 0 on success (result already committed to CPU state). */
u32 jit_ld(CPU *c, u64 va, u64 pc, u32 desc);
u32 jit_st(CPU *c, u64 va, u64 val, u64 pc, u32 desc);
u32 jit_ldv(CPU *c, u64 va, u64 pc, u32 desc);   /* into c->v[rt] */
u32 jit_stv(CPU *c, u64 va, u64 pc, u32 desc);   /* from c->v[rt] */
u32 jit_sp_check(CPU *c, u64 pc);                /* SP-align fault (1) or proceed (0) */

/* Memory-access descriptor bit layout (shared by frontend, backends, jit.c). */
#define MDESC_RT(d)    ((d) & 31)
#define MDESC_SZLOG(d) (((d) >> 5) & 3)          /* 0=1B,1=2B,2=4B,3=8B */
#define MDESC_SIGN(d)  (((d) >> 7) & 1)          /* sign-extend (loads) */
#define MDESC_IS64(d)  (((d) >> 8) & 1)          /* result width */
#define MDESC_VSZL(d)  (((d) >> 9) & 7)          /* vector byte-log: 0..4 = 1..16B */
#define MDESC_TMP(d)   (((d) >> 12) & 1)         /* loads: RT field is an IR temp
                                                  * index; commit to tmp_spill[RT]
                                                  * (LDP's all-or-nothing halves) */
#define MDESC_MAKE(rt, szlog, sign, is64) \
    ((u32)((rt) | ((szlog) << 5) | ((sign) << 7) | ((is64) << 8)))
#define MDESC_MAKEV(rt, vszlog) ((u32)((rt) | ((vszlog) << 9)))
#define MDESC_TMPBIT   (1u << 12)

#endif /* A64_JIT_PRIV_H */
