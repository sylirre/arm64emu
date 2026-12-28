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
 * JIT_INSN_MAX_BYTES, for each instruction of the longest block, is the room
 * translate() makes sure of before it emits one. A guest instruction takes some
 * 45 bytes on a 64-bit host and some 65 on an ILP32 one, whose backends
 * legalize every 64-bit op into 32-bit register pairs and compare a D-TLB tag
 * in two halves; what is out of an access's way comes on top. Too little room
 * does not truncate a block: emission latches overflow and translate() retries
 * with half the instructions, and a single instruction that cannot fit disables
 * the JIT outright. */
#if A64_HOST_ILP32
#define JIT_INSN_MAX_BYTES  384   /* plenty: a retry costs a re-translation */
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

/* The tables are as large as the code cache can need: room for a block for
 * every so many bytes of it, about the average (JitEnv.max_blocks), and for
 * each block two edges, three sites and three accesses, of which it has 2.3.
 * One that is full empties the cache, as a full cache does. A block that is
 * dropped leaves its room behind until then. The last two start small and grow
 * to that size as they fill: 11 MB for each thread, of the address space, were
 * a fifth of what a 32-bit host's threads had to have. */
#if A64_HOST_ILP32
#define JIT_BLOCK_AVG_BYTES 512
#else
#define JIT_BLOCK_AVG_BYTES 256
#endif
#define JIT_BLOCK_AVG_SITES 3
#define JIT_SITES_START 8192
#define JIT_PAGE_BITS 12                      /* page->blocks index buckets */
#define JIT_PAGE_TBL  (1u << JIT_PAGE_BITS)

/* Exit identifiers returned by a block run. (block index << 1) | slot: a
 * chainable exit, which the dispatcher patches to jump straight to the
 * successor block; that block's pc (JBlock.exit_pc) is the guest's, and the
 * dispatcher stores it, not the exit. JIT_EXIT_ENTRY | block index: the
 * safepoint at the block's entry, the guest's pc being the block's. NONE: any
 * other way out, c->pc written by whatever went that way. */
#define JIT_EXIT_NONE  0xffffffffu
#define JIT_EXIT_ENTRY 0x80000000u

/* ---- sites: where generated code calls the runtime out of its way --------
 *
 * What an instruction translated for its common case does in any other -- a
 * D-TLB miss, a fault, a device, a misaligned SP, a NaN -- is the runtime's
 * to do, in C. Where the instruction is, there is only the test and a branch;
 * the branch goes behind the block's last op, where all there is for it is the
 * site's number and the way to a stub that all blocks share. What there is to
 * do, and where the guest's registers are at that point, is in a table, one
 * JSite for each such place, so that no code is spent on it: written out where
 * they belong, these paths were more than half of all generated code, and it
 * is the host's instruction cache that they filled.
 *
 * The stubs (be_emit_thunks):
 *
 * miss  an inline access found another tag in its D-TLB entry. jit_refill
 *       looks the page up, and the stub returns to the access with the
 *       translation: only what a C call may change is saved and restored, and
 *       no guest state is written. This is what every D-TLB miss costs. Where
 *       it is more than a miss, on to
 * site  every register the backend keeps guest values in is laid out in a
 *       JRegs and jit_site called, which writes those whose homes in the CPU
 *       are stale, has the interpreter's own functions do what the site
 *       does, reads the registers back, and says where to go on: behind the
 *       site's common case, or out of the block.
 *
 * A host SIGBUS inside an inline access (a file truncated from outside the
 * address space, mem.c) goes the second way too, and it is the only way out of
 * generated code that does not lose the registers which live nowhere else:
 * jit_fault_fixup notes the site in bus_site and has the handler resume at
 * bus_rx, where the stub picks it up. A site's `fast` grows with its index,
 * blocks being bump-allocated, so finding it is a binary search. */
enum {
    JS_MEM,                     /* `n` loads or stores, in program order */
    JS_INSN,                    /* the whole instruction, by jit_exec1 */
    JS_SPCHK,                   /* jit_sp_check: fault, or go on */
    JS_CALL,                    /* IRO_CALL1 (jit_call1): no registers in it */
};
/* What a backend keeps guest registers in, in the order of its pools. */
#if defined(__x86_64__)
#define JIT_GPOOL 8
#define JIT_VPOOL 11
#elif defined(__aarch64__)
#define JIT_GPOOL 15
#define JIT_VPOOL 12
#elif defined(__i386__)
#define JIT_GPOOL 4
#else
#define JIT_GPOOL 5
#endif
/* JSite.g and .v: the guest register (VREG_*, or a V register) in each
 * register of the pool; a 32-bit host's hold halves of them, JS_HALF. */
#define JS_NONE  0x7fu
#define JS_DIRTY 0x80u          /* | what it is: its home is stale */
#define JS_HALF(v, hi) ((v) << 1 | (hi))
typedef struct JSite {
    u64 pc;                     /* the guest instruction, a run's first */
    u32 fast, done;             /* the common case, [fast, done), as offsets from
                                 * cache_rx; done is where to go on */
    u32 arg;                    /* JS_MEM: its first access, accs[arg];
                                 * otherwise the instruction word */
    u8  kind;                   /* JS_* */
    u8  n;                      /* JS_MEM: how many accesses */
    u8  icnt;                   /* what leaving here adds to icount (IROp.icnt) */
    u8  ends;                   /* JS_INSN, JS_CALL: the block ends here,
                                 * whatever the instruction did */
    u8  g[JIT_GPOOL];
#ifdef JIT_VPOOL
    u8  v[JIT_VPOOL];
#endif
#if A64_HOST_ILP32
    u32 zero[3];                /* a bit for each JS_HALF that is in no register,
                                 * known to be zero, and its home stale */
#endif
} JSite;
/* One access of a JS_MEM site: IRO_LD, ST, LDV or STV at x[a] + imm. */
typedef struct JAcc {
    u64 imm;
    u16 desc;                   /* MDESC_*, IROp.aux */
    u16 dpc;                    /* its instruction, counted from the site's */
    u8  op, a, b, icnt;         /* as in the IROp */
} JAcc;
/* The registers as the site stub lays them out. */
typedef struct JRegs {
    uintptr_t g[JIT_GPOOL];
#ifdef JIT_VPOOL
    V128 v[JIT_VPOOL] __attribute__((aligned(16)));
#endif
} JRegs;
/* While a block is being emitted: one branch out of its way, to be given what
 * it goes to behind the last op. */
typedef struct JOut {
    u8 *br;                     /* the branch, in the RW view */
    const u8 *stub;             /* where that goes: site_rx, or one of miss_rx,
                                 * after which it is back to the site's fast */
    u32 site;
#if defined(__arm__)
    u8 va[2];                   /* a miss: the registers the address is in */
#endif
} JOut;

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
                                 * (unpatch restores it; the ARM backends) */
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
    void *dtlb;                 /* the CPU's D-TLB (c->eng.dtlb); the inline
                                 * probe takes the entry layout from mem.h and
                                 * the index mask, at emit time, from c->eng */
    u64 dtlb_ctxgen;            /* a full system's: the low 12 bits of the
                                 * current dtlb_tag(), c->eng.genbits |
                                 * MMU<<1 | EL0, computed from the live state
                                 * rather than taken from c->eng.tagctx, so
                                 * that a missed tagctx refresh shows as the
                                 * engines disagreeing. Inline probes OR this
                                 * into the VA page for the tag compare;
                                 * refreshed by the dispatcher every iteration
                                 * (gen/EL/MMU can only change via
                                 * block-exiting paths). In user mode the bits
                                 * are all ones, for good, and the probes have
                                 * them as an immediate */
    u64 tmp_spill[4];           /* the homes of the IR temps, by (vreg -
                                 * VREG_TMP0). Slot 3 is then VREG_ZERO's: it
                                 * holds 0, and nothing writes it, a backend
                                 * never marking VREG_ZERO dirty */
    u64 vconst[2];              /* 128-bit constant staging slot: generated
                                 * code stores a translate-time constant here
                                 * and movdqu-loads it (x86 pshufb LUTs and
                                 * byte-shift masks; no RIP-relative pools) */
    u32 bus_site;               /* the site of the inline access a host bus
                                 * fault was taken in (jit_fault_fixup) */
    u32 slowmem;                /* <prefix>JIT_SLOWMEM: every mem op takes
                                 * the site stub (fast-path codegen bisection) */
    void *helper_refill;        /* jit_refill, jit_site, jit_call1: what the
                                 * stubs call */
    void *helper_site;
    void *helper_call1;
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
    const u8 *jc_miss_rx;       /* an indirect branch's way out: stores its
                                 * target in c->pc and returns JIT_EXIT_NONE
                                 * through the epilogue */
    const u8 *miss_rx[2][2];    /* the miss stubs, by whether the access is a
                                 * store and whether the vector pool holds
                                 * anything there */
    const u8 *site_rx, *bus_rx;
    const u8 *call1_rx, *last1_rx;  /* an IRO_CALL1's, called, and one's that
                                 * the block ends at, jumped to: a return
                                 * address nobody returns by costs the host's
                                 * prediction of each return after it */
    u32 (*enter)(struct JitEnv *env, const u8 *code_rx);   /* returns exit id */

    /* Code cache. rw == rx unless the W^X fallback dual-mapped a memfd. */
    u8 *cache_rw, *cache_rx;
    u8 *ptr, *end;              /* bump cursor / limit, in the RW view */
    u8 *blocks_start_rw;        /* flush resets ptr here (thunks precede it) */
    size_t cache_size;

    JBlock **hash;              /* [hash_mask + 1] */
    u32 hash_mask;
    u32 max_blocks;
    JBlock **pages;             /* [JIT_PAGE_TBL], chained via page_next */
    JBlock *arena;              /* [max_blocks] */
    u32 nblocks;
    JEdge *edges;               /* [2 * max_blocks]: incoming-chain edge pool */
    u32 nedges;
    JSite *sites;               /* [cap_sites], max_sites at the most */
    JAcc *accs;                 /* [cap_sites] */
    u32 nsites, naccs, cap_sites, max_sites;
    struct JOut *out;           /* the translator's scratch: [JIT_BLOCK_MAX_OUTS]
                                 * (ir.h) */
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
/* Emit what all blocks share, once per cache: the way in and the ways out
 * (env->enter, epilogue_rx, jc_miss_rx), and the stubs of the sites (miss_rx,
 * site_rx, bus_rx, call1_rx, last1_rx). */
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

/* The sites of the block being emitted (jit.c). jit_site_new: one more, for
 * op o, its registers' map (g, v, zero) left to the backend; jit_site_mem: the
 * same for the k accesses o[0..k). */
struct IROp;
JSite *jit_site_new(JitEnv *env, int kind, const struct IROp *o);
JSite *jit_site_mem(JitEnv *env, const struct IROp *o, int k);

/* ---- helpers called from generated code (jit.c) ---- */

/* exec_fpsimd.c: mirror the guest's FZ/FZ16 into the host's own FPCR where
 * the host has them, so generated code flushes to zero as the guest asked.
 * Nothing to do on every other host. See the block comment there. */
#if defined(__aarch64__)
void fpcr_host_sync(CPU *c);
#else
static inline void fpcr_host_sync(CPU *c) { (void)c; }
#endif

/* What the stubs call. jit_refill: DTLB_ADD for the access whose probe asked
 * for `tag` of the entry `ent` bytes into the table, with bit 0 set (it is a
 * whole number of pages); 0 if there is more to it than a miss. jit_site:
 * where to go on, or NULL to leave the block with JIT_EXIT_NONE. jit_call1:
 * nonzero to leave it so. */
u64 jit_refill(CPU *c, u64 tag, u32 ent, u32 store);
const u8 *jit_site(JitEnv *env, u32 site, JRegs *r);
u32 jit_call1(JitEnv *env, u32 site);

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
