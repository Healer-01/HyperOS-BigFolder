// Pure AArch64 Dart-ABI leaf stubs & one-shot self-restoring trampoline.
// Dart AOT ARM64 invariants:
//   - x15 = Dart SP (SP_DART), sp = system C stack pointer (CSP, 16-byte aligned)
//   - x16, x17 = Dart TMP / TMP2 (scratch)
//   - x21 = DispatchTable origin
//   - x22 = Null object (x22+0x20 = true, x22+0x30 = false)
//   - x26 = Thread, x27 = Global ObjectPool, x28 = Heap base bits
//   - Leaf integer getters return unboxed int64 in x0
//   - Leaf double getters return unboxed IEEE-754 double in d0

.data
.balign 8

.hidden g_bigfolder_edge_4x4
.global g_bigfolder_edge_4x4
g_bigfolder_edge_4x4:
    .double 0.042

.hidden g_bigfolder_inner_4x4
.global g_bigfolder_inner_4x4
g_bigfolder_inner_4x4:
    .double 0.026

.hidden g_bigfolder_small_4x4
.global g_bigfolder_small_4x4
g_bigfolder_small_4x4:
    .double 0.012

.hidden g_bigfolder_edge_4x2
.global g_bigfolder_edge_4x2
g_bigfolder_edge_4x2:
    .double 0.028

.hidden g_bigfolder_inner_4x2
.global g_bigfolder_inner_4x2
g_bigfolder_inner_4x2:
    .double 0.022

.hidden g_bigfolder_small_4x2
.global g_bigfolder_small_4x2
g_bigfolder_small_4x2:
    .double 0.012

.text
.balign 4

// ---- Unboxed int64 leaf getters ----
.macro DEF_INT_STUB name, imm
.hidden \name
.global \name
.type \name, %function
\name:
    mov x0, #\imm
    ret
.size \name, . - \name
.endm

DEF_INT_STUB bigfolder_stub_int_2,  2
DEF_INT_STUB bigfolder_stub_int_4,  4
DEF_INT_STUB bigfolder_stub_int_7,  7
DEF_INT_STUB bigfolder_stub_int_11, 11
DEF_INT_STUB bigfolder_stub_int_15, 15
DEF_INT_STUB bigfolder_stub_int_19, 19

// ---- Unboxed IEEE-754 double leaf getters (clobber only x16 = Dart TMP) ----
.macro DEF_DOUBLE_STUB name, sym
.hidden \name
.global \name
.type \name, %function
\name:
    adrp x16, \sym
    ldr  d0, [x16, :lo12:\sym]
    ret
.size \name, . - \name
.endm

DEF_DOUBLE_STUB bigfolder_stub_edge_4x4,  g_bigfolder_edge_4x4
DEF_DOUBLE_STUB bigfolder_stub_inner_4x4, g_bigfolder_inner_4x4
DEF_DOUBLE_STUB bigfolder_stub_small_4x4, g_bigfolder_small_4x4
DEF_DOUBLE_STUB bigfolder_stub_edge_4x2,  g_bigfolder_edge_4x2
DEF_DOUBLE_STUB bigfolder_stub_inner_4x2, g_bigfolder_inner_4x2
DEF_DOUBLE_STUB bigfolder_stub_small_4x2, g_bigfolder_small_4x2

// ---- One-shot self-restoring trampoline for FolderLayoutStrategy.getFolderLayoutStrategy ----
// Saves all Dart caller-saved GPRs, x15 (Dart SP), FP/LR, and ALL 32 SIMD/FP registers
// (q0..q31: AAPCS64 treats q0..q7 and q16..q31 plus high 64-bit of q8..q15 as caller-saved,
// and Bionic memcpy/C++ code in bigfolder_on_first_strategy_call will clobber q16..q31)
// on native `sp`, invokes C++ `bigfolder_on_first_strategy_call(x21, x27)` which restores
// the original 16-byte prologue and patches Dart's DispatchTable, then tail-branches back.
.extern bigfolder_on_first_strategy_call
.hidden bigfolder_get_strategy_trampoline
.global bigfolder_get_strategy_trampoline
.type bigfolder_get_strategy_trampoline, %function
bigfolder_get_strategy_trampoline:
    sub sp, sp, #0x2a0
    stp x0,  x1,  [sp, #0x00]
    stp x2,  x3,  [sp, #0x10]
    stp x4,  x5,  [sp, #0x20]
    stp x6,  x7,  [sp, #0x30]
    stp x8,  x9,  [sp, #0x40]
    stp x10, x11, [sp, #0x50]
    stp x12, x13, [sp, #0x60]
    stp x14, x15, [sp, #0x70]
    stp x17, x18, [sp, #0x80]
    stp x29, x30, [sp, #0x90]
    stp q0,  q1,  [sp, #0xa0]
    stp q2,  q3,  [sp, #0xc0]
    stp q4,  q5,  [sp, #0xe0]
    stp q6,  q7,  [sp, #0x100]
    stp q8,  q9,  [sp, #0x120]
    stp q10, q11, [sp, #0x140]
    stp q12, q13, [sp, #0x160]
    stp q14, q15, [sp, #0x180]
    stp q16, q17, [sp, #0x1a0]
    stp q18, q19, [sp, #0x1c0]
    stp q20, q21, [sp, #0x1e0]
    stp q22, q23, [sp, #0x200]
    stp q24, q25, [sp, #0x220]
    stp q26, q27, [sp, #0x240]
    stp q28, q29, [sp, #0x260]
    stp q30, q31, [sp, #0x280]

    mov x0, x21
    mov x1, x27
    bl  bigfolder_on_first_strategy_call
    mov x16, x0

    ldp q30, q31, [sp, #0x280]
    ldp q28, q29, [sp, #0x260]
    ldp q26, q27, [sp, #0x240]
    ldp q24, q25, [sp, #0x220]
    ldp q22, q23, [sp, #0x200]
    ldp q20, q21, [sp, #0x1e0]
    ldp q18, q19, [sp, #0x1c0]
    ldp q16, q17, [sp, #0x1a0]
    ldp q14, q15, [sp, #0x180]
    ldp q12, q13, [sp, #0x160]
    ldp q10, q11, [sp, #0x140]
    ldp q8,  q9,  [sp, #0x120]
    ldp q6,  q7,  [sp, #0x100]
    ldp q4,  q5,  [sp, #0xe0]
    ldp q2,  q3,  [sp, #0xc0]
    ldp q0,  q1,  [sp, #0xa0]
    ldp x29, x30, [sp, #0x90]
    ldp x17, x18, [sp, #0x80]
    ldp x14, x15, [sp, #0x70]
    ldp x12, x13, [sp, #0x60]
    ldp x10, x11, [sp, #0x50]
    ldp x8,  x9,  [sp, #0x40]
    ldp x6,  x7,  [sp, #0x30]
    ldp x4,  x5,  [sp, #0x20]
    ldp x2,  x3,  [sp, #0x10]
    ldp x0,  x1,  [sp, #0x00]
    add sp, sp, #0x2a0
    br  x16
.size bigfolder_get_strategy_trampoline, . - bigfolder_get_strategy_trampoline
