.section .text.boot, "ax"
.global _start
.extern kmain
.extern archExceptionHandler
.extern __bss_start
.extern __bss_end
.extern __stack_top

_start:
    /* Mask DAIF interrupts during early bringup */
    msr  daifset, #0xf

    /* Enable FP/SIMD (CPACR_EL1.FPEN = 0b11) — required by Zig & Wasm f32/f64/SIMD */
    mrs  x0, cpacr_el1
    orr  x0, x0, #(3 << 20)
    msr  cpacr_el1, x0
    isb

    /* Set up 16-byte aligned 256 KiB kernel stack */
    adrp x0, __stack_top
    add  x0, x0, :lo12:__stack_top
    mov  sp, x0

    /* Zero .bss */
    adrp x0, __bss_start
    add  x0, x0, :lo12:__bss_start
    adrp x1, __bss_end
    add  x1, x1, :lo12:__bss_end
1:
    cmp  x0, x1
    b.hs 2f
    str  xzr, [x0], #8
    b    1b
2:
    /* Install EL1 exception vector table */
    adrp x0, __vectors
    add  x0, x0, :lo12:__vectors
    msr  vbar_el1, x0
    isb

    /* Enable identity-mapped MMU so RAM is Normal Cacheable (allows unaligned
       SIMD/memcpy/Wasm accesses and caches) while 0x0..0x4000_0000 is Device-nGnRnE. */
    ldr  x0, =0x000000000000ff00   /* MAIR: Attr0=Device-nGnRnE, Attr1=Normal WBWA */
    msr  mair_el1, x0
    ldr  x0, =0x0000000200803519   /* TCR: T0SZ=25 (39-bit L1), 4KiB, ISH, WBWA, EPD1=1, IPS=40-bit */
    msr  tcr_el1, x0
    adrp x0, __boot_l1_table
    add  x0, x0, :lo12:__boot_l1_table
    msr  ttbr0_el1, x0
    isb
    tlbi vmalle1
    dsb  sy
    isb

    mrs  x0, sctlr_el1
    orr  x0, x0, #(1 << 0)         /* M: Enable MMU */
    orr  x0, x0, #(1 << 2)         /* C: Enable D-cache */
    orr  x0, x0, #(1 << 12)        /* I: Enable I-cache */
    bic  x0, x0, #(1 << 1)         /* A: Allow unaligned Normal memory accesses */
    msr  sctlr_el1, x0
    isb

    /* Jump into Zig kernel entry point */
    bl   kmain

3:
    wfe
    b    3b

/* Minimal EL1 exception vector table (2 KiB aligned, 16 x 128-byte entries) */
.macro VEC_ENTRY kind
.balign 128
    mov  x0, #\kind
    mrs  x1, esr_el1
    mrs  x2, elr_el1
    mrs  x3, far_el1
    b    archExceptionHandler
.endm

.balign 2048
__vectors:
    VEC_ENTRY 0   /* Current EL SP0 Sync */
    VEC_ENTRY 1   /* Current EL SP0 IRQ */
    VEC_ENTRY 2   /* Current EL SP0 FIQ */
    VEC_ENTRY 3   /* Current EL SP0 SError */

    VEC_ENTRY 4   /* Current EL SPx Sync */
    VEC_ENTRY 5   /* Current EL SPx IRQ */
    VEC_ENTRY 6   /* Current EL SPx FIQ */
    VEC_ENTRY 7   /* Current EL SPx SError */

    VEC_ENTRY 8   /* Lower EL AArch64 Sync */
    VEC_ENTRY 9   /* Lower EL AArch64 IRQ */
    VEC_ENTRY 10  /* Lower EL AArch64 FIQ */
    VEC_ENTRY 11  /* Lower EL AArch64 SError */

    VEC_ENTRY 12  /* Lower EL AArch32 Sync */
    VEC_ENTRY 13  /* Lower EL AArch32 IRQ */
    VEC_ENTRY 14  /* Lower EL AArch32 FIQ */
    VEC_ENTRY 15  /* Lower EL AArch32 SError */

/* Static 4 KiB L1 identity page table (512 x 1 GiB entries) */
.section .rodata
.balign 4096
__boot_l1_table:
    .quad 0x0060000000000401       /* [0] 0x0000_0000..0x3FFF_FFFF: Device-nGnRnE, AF, PXN, UXN */
    .quad 0x0000000040000705       /* [1] 0x4000_0000..0x7FFF_FFFF: Normal WBWA, ISH, AF */
    .space (512 - 2) * 8
