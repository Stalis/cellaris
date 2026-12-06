ENTRY(_start)

SECTIONS {
    /* Standard QEMU `virt` ARM64 RAM starts at 0x4000_0000; DTB lives at
       0x4000_0000..0x4002_0000. Loading at 0x4008_0000 keeps DTB intact. */
    . = 0x40080000;

    __kernel_start = .;

    .text : ALIGN(4096) {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    .rodata : ALIGN(4096) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(4096) {
        *(.data .data.*)
    }

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    .stack (NOLOAD) : ALIGN(16) {
        __stack_bottom = .;
        . += 256 * 1024; /* 256 KiB kernel stack */
        . = ALIGN(16);
        __stack_top = .;
    }

    . = ALIGN(4096);
    __heap_start = .;

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
