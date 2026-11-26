ENTRY(_E32Startup)
SECTIONS
{
    . = 0x0;
    .text : {
        KEEP(*(.text.startup))
        *(.text .text.*)
    }
    .rodata : {
        *(.rodata .rodata.*)
    }
    .data : {
        *(.data .data.*)
    }
    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    }
    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.note*)
        *(.comment)
    }
}
