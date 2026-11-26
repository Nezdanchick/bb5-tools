ENTRY(_E32Dll)
SECTIONS
{
    . = 0x8000;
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
