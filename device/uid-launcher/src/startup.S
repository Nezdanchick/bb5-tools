/*
 * startup.S — Symbian OS v9 (EKA2) ARM Process Entry Point for bb5uidlaunch
 * SPDX-License-Identifier: GPL-2.0-only
 */

    .syntax unified
    .arm
    .section .text.startup, "ax", %progbits
    .global _E32Startup
    .type _E32Startup, %function

_E32Startup:
    tst     pc, #0          /* 0x00: EKA2 signature instruction */
    cmp     r4, #1          /* 0x04: Check thread type (0 = primary) */
    b       init_thread     /* 0x08: Jump over DCodeSeg* offset */
    .word   0               /* 0x0C: KCodeSegIdOffset (offset 12) */

init_thread:
    /* r4 = thread type (0), sp = SStdEpocThreadCreateInfo */
    mov     r0, r4
    mov     r1, sp
    bl      _ZN8UserHeap15SetupThreadHeapEiR24SStdEpocThreadCreateInfo
    cmp     r0, #0
    blt     exit_thread

    bl      _ZN4User11InitProcessEv
    bl      E32Main

exit_thread:
    bl      _ZN4User4ExitEi

    .size _E32Startup, . - _E32Startup
