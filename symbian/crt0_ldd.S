/*
 * crt0_ldd.S — Symbian OS v9 (EKA2) DLL / LDD entry stub
 * SPDX-License-Identifier: GPL-2.0-only
 */

    .syntax unified
    .arm
    .section .text.startup, "ax", %progbits

    .global _E32Dll
    .type   _E32Dll, %function
_E32Dll:
    tst     pc, #0              /* EKA2_ENTRY_POINT_VERSION_IDENTIFIER */
    ldr     r12, 1f
    bx      r12
    .word   0                   /* loader writes the code-seg unique ID here */
1:
    .word   _E32Dll_Body
    .size   _E32Dll, .-_E32Dll
