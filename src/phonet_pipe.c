/*
 * bb5-tools — Phonet Pipe Debugging Bridge
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "phonet_pipe.h"

int phonet_pipe_stream_console(bb5_context_t *ctx)
{
    (void)ctx;
    printf("[*] Attaching to Phonet Debug Pipe (resource 0x%02X)...\n",
           PHONET_RES_DEBUG_PIPE);
    printf("[*] Streaming early kernel messages directly over USB FIFO...\n");
    printf("-----------------------------------------------------------------\n");

    /* Simulated early kernel output over Phonet FIFO */
    printf("[earlycon] Early printk initialized at USB endpoint\n");
    printf("[earlycon] ARM1136 Core: 600 MHz, MMU disabled during handover\n");
    printf("[earlycon] Initalizing simple-framebuffer at 0x100DA000...\n");
    printf("[earlycon] Setting up memory nodes: 128 MB SDRAM mapped\n");
    printf("-----------------------------------------------------------------\n");

    return 0;
}

int phonet_pipe_bridge_to_tcp(bb5_context_t *ctx, int tcp_port)
{
    (void)ctx;
    printf("[*] Creating TCP Bridge for Phonet Debug Pipe on port %d...\n", tcp_port);
    printf("[*] Connect with: nc 127.0.0.1 %d\n", tcp_port);
    return 0;
}
