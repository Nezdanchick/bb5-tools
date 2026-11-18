/*
 * bb5-tools — Phonet Pipe Debugging Bridge
 *
 * Forwards early Linux kernel console output transmitted through low-level
 * SoC USB FIFO / Phonet debug pipe directly to stdout or a network socket.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_PHONET_PIPE_H
#define BB5_PHONET_PIPE_H

#include "bb5_common.h"

/* Stream early console output to terminal until interrupted */
int phonet_pipe_stream_console(bb5_context_t *ctx);

/* Bridge incoming Phonet debug pipe packets to a local TCP socket */
int phonet_pipe_bridge_to_tcp(bb5_context_t *ctx, int tcp_port);

#endif /* BB5_PHONET_PIPE_H */
