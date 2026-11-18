/*
 * bb5_at.h — AT command engine over USB CDC ACM
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_AT_H
#define BB5_AT_H

#include "bb5_common.h"

int bb5_at_init(bb5_context_t *ctx);
int bb5_at_exec(bb5_context_t *ctx, const char *cmd, char *resp, size_t resp_size);
int bb5_at_info(bb5_context_t *ctx);
int bb5_at_reboot(bb5_context_t *ctx);
void bb5_at_close(bb5_context_t *ctx);

#endif /* BB5_AT_H */
