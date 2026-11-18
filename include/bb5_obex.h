/*
 * bb5_obex.h — OBEX file transfer and Symbian package installation
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_OBEX_H
#define BB5_OBEX_H

#include "bb5_common.h"

int bb5_obex_connect(bb5_context_t *ctx);
void bb5_obex_disconnect(bb5_context_t *ctx);

int bb5_obex_setpath(bb5_context_t *ctx, const char *folder, bool create);
int bb5_obex_put_file(bb5_context_t *ctx, const char *local_path, const char *remote_name);
int bb5_obex_put_file_typed(bb5_context_t *ctx, const char *local_path, const char *remote_name, const char *mime_type);

/* High-level remote path operations */
int bb5_obex_mkdir(bb5_context_t *ctx, const char *remote_path);
int bb5_obex_push(bb5_context_t *ctx, const char *local_path, const char *remote_path);
int bb5_obex_get_file(bb5_context_t *ctx, const char *remote_path, const char *local_path);
int bb5_obex_rm(bb5_context_t *ctx, const char *remote_path);
int bb5_obex_ls(bb5_context_t *ctx, const char *remote_path);
int bb5_obex_install_sis(bb5_context_t *ctx, const char *sis_path);
int bb5_obex_deploy_linux(bb5_context_t *ctx, const char *zimage, const char *dtb, const char *initrd, const char *cmdline);
int bb5_obex_set_kexec_flag(bb5_context_t *ctx, bool enable);
int bb5_obex_disarm(bb5_context_t *ctx);

#endif /* BB5_OBEX_H */
