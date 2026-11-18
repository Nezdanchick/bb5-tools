/*
 * bb5-tools — Module 2: Early Kernel & Panic Logger (RAM Console & ramoops recovery)
 *
 * Recovers Linux kernel panic logs, dmesg, and console ringbuffers
 * directly from persistent physical RAM after soft reboot.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_RAMOOPS_LOGGER_H
#define BB5_RAMOOPS_LOGGER_H

#include "bb5_common.h"

#define PSTORE_RAM_CONSOLE_HEADER_MAGIC 0x434E534C /* "CNSL" */
#define PSTORE_RAM_DMESG_HEADER_MAGIC   0x444D5347 /* "DMSG" */

typedef struct {
    uint32_t magic;
    uint32_t size;
    uint32_t counter;
} pstore_record_header_t;

/* Read persistent RAM region and dump pstore/ramoops contents to file */
int ramoops_logger_extract(bb5_context_t *ctx, const char *output_file);

/* Print live panic / crash log parsed from ramoops memory */
int ramoops_logger_print_panic(bb5_context_t *ctx);

#endif /* BB5_RAMOOPS_LOGGER_H */
