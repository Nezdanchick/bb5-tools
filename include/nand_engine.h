/*
 * bb5-tools — Module 1: Safe NAND Engine (Read/Write with Hardware Safety Mask)
 * Universal Nokia BB5 Support & Dead Mode Selective Flashing
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_NAND_ENGINE_H
#define BB5_NAND_ENGINE_H

#include "bb5_common.h"
#include "security_policy.h"

/* Dump NAND or single partition */
int nand_engine_dump_all(bb5_context_t *ctx, const char *output_dir);
int nand_engine_dump_partition(bb5_context_t *ctx, const char *part_name, const char *output_dir);
int nand_engine_read_raw(bb5_context_t *ctx, uint32_t offset, uint32_t size, uint8_t *buffer);

/* Safe Flash / Write Operation: Enforces bb5_security_is_write_permitted() */
int nand_engine_safe_flash_partition(bb5_context_t *ctx, const char *image_path, const char *part_name);

/* Safe Dump Flash: Extracts & flashes ONLY writable partitions (rofs2/3, uda) from full dump */
int nand_engine_safe_flash_dump(bb5_context_t *ctx, const char *dump_path, const char *target_part);

/* Dead Mode Flash Protocol (PID 0x0105 / EP 0x01/0x81) */
int nand_engine_deadmode_write_block(bb5_context_t *ctx, uint32_t addr, uint32_t len, const uint8_t *data);
int nand_engine_deadmode_erase_partition(bb5_context_t *ctx, uint32_t addr, uint32_t len);

void nand_engine_print_partitions(bb5_context_t *ctx);

#endif /* BB5_NAND_ENGINE_H */
