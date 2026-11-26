/*
 * symbian_common.h — Shared Symbian EKA2 / SISX helpers (CRC, caps, paths)
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef SYMBIAN_COMMON_H
#define SYMBIAN_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

uint16_t symbian_crc16_ccitt(const uint8_t *data, size_t len, uint16_t init);
uint32_t symbian_uid_checksum(uint32_t uid1, uint32_t uid2, uint32_t uid3);
uint32_t symbian_e32_header_crc32(const uint8_t *hdr156);

bool symbian_parse_u32(const char *str, uint32_t *out);
bool symbian_parse_u64(const char *str, uint64_t *out);
bool symbian_parse_capabilities(const char *str, uint64_t *out);

typedef struct {
    const char *version_name;
    const char *s60_name;
    uint32_t    platform_uid;
    uint16_t    e32_cpu;
    const char *arch_triple;
} symbian_os_profile_t;

const symbian_os_profile_t *symbian_lookup_os_profile(const char *version_str);

/* Locate a resource file (e.g. "symbian_abi.json") across:
 * 1. explicit override if non-NULL
 * 2. env var if non-NULL
 * 3. relative to argv0 executable (<exe>/../share/bb5-tools/symbian/<name>,
 *    <exe>/../tools/symbian/<name>, <exe>/symbian/<name>)
 * 4. compile-time BB5_DATADIR/symbian/<name>
 */
bool symbian_find_data_file(const char *explicit_path,
                            const char *env_var,
                            const char *argv0,
                            const char *filename,
                            char *out_path,
                            size_t out_size);

uint8_t *symbian_read_file(const char *path, size_t *out_size);
bool symbian_write_file(const char *path, const uint8_t *data, size_t size);
bool symbian_mkdir_p(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* SYMBIAN_COMMON_H */
