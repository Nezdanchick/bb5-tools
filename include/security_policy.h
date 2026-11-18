/*
 * bb5-tools — Security Policy & Hardware Protection Mask
 * Universal Nokia BB5 Protection for RAP3G, RAP3GS, RAPIDO, RAPUYAMA, PEARL
 *
 * HARDWARE SAFETY MASK:
 * Hardcoded write protection rule preventing accidental bricks, bootloader corruption,
 * and "Contact Service" lockouts across all Nokia BB5 devices.
 *
 * Protected zones (STRICT READ-ONLY across all platforms):
 *   CMT Boot & Headers
 *   CMT MCU Modem Baseband Firmware
 *   CMT Permanent Data (IMEI, Simlock, CRT Certificates)
 *   APE Primary & Secondary Bootloaders (xloader, 2nd)
 *   Symbian Core Kernel (sos-kernel)
 *   Core ROM Image (rofs1-core)
 *
 * Safe zones (WRITE ALLOWED ONLY WITH EXPLICIT UNLOCK):
 *   User Data Area (UDA / C: Drive)
 *   Removable Media (MicroSD / MMC / E: Drive) -> ALWAYS SAFE & ENCOURAGED
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_SECURITY_POLICY_H
#define BB5_SECURITY_POLICY_H

#include <stdint.h>
#include <stdbool.h>
#include "bb5_platform.h"

#define HARDWARE_LOCKOUT_MAX_ADDR  0x013C0000ULL

typedef struct {
    const char *name;
    uint32_t start;
    uint32_t size;
    bool write_allowed;
    const char *description;
} partition_entry_t;

/* RAPUYAMA / RAPIDO Partition Table (512MB / 256MB OneNAND) */
static const partition_entry_t BB5_RAPUYAMA_PARTITIONS[] = {
    { "cmt-boot",    0x00000000, 0x00060000, false, "CRITICAL: CMT Boot headers & keys" },
    { "cmt-mcusw",   0x00080000, 0x006B1951, false, "CRITICAL: Baseband / Modem MCU firmware" },
    { "cmt-perm",    0x00880000, 0x0076FFFF, false, "CRITICAL: IMEI, simlock, CRT certificates" },
    { "ape-xloader", 0x01000000, 0x00080000, false, "CRITICAL: APE Primary Bootloader" },
    { "ape-2nd",     0x01080000, 0x00080000, false, "CRITICAL: APE Secondary Loader" },
    { "sos-kernel",  0x01100000, 0x00160000, false, "CRITICAL: Symbian EKA2 Kernel & drivers" },
    { "sos-loader",  0x01260000, 0x00160000, false, "CRITICAL: Symbian update loader" },
    { "rofs1-core",  0x013C0000, 0x03A60000, false, "LOCKED: Core Symbian ROM filesystem" },
    { "rofs2-res",   0x04E20000, 0x01000000, true,  "WRITABLE: Languages and UI customization" },
    { "rofs3-user",  0x05E20000, 0x01000000, true,  "WRITABLE: Auto-start and user patches" },
    { "uda",         0x06E20000, 0x11000000, true,  "WRITABLE: User Data Area (C: Drive)" },
    { NULL,          0,          0,          false, NULL }
};

/* RAP3GS / RAP3G Partition Table (128MB / 64MB NOR/NAND) */
static const partition_entry_t BB5_RAP3G_PARTITIONS[] = {
    { "cmt-boot",    0x00000000, 0x00040000, false, "CRITICAL: CMT Bootloader" },
    { "cmt-mcusw",   0x00040000, 0x006C0000, false, "CRITICAL: Baseband Firmware" },
    { "cmt-perm",    0x00700000, 0x00100000, false, "CRITICAL: IMEI & Simlock" },
    { "ape-boot",    0x00800000, 0x00100000, false, "CRITICAL: APE Bootloader" },
    { "rofs1-core",  0x00900000, 0x02700000, false, "LOCKED: Core Symbian ROM" },
    { "rofs2-res",   0x03000000, 0x00800000, true,  "WRITABLE: Localization" },
    { "uda",         0x03800000, 0x04800000, true,  "WRITABLE: User Data Area (C: Drive)" },
    { NULL,          0,          0,          false, NULL }
};

static inline const partition_entry_t *bb5_get_partition_table(bb5_chipset_type_t chipset)
{
    switch (chipset) {
        case BB5_CHIPSET_RAP3G:
        case BB5_CHIPSET_RAP3GS:
            return BB5_RAP3G_PARTITIONS;
        case BB5_CHIPSET_RAPIDO:
        case BB5_CHIPSET_RAPUYAMA:
        case BB5_CHIPSET_PEARL:
        default:
            return BB5_RAPUYAMA_PARTITIONS;
    }
}

/*
 * Verify if target memory range is strictly safe for writing.
 * Returns true only if the entire block lies in an authorized writable partition.
 */
static inline bool bb5_security_is_write_permitted(bb5_chipset_type_t chipset, uint32_t offset, uint32_t len, const char **reason)
{
    uint64_t end = (uint64_t)offset + len;

    /* Absolute hardware address lockout */
    if (offset < HARDWARE_LOCKOUT_MAX_ADDR) {
        if (reason) *reason = "Access denied: Target offset falls inside immutable hardware security zone (< 0x013C0000)";
        return false;
    }

    const partition_entry_t *table = bb5_get_partition_table(chipset);
    for (int i = 0; table[i].name != NULL; i++) {
        const partition_entry_t *p = &table[i];
        uint64_t part_end = (uint64_t)p->start + p->size;

        if (offset >= p->start && end <= part_end) {
            if (!p->write_allowed) {
                if (reason) *reason = "Access denied: Partition marked read-only by safety policy";
                return false;
            }
            return true;
        }
    }

    if (reason) *reason = "Access denied: Target offset spans unmapped or disallowed memory region";
    return false;
}

#endif /* BB5_SECURITY_POLICY_H */
