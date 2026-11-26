/*
 * symbian_common.c — Shared Symbian EKA2 / SISX helpers (CRC, caps, paths)
 * SPDX-License-Identifier: GPL-2.0-only
 */

#define _GNU_SOURCE
#include "symbian_common.h"

#include <ctype.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef BB5_DATADIR
#define BB5_DATADIR "/usr/local/share/bb5-tools"
#endif

static const uint16_t kCrc16Table[256] = {
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef,
    0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
    0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de,
    0x2462, 0x3443, 0x0420, 0x1401, 0x64e6, 0x74c7, 0x44a4, 0x5485,
    0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
    0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4,
    0xb75b, 0xa77a, 0x9719, 0x8738, 0xf7df, 0xe7fe, 0xd79d, 0xc7bc,
    0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
    0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b,
    0x5af5, 0x4ad4, 0x7ab7, 0x6a96, 0x1a71, 0x0a50, 0x3a33, 0x2a12,
    0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
    0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41,
    0xedae, 0xfd8f, 0xcdec, 0xddcd, 0xad2a, 0xbd0b, 0x8d68, 0x9d49,
    0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
    0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78,
    0x9188, 0x81a9, 0xb1ca, 0xa1eb, 0xd10c, 0xc12d, 0xf14e, 0xe16f,
    0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
    0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e,
    0x02b1, 0x1290, 0x22f3, 0x32d2, 0x4235, 0x5214, 0x6277, 0x7256,
    0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
    0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405,
    0xa7db, 0xb7fa, 0x8799, 0x97b8, 0xe75f, 0xf77e, 0xc71d, 0xd73c,
    0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
    0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab,
    0x5844, 0x4865, 0x7806, 0x6827, 0x18c0, 0x08e1, 0x3882, 0x28a3,
    0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
    0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92,
    0xfd2e, 0xed0f, 0xdd6c, 0xcd4d, 0xbdaa, 0xad8b, 0x9de8, 0x8dc9,
    0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
    0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8,
    0x6e17, 0x7e36, 0x4e55, 0x5e74, 0x2e93, 0x3eb2, 0x0ed1, 0x1ef0
};

static const uint32_t kCrc32Table[256] = {
    0x00000000, 0x77073096, 0xee0e612c, 0x990951ba,
    0x076dc419, 0x706af48f, 0xe963a535, 0x9e6495a3,
    0x0edb8832, 0x79dcb8a4, 0xe0d5e91e, 0x97d2d988,
    0x09b64c2b, 0x7eb17cbd, 0xe7b82d07, 0x90bf1d91,
    0x1db71064, 0x6ab020f2, 0xf3b97148, 0x84be41de,
    0x1adad47d, 0x6ddde4eb, 0xf4d4b551, 0x83d385c7,
    0x136c9856, 0x646ba8c0, 0xfd62f97a, 0x8a65c9ec,
    0x14015c4f, 0x63066cd9, 0xfa0f3d63, 0x8d080df5,
    0x3b6e20c8, 0x4c69105e, 0xd56041e4, 0xa2677172,
    0x3c03e4d1, 0x4b04d447, 0xd20d85fd, 0xa50ab56b,
    0x35b5a8fa, 0x42b2986c, 0xdbbbc9d6, 0xacbcf940,
    0x32d86ce3, 0x45df5c75, 0xdcd60dcf, 0xabd13d59,
    0x26d930ac, 0x51de003a, 0xc8d75180, 0xbfd06116,
    0x21b4f4b5, 0x56b3c423, 0xcfba9599, 0xb8bda50f,
    0x2802b89e, 0x5f058808, 0xc60cd9b2, 0xb10be924,
    0x2f6f7c87, 0x58684c11, 0xc1611dab, 0xb6662d3d,
    0x76dc4190, 0x01db7106, 0x98d220bc, 0xefd5102a,
    0x71b18589, 0x06b6b51f, 0x9fbfe4a5, 0xe8b8d433,
    0x7807c9a2, 0x0f00f934, 0x9609a88e, 0xe10e9818,
    0x7f6a0dbb, 0x086d3d2d, 0x91646c97, 0xe6635c01,
    0x6b6b51f4, 0x1c6c6162, 0x856530d8, 0xf262004e,
    0x6c0695ed, 0x1b01a57b, 0x8208f4c1, 0xf50fc457,
    0x65b0d9c6, 0x12b7e950, 0x8bbeb8ea, 0xfcb9887c,
    0x62dd1ddf, 0x15da2d49, 0x8cd37cf3, 0xfbd44c65,
    0x4db26158, 0x3ab551ce, 0xa3bc0074, 0xd4bb30e2,
    0x4adfa541, 0x3dd895d7, 0xa4d1c46d, 0xd3d6f4fb,
    0x4369e96a, 0x346ed9fc, 0xad678846, 0xda60b8d0,
    0x44042d73, 0x33031de5, 0xaa0a4c5f, 0xdd0d7cc9,
    0x5005713c, 0x270241aa, 0xbe0b1010, 0xc90c2086,
    0x5768b525, 0x206f85b3, 0xb966d409, 0xce61e49f,
    0x5edef90e, 0x29d9c998, 0xb0d09822, 0xc7d7a8b4,
    0x59b33d17, 0x2eb40d81, 0xb7bd5c3b, 0xc0ba6cad,
    0xedb88320, 0x9abfb3b6, 0x03b6e20c, 0x74b1d29a,
    0xead54739, 0x9dd277af, 0x04db2615, 0x73dc1683,
    0xe3630b12, 0x94643b84, 0x0d6d6a3e, 0x7a6a5aa8,
    0xe40ecf0b, 0x9309ff9d, 0x0a00ae27, 0x7d079eb1,
    0xf00f9344, 0x8708a3d2, 0x1e01f268, 0x6906c2fe,
    0xf762575d, 0x806567cb, 0x196c3671, 0x6e6b06e7,
    0xfed41b76, 0x89d32be0, 0x10da7a5a, 0x67dd4acc,
    0xf9b9df6f, 0x8ebeeff9, 0x17b7be43, 0x60b08ed5,
    0xd6d6a3e8, 0xa1d1937e, 0x38d8c2c4, 0x4fdff252,
    0xd1bb67f1, 0xa6bc5767, 0x3fb506dd, 0x48b2364b,
    0xd80d2bda, 0xaf0a1b4c, 0x36034af6, 0x41047a60,
    0xdf60efc3, 0xa867df55, 0x316e8eef, 0x4669be79,
    0xcb61b38c, 0xbc66831a, 0x256fd2a0, 0x5268e236,
    0xcc0c7795, 0xbb0b4703, 0x220216b9, 0x5505262f,
    0xc5ba3bbe, 0xb2bd0b28, 0x2bb45a92, 0x5cb36a04,
    0xc2d7ffa7, 0xb5d0cf31, 0x2cd99e8b, 0x5bdeae1d,
    0x9b64c2b0, 0xec63f226, 0x756aa39c, 0x026d930a,
    0x9c0906a9, 0xeb0e363f, 0x72076785, 0x05005713,
    0x95bf4a82, 0xe2b87a14, 0x7bb12bae, 0x0cb61b38,
    0x92d28e9b, 0xe5d5be0d, 0x7cdcefb7, 0x0bdbdf21,
    0x86d3d2d4, 0xf1d4e242, 0x68ddb3f8, 0x1fda836e,
    0x81be16cd, 0xf6b9265b, 0x6fb077e1, 0x18b74777,
    0x88085ae6, 0xff0f6a70, 0x66063bca, 0x11010b5c,
    0x8f659eff, 0xf862ae69, 0x616bffd3, 0x166ccf45,
    0xa00ae278, 0xd70dd2ee, 0x4e048354, 0x3903b3c2,
    0xa7672661, 0xd06016f7, 0x4969474d, 0x3e6e77db,
    0xaed16a4a, 0xd9d65adc, 0x40df0b66, 0x37d83bf0,
    0xa9bcae53, 0xdebb9ec5, 0x47b2cf7f, 0x30b5ffe9,
    0xbdbdf21c, 0xcabac28a, 0x53b39330, 0x24b4a3a6,
    0xbad03605, 0xcdd70693, 0x54de5729, 0x23d967bf,
    0xb3667a2e, 0xc4614ab8, 0x5d681b02, 0x2a6f2b94,
    0xb40bbe37, 0xc30c8ea1, 0x5a05df1b, 0x2d02ef8d
};

uint16_t symbian_crc16_ccitt(const uint8_t *data, size_t len, uint16_t init) {
    uint16_t crc = init;
    for (size_t i = 0; i < len; i++) {
        crc = (uint16_t)(((crc << 8) ^ kCrc16Table[((crc >> 8) ^ data[i]) & 0xFF]) & 0xFFFF);
    }
    return crc;
}

uint32_t symbian_uid_checksum(uint32_t uid1, uint32_t uid2, uint32_t uid3) {
    uint8_t raw[12];
    uint8_t even[6];
    uint8_t odd[6];
    uint32_t uids[3] = { uid1, uid2, uid3 };
    for (int i = 0; i < 3; i++) {
        raw[i * 4 + 0] = (uint8_t)(uids[i] & 0xFF);
        raw[i * 4 + 1] = (uint8_t)((uids[i] >> 8) & 0xFF);
        raw[i * 4 + 2] = (uint8_t)((uids[i] >> 16) & 0xFF);
        raw[i * 4 + 3] = (uint8_t)((uids[i] >> 24) & 0xFF);
    }
    for (int i = 0; i < 6; i++) {
        even[i] = raw[i * 2];
        odd[i] = raw[i * 2 + 1];
    }
    uint16_t crc_even = symbian_crc16_ccitt(even, 6, 0);
    uint16_t crc_odd = symbian_crc16_ccitt(odd, 6, 0);
    return ((uint32_t)crc_odd << 16) | crc_even;
}

uint32_t symbian_e32_header_crc32(const uint8_t *hdr156) {
    uint8_t buf[156];
    memcpy(buf, hdr156, 156);
    buf[20] = 0xa2;
    buf[21] = 0xda;
    buf[22] = 0x0f;
    buf[23] = 0xc9;
    uint32_t crc = 0;
    for (size_t i = 0; i < 156; i++) {
        crc = (crc >> 8) ^ kCrc32Table[(crc ^ buf[i]) & 0xFF];
    }
    return crc;
}

bool symbian_parse_u32(const char *str, uint32_t *out) {
    if (!str || !*str) return false;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(str, &end, 0);
    if (errno != 0 || end == str) return false;
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end != '\0') return false;
    *out = (uint32_t)v;
    return true;
}

bool symbian_parse_u64(const char *str, uint64_t *out) {
    if (!str || !*str) return false;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(str, &end, 0);
    if (errno != 0 || end == str) return false;
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

bool symbian_parse_capabilities(const char *str, uint64_t *out) {
    if (!str || !*str) return false;
    while (*str && isspace((unsigned char)*str)) str++;

    if (strcasecmp(str, "all") == 0) {
        *out = 0x000FFFFFULL;
        return true;
    }
    if (strcasecmp(str, "all-tcb") == 0 || strcasecmp(str, "trk") == 0 ||
        strcasecmp(str, "dev") == 0 || strcasecmp(str, "all_files") == 0) {
        *out = 0x000FFFBEULL;
        return true;
    }
    if (strcasecmp(str, "none") == 0) {
        *out = 0ULL;
        return true;
    }

    uint64_t num = 0;
    if (symbian_parse_u64(str, &num)) {
        *out = num;
        return true;
    }

    static const struct {
        const char *name;
        uint32_t bit;
    } kCapNames[] = {
        { "tcb", 0 },
        { "commdd", 1 },
        { "powermgmt", 2 },
        { "multimediadd", 3 },
        { "readdevicedata", 4 },
        { "writedevicedata", 5 },
        { "drm", 6 },
        { "trustedui", 7 },
        { "protserv", 8 },
        { "diskadmin", 9 },
        { "networkcontrol", 10 },
        { "allfiles", 11 },
        { "swevent", 12 },
        { "networkservices", 13 },
        { "localservices", 14 },
        { "readuserdata", 15 },
        { "writeuserdata", 16 },
        { "location", 17 },
        { "surroundingsdd", 18 },
        { "userenvironment", 19 },
    };

    char *copy = strdup(str);
    if (!copy) return false;

    uint64_t caps = 0;
    bool ok = true;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",; \t\r\n|", &saveptr);
         tok != NULL;
         tok = strtok_r(NULL, ",; \t\r\n|", &saveptr)) {
        if (strcasecmp(tok, "all") == 0) {
            caps |= 0x000FFFFFULL;
            continue;
        }
        if (strcasecmp(tok, "all-tcb") == 0) {
            caps |= 0x000FFFBEULL;
            continue;
        }
        if (strcasecmp(tok, "none") == 0) {
            continue;
        }
        bool matched = false;
        for (size_t i = 0; i < sizeof(kCapNames) / sizeof(kCapNames[0]); i++) {
            if (strcasecmp(tok, kCapNames[i].name) == 0) {
                caps |= (1ULL << kCapNames[i].bit);
                matched = true;
                break;
            }
        }
        if (!matched) {
            ok = false;
            break;
        }
    }

    free(copy);
    if (ok) *out = caps;
    return ok;
}

const symbian_os_profile_t *symbian_lookup_os_profile(const char *version_str) {
    static const symbian_os_profile_t kProfiles[] = {
        { "9.1", "s60_3rd",     0x101F7961, 0x2001, "armv5te-none-eabi" },
        { "9.2", "s60_3rd_fp1", 0x102032BE, 0x2001, "armv5te-none-eabi" },
        { "9.3", "s60_3rd_fp2", 0x102752AE, 0x2001, "armv6kz-none-eabi" },
        { "9.4", "s60_5th",     0x1028315F, 0x2001, "armv6kz-none-eabi" },
        { "any", "s60_any",     0x101F7961, 0x2001, "armv5te-none-eabi" },
    };

    if (!version_str || !*version_str) return &kProfiles[2]; /* 9.3 default */

    if (strcasecmp(version_str, "9.1") == 0 || strcasecmp(version_str, "3rd") == 0 ||
        strcasecmp(version_str, "s60_3rd") == 0 || strcasecmp(version_str, "s60v3") == 0) {
        return &kProfiles[0];
    }
    if (strcasecmp(version_str, "9.2") == 0 || strcasecmp(version_str, "3rdfp1") == 0 ||
        strcasecmp(version_str, "s60_3rd_fp1") == 0 || strcasecmp(version_str, "fp1") == 0) {
        return &kProfiles[1];
    }
    if (strcasecmp(version_str, "9.3") == 0 || strcasecmp(version_str, "3rdfp2") == 0 ||
        strcasecmp(version_str, "s60_3rd_fp2") == 0 || strcasecmp(version_str, "fp2") == 0) {
        return &kProfiles[2];
    }
    if (strcasecmp(version_str, "9.4") == 0 || strcasecmp(version_str, "5th") == 0 ||
        strcasecmp(version_str, "s60_5th") == 0 || strcasecmp(version_str, "s60v5") == 0) {
        return &kProfiles[3];
    }
    if (strcasecmp(version_str, "any") == 0 || strcasecmp(version_str, "generic") == 0 ||
        strcasecmp(version_str, "s60") == 0) {
        return &kProfiles[4];
    }
    return NULL;
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool symbian_find_data_file(const char *explicit_path,
                            const char *env_var,
                            const char *argv0,
                            const char *filename,
                            char *out_path,
                            size_t out_size) {
    if (explicit_path && *explicit_path) {
        if (file_exists(explicit_path)) {
            snprintf(out_path, out_size, "%s", explicit_path);
            return true;
        }
        return false;
    }

    if (env_var && *env_var) {
        const char *env_val = getenv(env_var);
        if (env_val && *env_val && file_exists(env_val)) {
            snprintf(out_path, out_size, "%s", env_val);
            return true;
        }
    }

    char exe_real[PATH_MAX];
    bool have_exe_dir = false;
    if (readlink("/proc/self/exe", exe_real, sizeof(exe_real) - 1) > 0) {
        have_exe_dir = true;
    } else if (argv0 && realpath(argv0, exe_real) != NULL) {
        have_exe_dir = true;
    }

    if (have_exe_dir) {
        char tmp[PATH_MAX];
        snprintf(tmp, sizeof(tmp), "%s", exe_real);
        char *dir = dirname(tmp);

        const char *rel_patterns[] = {
            "%s/../share/bb5-tools/symbian/%s",
            "%s/../symbian/%s",
            "%s/../tools/symbian/%s",
            "%s/symbian/%s",
            "%s/%s",
        };
        for (size_t i = 0; i < sizeof(rel_patterns) / sizeof(rel_patterns[0]); i++) {
            snprintf(out_path, out_size, rel_patterns[i], dir, filename);
            if (file_exists(out_path)) return true;
        }
    }

    snprintf(out_path, out_size, "%s/symbian/%s", BB5_DATADIR, filename);
    if (file_exists(out_path)) return true;

    snprintf(out_path, out_size, "%s/%s", BB5_DATADIR, filename);
    return file_exists(out_path);
}

uint8_t *symbian_read_file(const char *path, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);

    uint8_t *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t n = (sz > 0) ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (n != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[n] = '\0';
    if (out_size) *out_size = n;
    return buf;
}

bool symbian_write_file(const char *path, const uint8_t *data, size_t size) {
    char *copy = strdup(path);
    if (copy) {
        char *dir = dirname(copy);
        if (dir && *dir && strcmp(dir, ".") != 0) {
            symbian_mkdir_p(dir);
        }
        free(copy);
    }

    FILE *f = fopen(path, "wb");
    if (!f) return false;
    size_t n = (size > 0) ? fwrite(data, 1, size, f) : 0;
    bool ok = (n == size) && (fflush(f) == 0);
    if (fclose(f) != 0) ok = false;
    return ok;
}

bool symbian_mkdir_p(const char *path) {
    if (!path || !*path) return false;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return false;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return false;
            *p = '/';
        }
    }
    return mkdir(tmp, 0755) == 0 || errno == EEXIST;
}
