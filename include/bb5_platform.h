/*
 * bb5-tools — Nokia BB5 Universal Platform & Hardware Database
 * Supports RAP3G, RAP3GS, RAPIDO, RAPUYAMA, PEARL chipsets
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifndef BB5_PLATFORM_H
#define BB5_PLATFORM_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>

typedef enum {
    BB5_CHIPSET_UNKNOWN = 0,
    BB5_CHIPSET_RAP3G,      /* ARM926EJ-S @ 220 MHz (Tahvo / Retu) */
    BB5_CHIPSET_RAP3GS,     /* ARM926EJ-S @ 369 MHz (Tahvo / Retu or Betty / Avilma) */
    BB5_CHIPSET_RAPIDO,     /* ARM1136JF-S @ 369/434 MHz (Betty / Avilma) */
    BB5_CHIPSET_RAPUYAMA,   /* ARM1176JZF-S @ 600 MHz (Gazoo v3.5) */
    BB5_CHIPSET_PEARL,      /* ARM1176JZF-S @ 680 MHz (Pearl PMIC) */
} bb5_chipset_type_t;

typedef enum {
    BB5_PMIC_UNKNOWN = 0,
    BB5_PMIC_RETU_TAHVO,
    BB5_PMIC_BETTY_AVILMA,
    BB5_PMIC_GAZOO,
    BB5_PMIC_PEARL,
} bb5_pmic_type_t;

typedef struct {
    const char          *name;
    const char          *rm_code;
    uint16_t             pid_normal;
    uint16_t             pid_flash;
    bb5_chipset_type_t   chipset;
    bb5_pmic_type_t      pmic;
    const char          *cpu_name;
    uint32_t             ram_size_mb;
    uint16_t             disp_w;
    uint16_t             disp_h;
    bool                 has_qwerty;
    bool                 has_optical_navikey;
} bb5_device_desc_t;

static const bb5_device_desc_t BB5_SUPPORTED_DEVICES[] = {
    /* RAPUYAMA Family (ARM1176 600 MHz + Gazoo PMIC) */
    { "Nokia E72",          "RM-530", 0x0223, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 128, 320, 240, true,  true  },
    { "Nokia E72 (US)",     "RM-529", 0x0223, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 128, 320, 240, true,  true  },
    { "Nokia E52",          "RM-469", 0x01EB, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 128, 240, 320, false, false },
    { "Nokia E5-00",        "RM-632", 0x0374, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 256, 320, 240, true,  false },
    { "Nokia 6700 classic", "RM-470", 0x0205, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 64,  240, 320, false, false },
    { "Nokia 6720 classic", "RM-424", 0x01E4, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 128, 240, 320, false, false },
    { "Nokia C5-00",        "RM-645", 0x02FB, 0x0105, BB5_CHIPSET_RAPUYAMA, BB5_PMIC_GAZOO,        "ARM1176JZF-S @ 600MHz", 128, 240, 320, false, false },

    /* RAPIDO Family (ARM1136 369/434 MHz + Betty/Avilma) */
    { "Nokia 5800 Xpress",  "RM-356", 0x0154, 0x0105, BB5_CHIPSET_RAPIDO,   BB5_PMIC_BETTY_AVILMA, "ARM1136JF-S @ 434MHz",  128, 640, 360, false, false },
    { "Nokia N97",          "RM-505", 0x0265, 0x0105, BB5_CHIPSET_RAPIDO,   BB5_PMIC_BETTY_AVILMA, "ARM1136JF-S @ 434MHz",  128, 640, 360, true,  false },
    { "Nokia N97 mini",     "RM-555", 0x02B3, 0x0105, BB5_CHIPSET_RAPIDO,   BB5_PMIC_BETTY_AVILMA, "ARM1136JF-S @ 434MHz",  128, 640, 360, true,  false },
    { "Nokia 5230",         "RM-588", 0x028F, 0x0105, BB5_CHIPSET_RAPIDO,   BB5_PMIC_BETTY_AVILMA, "ARM1136JF-S @ 434MHz",  128, 640, 360, false, false },
    { "Nokia X6-00",        "RM-559", 0x02C4, 0x0105, BB5_CHIPSET_RAPIDO,   BB5_PMIC_BETTY_AVILMA, "ARM1136JF-S @ 434MHz",  128, 640, 360, false, false },
    { "Nokia E75",          "RM-412", 0x0164, 0x0105, BB5_CHIPSET_RAPIDO,   BB5_PMIC_BETTY_AVILMA, "ARM1136JF-S @ 369MHz",  128, 240, 320, true,  false },

    /* RAP3GS Family (ARM926EJ-S 369 MHz) */
    { "Nokia E71",          "RM-244", 0x002D, 0x0105, BB5_CHIPSET_RAP3GS,   BB5_PMIC_BETTY_AVILMA, "ARM926EJ-S @ 369MHz",   128, 320, 240, true,  false },
    { "Nokia E66",          "RM-343", 0x00E2, 0x0105, BB5_CHIPSET_RAP3GS,   BB5_PMIC_BETTY_AVILMA, "ARM926EJ-S @ 369MHz",   128, 240, 320, false, false },
    { "Nokia E63",          "RM-437", 0x0178, 0x0105, BB5_CHIPSET_RAP3GS,   BB5_PMIC_BETTY_AVILMA, "ARM926EJ-S @ 369MHz",   128, 320, 240, true,  false },
    { "Nokia 6120 classic", "RM-243", 0x0017, 0x0105, BB5_CHIPSET_RAP3GS,   BB5_PMIC_BETTY_AVILMA, "ARM926EJ-S @ 369MHz",   64,  240, 320, false, false },
    { "Nokia N82",          "RM-313", 0x006E, 0x0105, BB5_CHIPSET_RAP3GS,   BB5_PMIC_BETTY_AVILMA, "ARM926EJ-S @ 369MHz",   128, 240, 320, false, false },
    { "Nokia N95 8GB",      "RM-320", 0x002E, 0x0105, BB5_CHIPSET_RAP3GS,   BB5_PMIC_BETTY_AVILMA, "ARM926EJ-S @ 369MHz",   128, 240, 320, false, false },

    /* RAP3G Family (ARM926EJ-S 220 MHz + Retu/Tahvo) */
    { "Nokia N95",          "RM-159", 0x04F0, 0x0105, BB5_CHIPSET_RAP3G,    BB5_PMIC_RETU_TAHVO,   "ARM926EJ-S @ 220MHz",   64,  240, 320, false, false },
    { "Nokia N73",          "RM-133", 0x0474, 0x0105, BB5_CHIPSET_RAP3G,    BB5_PMIC_RETU_TAHVO,   "ARM926EJ-S @ 220MHz",   64,  240, 320, false, false },
    { "Nokia N70",          "RM-84",  0x0424, 0x0105, BB5_CHIPSET_RAP3G,    BB5_PMIC_RETU_TAHVO,   "ARM926EJ-S @ 220MHz",   32,  176, 208, false, false },
    { "Nokia E50",          "RM-170", 0x0428, 0x0105, BB5_CHIPSET_RAP3G,    BB5_PMIC_RETU_TAHVO,   "ARM926EJ-S @ 220MHz",   32,  240, 320, false, false },

    /* PEARL Family (ARM1176 680 MHz + Pearl PMIC) */
    { "Nokia N8-00",        "RM-596", 0x0335, 0x0105, BB5_CHIPSET_PEARL,    BB5_PMIC_PEARL,        "ARM1176JZF-S @ 680MHz", 256, 640, 360, false, false },
    { "Nokia C7-00",        "RM-675", 0x03C5, 0x0105, BB5_CHIPSET_PEARL,    BB5_PMIC_PEARL,        "ARM1176JZF-S @ 680MHz", 256, 640, 360, false, false },
    { "Nokia E7-00",        "RM-626", 0x0338, 0x0105, BB5_CHIPSET_PEARL,    BB5_PMIC_PEARL,        "ARM1176JZF-S @ 680MHz", 256, 640, 360, true,  false },

    { NULL, NULL, 0, 0, BB5_CHIPSET_UNKNOWN, BB5_PMIC_UNKNOWN, NULL, 0, 0, 0, false, false }
};

/* Get chipset family string */
static inline const char *bb5_chipset_name(bb5_chipset_type_t c) {
    switch (c) {
        case BB5_CHIPSET_RAPUYAMA: return "RAPUYAMA (ARM1176 600MHz)";
        case BB5_CHIPSET_RAPIDO:   return "RAPIDO (ARM1136 369/434MHz)";
        case BB5_CHIPSET_RAP3GS:   return "RAP3GS (ARM926 369MHz)";
        case BB5_CHIPSET_RAP3G:    return "RAP3G (ARM926 220MHz)";
        case BB5_CHIPSET_PEARL:    return "PEARL (ARM1176 680MHz)";
        default:                   return "Generic BB5 Platform";
    }
}

/* Get PMIC name string */
static inline const char *bb5_pmic_name(bb5_pmic_type_t p) {
    switch (p) {
        case BB5_PMIC_GAZOO:        return "Gazoo v3.5";
        case BB5_PMIC_BETTY_AVILMA: return "Betty / Avilma";
        case BB5_PMIC_RETU_TAHVO:   return "Tahvo / Retu";
        case BB5_PMIC_PEARL:        return "Pearl PMIC";
        default:                    return "Unknown PMIC";
    }
}

/* Match device by PID or RM code */
static inline const bb5_device_desc_t *bb5_find_device_by_pid(uint16_t pid) {
    for (int i = 0; BB5_SUPPORTED_DEVICES[i].name != NULL; i++) {
        if (BB5_SUPPORTED_DEVICES[i].pid_normal == pid ||
            (BB5_SUPPORTED_DEVICES[i].pid_flash == pid && pid != 0)) {
            return &BB5_SUPPORTED_DEVICES[i];
        }
    }
    return NULL;
}

static inline const bb5_device_desc_t *bb5_find_device_by_rm(const char *rm) {
    if (!rm) return NULL;
    for (int i = 0; BB5_SUPPORTED_DEVICES[i].name != NULL; i++) {
        if (strstr(rm, BB5_SUPPORTED_DEVICES[i].rm_code) != NULL) {
            return &BB5_SUPPORTED_DEVICES[i];
        }
    }
    return NULL;
}

static inline const bb5_device_desc_t *bb5_find_device_by_name(const char *query) {
    if (!query) return NULL;
    for (int i = 0; BB5_SUPPORTED_DEVICES[i].name != NULL; i++) {
        if (strcasestr(BB5_SUPPORTED_DEVICES[i].name, query) != NULL ||
            strcasestr(BB5_SUPPORTED_DEVICES[i].rm_code, query) != NULL) {
            return &BB5_SUPPORTED_DEVICES[i];
        }
    }
    return NULL;
}

#endif /* BB5_PLATFORM_H */
