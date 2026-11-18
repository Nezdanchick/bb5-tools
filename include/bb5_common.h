/*
 * bb5-tools — Common definitions, constants and structures
 * Universal Nokia BB5 Support (RAP3G, RAP3GS, RAPIDO, RAPUYAMA, PEARL)
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_COMMON_H
#define BB5_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <libusb-1.0/libusb.h>
#include "bb5_platform.h"

#define NOKIA_VENDOR_ID         0x0421
#define DEFAULT_PID_NORMAL      0x0223
#define DEFAULT_PID_FLASH_DEAD  0x0105

#define PHONET_MEDIA_TYPE       0x1B
#define PHONET_DEV_HOST         0x00
#define PHONET_DEV_CMT          0x60
#define PHONET_DEV_APE          0x6C

#define PHONET_RES_FLASH        0x15
#define PHONET_RES_COMM         0x0A
#define PHONET_RES_DEBUG_PIPE   0x22

/* Standard USB Endpoints for Nokia BB5 */
#define NOKIA_EP_AT_OUT         0x02
#define NOKIA_EP_AT_IN          0x84
#define NOKIA_EP_OBEX_OUT       0x05
#define NOKIA_EP_OBEX_IN        0x88
#define NOKIA_EP_PHONET_OUT     0x07
#define NOKIA_EP_PHONET_IN      0x8A
#define NOKIA_EP_FLASH_OUT      0x01
#define NOKIA_EP_FLASH_IN       0x81

#define BB5_USB_TIMEOUT_MS      5000
#define BB5_CHUNK_SIZE          0x10000 /* 64 KB */

/* Physical RAM addresses for BB5 (64MB/128MB/256MB) */
#define BB5_RAM_PHYS_BASE       0x80000000ULL

/* Persistent RAM Console (ramoops / pstore) reserved region at top of RAM */
#define RAMOOPS_PHYS_ADDR       0x87F00000ULL
#define RAMOOPS_SIZE            (1 * 1024 * 1024ULL) /* 1 MB */

/* Display buffer address in VRFB aperture */
#define NOKIA_VRFB_BASE         0x10000000ULL
#define SIMPLEFB_PHYS_ADDR      0x100DA000ULL

typedef struct {
    libusb_context           *ctx;
    libusb_device_handle     *handle;
    bool                     dead_mode;
    bool                     authenticated;
    int                      verbose;
    uint32_t                 obex_conn_id;
    bool                     obex_has_conn_id;

    /* Hardware & Platform detection */
    const bb5_device_desc_t  *device;
    char                     manual_device[64];
    uint16_t                 vid;
    uint16_t                 pid;
    char                     product_string[128];
    char                     detected_model[64];
    char                     detected_rm[32];
    char                     detected_imei[32];
    char                     detected_fw[64];
} bb5_context_t;

int bb5_usb_connect(bb5_context_t *ctx, bool force_dead_mode);
void bb5_usb_disconnect(bb5_context_t *ctx);
void bb5_detect_device_info(bb5_context_t *ctx);

#endif /* BB5_COMMON_H */
