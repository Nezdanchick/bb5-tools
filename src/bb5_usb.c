/*
 * bb5-tools — Universal Nokia BB5 USB Transport & Protocol Layer
 * Dynamic enumeration & auto-detection across all BB5 devices
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bb5_common.h"
#include "bb5_platform.h"

int bb5_usb_connect(bb5_context_t *ctx, bool force_dead_mode)
{
    int r = libusb_init(&ctx->ctx);
    if (r < 0) {
        fprintf(stderr, "[!] libusb_init failed: %s\n", libusb_error_name(r));
        return -1;
    }

    ctx->dead_mode = force_dead_mode;
    ctx->handle = NULL;
    ctx->device = NULL;

    libusb_device **devs;
    ssize_t cnt = libusb_get_device_list(ctx->ctx, &devs);
    if (cnt < 0) {
        fprintf(stderr, "[!] Failed to get USB device list\n");
        libusb_exit(ctx->ctx);
        ctx->ctx = NULL;
        return -1;
    }

    libusb_device *found_dev = NULL;
    struct libusb_device_descriptor found_desc;

    /* If user passed --device <query>, resolve device target first */
    const bb5_device_desc_t *target_desc = NULL;
    if (ctx->manual_device[0] != '\0' && strcasecmp(ctx->manual_device, "auto") != 0) {
        target_desc = bb5_find_device_by_name(ctx->manual_device);
        if (target_desc) {
            printf("[*] Target device explicitly set to: %s (%s)\n", target_desc->name, target_desc->rm_code);
        } else {
            printf("[*] Custom target device query: '%s'\n", ctx->manual_device);
        }
    }

    for (ssize_t i = 0; i < cnt; i++) {
        struct libusb_device_descriptor desc;
        int res = libusb_get_device_descriptor(devs[i], &desc);
        if (res < 0) continue;

        if (desc.idVendor == NOKIA_VENDOR_ID) {
            /* If dead_mode requested, prioritize PID 0x0105 */
            if (force_dead_mode && (desc.idProduct == DEFAULT_PID_FLASH_DEAD || (target_desc && desc.idProduct == target_desc->pid_flash))) {
                found_dev = devs[i];
                found_desc = desc;
                break;
            }

            /* If target descriptor PID is specified, prioritize matching PID */
            if (!force_dead_mode && target_desc && (desc.idProduct == target_desc->pid_normal || desc.idProduct == target_desc->pid_flash)) {
                found_dev = devs[i];
                found_desc = desc;
                break;
            }

            /* Otherwise take first Nokia device found */
            if (!found_dev) {
                found_dev = devs[i];
                found_desc = desc;
                if (!target_desc && !force_dead_mode) break;
            }
        }
    }

    if (!found_dev) {
        fprintf(stderr, "[!] No Nokia BB5 device detected on USB (Vendor ID 0x%04X).\n"
                        "    Make sure the phone is connected via USB cable and set to 'PC Suite' mode.\n",
                        NOKIA_VENDOR_ID);
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx->ctx);
        ctx->ctx = NULL;
        return -1;
    }

    r = libusb_open(found_dev, &ctx->handle);
    if (r < 0 || !ctx->handle) {
        fprintf(stderr, "[!] Found Nokia device (PID: 0x%04X) but could not open it: %s\n"
                        "    Ensure you have proper udev permissions (e.g. run with sudo or add udev rule).\n",
                found_desc.idProduct, libusb_error_name(r));
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx->ctx);
        ctx->ctx = NULL;
        return -1;
    }

    ctx->vid = found_desc.idVendor;
    ctx->pid = found_desc.idProduct;
    ctx->dead_mode = (ctx->pid == DEFAULT_PID_FLASH_DEAD);

    /* Read product descriptor string */
    char prod_str[128] = {0};
    if (found_desc.iProduct > 0) {
        libusb_get_string_descriptor_ascii(ctx->handle, found_desc.iProduct, (unsigned char *)prod_str, sizeof(prod_str));
    }
    snprintf(ctx->product_string, sizeof(ctx->product_string), "%s", prod_str);

    /* Free device list */
    libusb_free_device_list(devs, 1);

    /* Identify device from database */
    if (target_desc) {
        ctx->device = target_desc;
    } else {
        ctx->device = bb5_find_device_by_pid(ctx->pid);
        if (!ctx->device && prod_str[0] != '\0') {
            ctx->device = bb5_find_device_by_name(prod_str);
        }
    }

    if (ctx->verbose) {
        printf("[+] Connected to Nokia device:\n");
        printf("    USB VID:PID  : 0x%04X:0x%04X\n", ctx->vid, ctx->pid);
        if (ctx->product_string[0] != '\0') {
            printf("    USB Product  : %s\n", ctx->product_string);
        }
        if (ctx->device) {
            printf("    Model        : %s (%s)\n", ctx->device->name, ctx->device->rm_code);
            printf("    Architecture : %s | PMIC: %s\n", bb5_chipset_name(ctx->device->chipset), bb5_pmic_name(ctx->device->pmic));
            printf("    Specs        : RAM: %u MB | Display: %ux%u (%s)\n",
                   ctx->device->ram_size_mb, ctx->device->disp_w, ctx->device->disp_h,
                   ctx->device->has_qwerty ? "Full QWERTY" : "Numeric/Touch");
        } else {
            printf("    Model        : Generic BB5 Device (PID 0x%04X)\n", ctx->pid);
        }
        printf("    Mode         : %s\n\n", ctx->dead_mode ? "FLASH / DEAD" : "NORMAL / PC SUITE");
    }

    return 0;
}

void bb5_usb_disconnect(bb5_context_t *ctx)
{
    if (ctx->handle) {
        libusb_close(ctx->handle);
        ctx->handle = NULL;
    }
    if (ctx->ctx) {
        libusb_exit(ctx->ctx);
        ctx->ctx = NULL;
    }
}
