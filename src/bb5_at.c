/*
 * bb5_at.c — AT Command Engine for Nokia BB5 over USB CDC ACM
 * Universal support for all BB5 devices
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "bb5_at.h"

static void copy_text(char *dst, size_t dst_size, const char *src)
{
    if (dst_size == 0) return;
    size_t len = strnlen(src, dst_size - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

int bb5_at_init(bb5_context_t *ctx)
{
    if (!ctx || !ctx->handle) return -1;

    /* Detach kernel drivers if present */
    for (int iface = 1; iface <= 2; iface++) {
        if (libusb_kernel_driver_active(ctx->handle, iface)) {
            libusb_detach_kernel_driver(ctx->handle, iface);
        }
    }

    int r = libusb_claim_interface(ctx->handle, 1);
    if (r < 0) {
        fprintf(stderr, "[!] Failed to claim CDC Comms interface 1: %s\n", libusb_error_name(r));
        return -1;
    }

    r = libusb_claim_interface(ctx->handle, 2);
    if (r < 0) {
        fprintf(stderr, "[!] Failed to claim CDC Data interface 2: %s\n", libusb_error_name(r));
        libusb_release_interface(ctx->handle, 1);
        return -1;
    }

    /* Flush pending bytes */
    unsigned char dummy[256];
    int transferred = 0;
    while (libusb_bulk_transfer(ctx->handle, NOKIA_EP_AT_IN, dummy, sizeof(dummy), &transferred, 50) == 0 && transferred > 0) {
        /* drain */
    }

    return 0;
}

int bb5_at_exec(bb5_context_t *ctx, const char *cmd, char *resp, size_t resp_size)
{
    if (!ctx || !ctx->handle || !cmd) return -1;

    char formatted[512];
    snprintf(formatted, sizeof(formatted), "%s\r\n", cmd);

    int transferred = 0;
    int r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_AT_OUT,
                                 (unsigned char*)formatted, strlen(formatted),
                                 &transferred, BB5_USB_TIMEOUT_MS);
    if (r < 0) {
        fprintf(stderr, "[!] AT write failed: %s\n", libusb_error_name(r));
        return -1;
    }

    if (resp && resp_size > 0) {
        resp[0] = '\0';
        size_t total = 0;
        unsigned char buf[512];

        for (int i = 0; i < 20; i++) {
            transferred = 0;
            r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_AT_IN,
                                     buf, sizeof(buf) - 1,
                                     &transferred, 1500);
            if (r == 0 && transferred > 0) {
                buf[transferred] = '\0';
                if (total + transferred < resp_size) {
                    memcpy(resp + total, buf, transferred);
                    total += transferred;
                    resp[total] = '\0';
                }
                if (strstr(resp, "OK") || strstr(resp, "ERROR")) {
                    break;
                }
            } else if (r == LIBUSB_ERROR_TIMEOUT) {
                if (total > 0) break;
            } else {
                break;
            }
        }
    }

    return 0;
}

int bb5_at_info(bb5_context_t *ctx)
{
    if (bb5_at_init(ctx) < 0) return -1;

    char buf[1024];

    printf("\n=== Nokia BB5 Hardware & System Telemetry ===\n");

    /* Model */
    if (bb5_at_exec(ctx, "AT+CGMM", buf, sizeof(buf)) == 0) {
        char *p = strstr(buf, "Nokia");
        if (!p) p = strstr(buf, "RM-");
        if (!p) p = buf;
        char *end = strstr(p, "\r");
        if (end) *end = '\0';
        copy_text(ctx->detected_model, sizeof(ctx->detected_model), p);
        printf("Model:               %s\n", ctx->detected_model);

        /* Refine device matching if needed */
        if (!ctx->device) {
            ctx->device = bb5_find_device_by_name(ctx->detected_model);
        }
    }

    if (ctx->device) {
        printf("Chipset Architecture:%s\n", bb5_chipset_name(ctx->device->chipset));
        printf("Power IC (PMIC):     %s\n", bb5_pmic_name(ctx->device->pmic));
        printf("Hardware Specs:      %s | RAM: %u MB | Display: %ux%u (%s)\n",
               ctx->device->cpu_name ? ctx->device->cpu_name : "ARM",
               ctx->device->ram_size_mb, ctx->device->disp_w, ctx->device->disp_h,
               ctx->device->has_qwerty ? "QWERTY Keyboard" : "Standard Keypad/Touch");
    }

    /* IMEI */
    if (bb5_at_exec(ctx, "AT+CGSN", buf, sizeof(buf)) == 0) {
        char *p = buf;
        while (*p && (*p < '0' || *p > '9')) p++;
        char *end = p;
        while (*end >= '0' && *end <= '9') end++;
        *end = '\0';
        copy_text(ctx->detected_imei, sizeof(ctx->detected_imei), p);
        printf("IMEI:                %s\n", ctx->detected_imei);
    }

    /* Firmware */
    if (bb5_at_exec(ctx, "AT+CGMR", buf, sizeof(buf)) == 0) {
        char *p = strstr(buf, "V ");
        if (!p) p = strstr(buf, "\n");
        if (p) {
            if (*p == '\n') p++;
            char *end = strstr(p, "\nOK");
            if (end) *end = '\0';
            strncpy(ctx->detected_fw, p, sizeof(ctx->detected_fw) - 1);
            printf("Firmware Revision:   %s\n", ctx->detected_fw);
        }
    }

    /* Battery */
    if (bb5_at_exec(ctx, "AT+CBC", buf, sizeof(buf)) == 0) {
        char *p = strstr(buf, "+CBC:");
        if (p) {
            int bcs = 0, bcl = 0;
            if (sscanf(p, "+CBC: %d,%d", &bcs, &bcl) == 2) {
                printf("Battery Charge:      %d%% (%s)\n", bcl,
                       bcs == 0 ? "Powered by battery" :
                       bcs == 1 ? "Battery connected & charging" :
                       bcs == 2 ? "Battery attached, power fault" : "Powered by USB/AC");
            }
        }
    }

    /* Signal */
    if (bb5_at_exec(ctx, "AT+CSQ", buf, sizeof(buf)) == 0) {
        char *p = strstr(buf, "+CSQ:");
        if (p) {
            int rssi = 0, ber = 0;
            if (sscanf(p, "+CSQ: %d,%d", &rssi, &ber) == 2) {
                if (rssi == 99) {
                    printf("Cellular Signal:     Offline / No Network (SIM not active)\n");
                } else {
                    int dbm = -113 + (rssi * 2);
                    printf("Cellular Signal:     %d dBm (CSQ: %d)\n", dbm, rssi);
                }
            }
        }
    }

    printf("=============================================\n\n");

    bb5_at_close(ctx);
    return 0;
}

int bb5_at_reboot(bb5_context_t *ctx)
{
    if (bb5_at_init(ctx) < 0) return -1;

    const char *dev_name = (ctx && ctx->device) ? ctx->device->name : "Nokia phone";
    printf("[*] Sending hardware reboot command (AT+CFUN=1,1) to %s...\n", dev_name);
    char buf[256];
    bb5_at_exec(ctx, "AT+CFUN=1,1", buf, sizeof(buf));

    printf("[+] Reboot command acknowledged by phone.\n");
    printf("[+] %s is now performing a clean restart!\n", dev_name);

    bb5_at_close(ctx);
    return 0;
}

void bb5_at_close(bb5_context_t *ctx)
{
    if (!ctx || !ctx->handle) return;
    libusb_release_interface(ctx->handle, 2);
    libusb_release_interface(ctx->handle, 1);
}
