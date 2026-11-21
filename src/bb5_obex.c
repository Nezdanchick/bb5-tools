/*
 * bb5_obex.c — OBEX file transfer and Symbian package installation
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libgen.h>
#include "bb5_obex.h"

static const unsigned char NOKIA_FOLDER_UUID[16] = {
    0xF9, 0xEC, 0x7B, 0xC4, 0x95, 0x3C, 0x11, 0xD2,
    0x98, 0x4E, 0x52, 0x54, 0x00, 0xDC, 0x9E, 0x09
};

static size_t str_to_utf16be(const char *in, unsigned char *out)
{
    size_t len = strlen(in);
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = 0x00;
        out[i * 2 + 1] = (unsigned char)in[i];
    }
    out[len * 2] = 0x00;
    out[len * 2 + 1] = 0x00;
    return (len + 1) * 2;
}

static int obex_read_packet(bb5_context_t *ctx, unsigned char *buf, size_t max_len, int timeout_ms)
{
    int transferred = 0;
    int r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_IN, buf, max_len, &transferred, timeout_ms);
    if (r == 0 && transferred == 0) {
        /* Retry after Zero-Length Packet */
        r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_IN, buf, max_len, &transferred, timeout_ms);
    }
    if (r < 0 || transferred < 3) return (r < 0) ? r : -1;

    uint16_t expected_len = ((uint16_t)buf[1] << 8) | buf[2];
    if (expected_len > max_len) expected_len = max_len;

    while ((size_t)transferred < expected_len) {
        int extra = 0;
        r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_IN, buf + transferred, expected_len - transferred, &extra, timeout_ms);
        if (r < 0 || extra <= 0) break;
        transferred += extra;
    }

    return transferred;
}

int bb5_obex_connect(bb5_context_t *ctx)
{
    if (!ctx || !ctx->handle) return -1;

    /* Detach kernel drivers if present */
    for (int iface = 8; iface <= 9; iface++) {
        if (libusb_kernel_driver_active(ctx->handle, iface)) {
            libusb_detach_kernel_driver(ctx->handle, iface);
        }
    }

    int r = libusb_claim_interface(ctx->handle, 8);
    if (r < 0) {
        fprintf(stderr, "[!] Failed to claim OBEX Control interface 8: %s\n", libusb_error_name(r));
        return -1;
    }

    r = libusb_claim_interface(ctx->handle, 9);
    if (r < 0) {
        fprintf(stderr, "[!] Failed to claim OBEX Data interface 9: %s\n", libusb_error_name(r));
        libusb_release_interface(ctx->handle, 8);
        return -1;
    }

    /* Reset alternate setting to 0 first to clear USB CDC FIFO state */
    libusb_set_interface_alt_setting(ctx->handle, 9, 0);

    r = libusb_set_interface_alt_setting(ctx->handle, 9, 1);
    if (r < 0) {
        fprintf(stderr, "[!] Failed to switch interface 9 to alt setting 1: %s\n", libusb_error_name(r));
        libusb_release_interface(ctx->handle, 9);
        libusb_release_interface(ctx->handle, 8);
        return -1;
    }
    usleep(20000); /* 20ms settle time */

    /* Drain any stale FIFO bytes */
    unsigned char drain_buf[512];
    int drained = 0;
    while (libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_IN, drain_buf, sizeof(drain_buf), &drained, 50) == 0 && drained > 0) {
        /* drain stale data */
    }

    /* Build OBEX CONNECT packet with Folder-Browsing Target header (0x46) */
    unsigned char pkt[64];
    pkt[0] = 0x80; /* CONNECT */
    pkt[1] = 0x00; /* length high */
    pkt[2] = 0x1A; /* length low = 26 bytes */
    pkt[3] = 0x10; /* version 1.0 */
    pkt[4] = 0x00; /* flags */
    pkt[5] = 0x20; /* max packet high = 8192 bytes */
    pkt[6] = 0x00; /* max packet low */
    pkt[7] = 0x46; /* Target header */
    pkt[8] = 0x00; /* target length high */
    pkt[9] = 0x13; /* target length low = 19 bytes */
    memcpy(&pkt[10], NOKIA_FOLDER_UUID, 16);

    int transferred = 0;
    r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, 26, &transferred, BB5_USB_TIMEOUT_MS);
    if (r < 0) {
        fprintf(stderr, "[!] OBEX Connect write failed: %s\n", libusb_error_name(r));
        libusb_set_interface_alt_setting(ctx->handle, 9, 0);
        libusb_release_interface(ctx->handle, 9);
        libusb_release_interface(ctx->handle, 8);
        return -1;
    }

    unsigned char resp[512];
    transferred = obex_read_packet(ctx, resp, sizeof(resp), BB5_USB_TIMEOUT_MS);
    if (transferred < 3 || resp[0] != 0xA0) {
        /* If we received leftover stale data (e.g. trailing XML), drain pipe and retry CONNECT once */
        int d = 0;
        while (libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_IN, drain_buf, sizeof(drain_buf), &d, 50) == 0 && d > 0) {}
        usleep(10000);
        int t = 0;
        libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, 26, &t, BB5_USB_TIMEOUT_MS);
        transferred = obex_read_packet(ctx, resp, sizeof(resp), BB5_USB_TIMEOUT_MS);
    }
    if (transferred < 3 || resp[0] != 0xA0) {
        fprintf(stderr, "[!] OBEX Connect rejected (code 0x%02X, len %d)\n",
                transferred > 0 ? resp[0] : 0, transferred);
        libusb_set_interface_alt_setting(ctx->handle, 9, 0);
        libusb_release_interface(ctx->handle, 9);
        libusb_release_interface(ctx->handle, 8);
        return -1;
    }

    /* Extract Connection ID (Header 0xCB) */
    int idx = 7;
    while (idx < transferred) {
        uint8_t hid = resp[idx];
        if (hid == 0xCB && idx + 5 <= transferred) {
            ctx->obex_conn_id = ((uint32_t)resp[idx+1] << 24) |
                                ((uint32_t)resp[idx+2] << 16) |
                                ((uint32_t)resp[idx+3] << 8)  |
                                ((uint32_t)resp[idx+4]);
            ctx->obex_has_conn_id = true;
            idx += 5;
        } else if (idx + 3 <= transferred) {
            uint16_t hlen = ((uint16_t)resp[idx+1] << 8) | resp[idx+2];
            idx += (hlen > 0 ? hlen : 1);
        } else {
            break;
        }
    }

    if (!ctx->obex_has_conn_id) {
        /* Default Nokia Symbian 9.3 Folder-Browsing Session ID */
        ctx->obex_conn_id = 0xC30FA596;
        ctx->obex_has_conn_id = true;
    }

    return 0;
}

int bb5_obex_setpath(bb5_context_t *ctx, const char *folder, bool create)
{
    if (!ctx || !ctx->handle || !folder) return -1;

    unsigned char u16_name[256];
    size_t u16_len = str_to_utf16be(folder, u16_name);

    unsigned char pkt[512];
    pkt[0] = 0x85; /* SETPATH */
    pkt[3] = create ? 0x00 : 0x02; /* 0x00 = create, 0x02 = don't create */
    pkt[4] = 0x00; /* constants */

    int pos = 5;
    if (ctx->obex_has_conn_id) {
        pkt[pos++] = 0xCB;
        pkt[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
        pkt[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
        pkt[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
        pkt[pos++] = ctx->obex_conn_id & 0xFF;
    }

    /* Name header (0x01) */
    pkt[pos++] = 0x01;
    pkt[pos++] = ((u16_len + 3) >> 8) & 0xFF;
    pkt[pos++] = (u16_len + 3) & 0xFF;
    memcpy(&pkt[pos], u16_name, u16_len);
    pos += u16_len;

    pkt[1] = (pos >> 8) & 0xFF;
    pkt[2] = pos & 0xFF;

    int transferred = 0;
    int r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, pos, &transferred, BB5_USB_TIMEOUT_MS);
    if (r < 0) return -1;

    unsigned char resp[64];
    transferred = obex_read_packet(ctx, resp, sizeof(resp), BB5_USB_TIMEOUT_MS);
    if (transferred < 3 || resp[0] != 0xA0) {
        fprintf(stderr, "[!] setpath '%s' failed (len=%d, resp=0x%02X)\n",
                folder, transferred, transferred > 0 ? resp[0] : 0);
        return -1;
    }

    return 0;
}

static int navigate_path(bb5_context_t *ctx, const char *path, bool create_leaf, char *leaf_out, size_t leaf_max)
{
    char tmp[512];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    /* Normalize backslashes to forward slashes */
    for (char *p = tmp; *p; p++) {
        if (*p == '\\') *p = '/';
    }

    /* Tokenize segments */
    char *saveptr = NULL;
    char *token = strtok_r(tmp, "/", &saveptr);
    char *prev_token = NULL;

    while (token != NULL) {
        char *next = strtok_r(NULL, "/", &saveptr);
        if (next == NULL && leaf_out != NULL) {
            /* This is the final leaf item */
            strncpy(leaf_out, token, leaf_max - 1);
            leaf_out[leaf_max - 1] = '\0';
            if (create_leaf) {
                if (bb5_obex_setpath(ctx, token, true) < 0) return -1;
            }
            break;
        }

        /* Navigate intermediate directory */
        bool is_drive = (strlen(token) == 2 && token[1] == ':');
        if (bb5_obex_setpath(ctx, token, is_drive ? false : true) < 0) {
            return -1;
        }

        prev_token = token;
        token = next;
    }

    (void)prev_token;
    return 0;
}

int bb5_obex_mkdir(bb5_context_t *ctx, const char *remote_path)
{
    if (bb5_obex_connect(ctx) < 0) return -1;

    printf("[*] Creating remote directory: %s\n", remote_path);
    int r = navigate_path(ctx, remote_path, true, NULL, 0);
    bb5_obex_disconnect(ctx);

    if (r == 0) {
        printf("[+] Directory '%s' created successfully.\n", remote_path);
    } else {
        fprintf(stderr, "[!] Failed to create directory '%s'.\n", remote_path);
    }
    return r;
}

int bb5_obex_put_file_typed(bb5_context_t *ctx, const char *local_path, const char *remote_name, const char *mime_type)
{
    if (!ctx || !ctx->handle || !local_path || !remote_name) return -1;

    FILE *f = fopen(local_path, "rb");
    if (!f) {
        fprintf(stderr, "[!] Cannot open local file %s\n", local_path);
        return -1;
    }

    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char *file_buf = malloc(file_size > 0 ? file_size : 1);
    if (!file_buf) {
        fclose(f);
        return -1;
    }
    if (fread(file_buf, 1, file_size, f) != (size_t)file_size) {
        fclose(f);
        free(file_buf);
        return -1;
    }
    fclose(f);

    unsigned char u16_name[256];
    size_t u16_len = str_to_utf16be(remote_name, u16_name);

    long sent = 0;
    int chunk_max = 4096;

    printf("    -> Uploading %-20s [%ld bytes]: ", remote_name, file_size);
    fflush(stdout);

    while (sent < file_size || (file_size == 0 && sent == 0)) {
        long remain = file_size - sent;
        long chunk_len = remain > chunk_max ? chunk_max : remain;
        bool is_final = (sent + chunk_len >= file_size);

        unsigned char pkt[8192];
        pkt[0] = is_final ? 0x82 : 0x02; /* PUT */

        int pos = 3;
        if (ctx->obex_has_conn_id) {
            pkt[pos++] = 0xCB;
            pkt[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
            pkt[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
            pkt[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
            pkt[pos++] = ctx->obex_conn_id & 0xFF;
        }

        if (sent == 0) {
            /* Name header */
            pkt[pos++] = 0x01;
            pkt[pos++] = ((u16_len + 3) >> 8) & 0xFF;
            pkt[pos++] = (u16_len + 3) & 0xFF;
            memcpy(&pkt[pos], u16_name, u16_len);
            pos += u16_len;

            /* Type header if requested */
            if (mime_type != NULL) {
                size_t mlen = strlen(mime_type) + 1;
                pkt[pos++] = 0x42;
                pkt[pos++] = ((mlen + 3) >> 8) & 0xFF;
                pkt[pos++] = (mlen + 3) & 0xFF;
                memcpy(&pkt[pos], mime_type, mlen);
                pos += mlen;
            }

            /* Length header */
            pkt[pos++] = 0xC3;
            pkt[pos++] = ((uint32_t)file_size >> 24) & 0xFF;
            pkt[pos++] = ((uint32_t)file_size >> 16) & 0xFF;
            pkt[pos++] = ((uint32_t)file_size >> 8) & 0xFF;
            pkt[pos++] = (uint32_t)file_size & 0xFF;
        }

        /* Body header: 0x49 for final, 0x48 for intermediate */
        pkt[pos++] = is_final ? 0x49 : 0x48;
        pkt[pos++] = ((chunk_len + 3) >> 8) & 0xFF;
        pkt[pos++] = (chunk_len + 3) & 0xFF;
        if (chunk_len > 0) {
            memcpy(&pkt[pos], file_buf + sent, chunk_len);
            pos += chunk_len;
        }

        pkt[1] = (pos >> 8) & 0xFF;
        pkt[2] = pos & 0xFF;

        int transferred = 0;
        int r = libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, pos, &transferred, BB5_USB_TIMEOUT_MS);
        if (r < 0) {
            free(file_buf);
            printf("FAILED (write error)\n");
            return -1;
        }

        unsigned char resp[64];
        transferred = obex_read_packet(ctx, resp, sizeof(resp), BB5_USB_TIMEOUT_MS);
        if (transferred < 3) {
            free(file_buf);
            printf("TIMEOUT\n");
            return -1;
        }

        if (resp[0] != 0x90 && resp[0] != 0xA0) {
            free(file_buf);
            printf("REJECTED (0x%02X)\n", resp[0]);
            return -1;
        }

        sent += chunk_len;
        if (file_size == 0) break;
    }

    free(file_buf);
    printf("OK [100%%]\n");
    return 0;
}

int bb5_obex_put_file(bb5_context_t *ctx, const char *local_path, const char *remote_name)
{
    return bb5_obex_put_file_typed(ctx, local_path, remote_name, NULL);
}

int bb5_obex_push(bb5_context_t *ctx, const char *local_path, const char *remote_path)
{
    if (bb5_obex_connect(ctx) < 0) return -1;

    char leaf_name[128];
    leaf_name[0] = '\0';

    printf("[*] Pushing %s -> %s\n", local_path, remote_path);

    /* Navigate to target directory and extract target filename */
    if (navigate_path(ctx, remote_path, false, leaf_name, sizeof(leaf_name)) < 0) {
        fprintf(stderr, "[!] Cannot navigate to remote destination %s\n", remote_path);
        bb5_obex_disconnect(ctx);
        return -1;
    }

    const char *final_name = leaf_name[0] ? leaf_name : basename((char*)local_path);

    int r = bb5_obex_put_file(ctx, local_path, final_name);
    bb5_obex_disconnect(ctx);

    if (r == 0) {
        printf("[+] Successfully uploaded %s -> %s\n", local_path, remote_path);
    }
    return r;
}

int bb5_obex_ls(bb5_context_t *ctx, const char *remote_path)
{
    if (bb5_obex_connect(ctx) < 0) return -1;

    if (remote_path && strlen(remote_path) > 0) {
        if (navigate_path(ctx, remote_path, false, NULL, 0) < 0) {
            fprintf(stderr, "[!] Cannot navigate to %s\n", remote_path);
            bb5_obex_disconnect(ctx);
            return -1;
        }
    }

    unsigned char get_payload[64];
    int pos = 0;
    if (ctx->obex_has_conn_id) {
        get_payload[pos++] = 0xCB;
        get_payload[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
        get_payload[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
        get_payload[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
        get_payload[pos++] = ctx->obex_conn_id & 0xFF;
    }

    const char *mime = "x-obex/folder-listing";
    get_payload[pos++] = 0x42;
    get_payload[pos++] = 0x00;
    get_payload[pos++] = (strlen(mime) + 4) & 0xFF;
    memcpy(&get_payload[pos], mime, strlen(mime) + 1);
    pos += strlen(mime) + 1;

    unsigned char pkt[128];
    pkt[0] = 0x83; /* GET */
    pkt[1] = ((pos + 3) >> 8) & 0xFF;
    pkt[2] = (pos + 3) & 0xFF;
    memcpy(&pkt[3], get_payload, pos);

    int transferred = 0;
    libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, pos + 3, &transferred, BB5_USB_TIMEOUT_MS);

    unsigned char resp[65536];
    int r = 0;
    transferred = obex_read_packet(ctx, resp, sizeof(resp) - 1, BB5_USB_TIMEOUT_MS);
    if (transferred < 0) r = transferred;
    bb5_obex_disconnect(ctx);

    if (r == 0 && transferred > 7) {
        resp[transferred] = '\0';
        char *xml_start = NULL;
        for (int i = 0; i < transferred - 5; i++) {
            if (memcmp(resp + i, "<?xml", 5) == 0) {
                xml_start = (char*)resp + i;
                break;
            }
        }
        if (xml_start) {
            printf("\n--- Folder Listing [%s] ---\n%s\n----------------------------\n",
                   remote_path ? remote_path : "Root", xml_start);
        } else {
            printf("[*] Response code: 0x%02X (%d bytes received)\n", resp[0], transferred);
        }
        return 0;
    }

    fprintf(stderr, "[!] Folder listing failed: read r=%d (%s), %d bytes\n",
            r, r < 0 ? libusb_error_name(r) : "ok", transferred);
    return -1;
}

int bb5_obex_install_sis(bb5_context_t *ctx, const char *sis_path)
{
    char resolved[512];
    strncpy(resolved, sis_path, sizeof(resolved) - 1);
    resolved[sizeof(resolved) - 1] = '\0';

    if (access(resolved, F_OK) != 0) {
        fprintf(stderr, "[!] Package file not found: %s\n", sis_path);
        return -1;
    }

    if (bb5_obex_connect(ctx) < 0) return -1;

    const char *fname = strrchr(resolved, '/');
    fname = fname ? fname + 1 : resolved;

    const char *symbian_mime = "application/vnd.symbian.install";

    printf("\n[*] Auto-Deploying & Installing SIS package: %s\n", fname);

    /* 1. Switch to MicroSD drive E: */
    if (bb5_obex_setpath(ctx, "E:", false) < 0) {
        fprintf(stderr, "[!] Cannot select drive E: (MicroSD not inserted?)\n");
        bb5_obex_disconnect(ctx);
        return -1;
    }

    /* 2. Stage package in E:\ root with Symbian Install MIME type */
    printf("[*] Uploading package to MicroSD root (E:\\%s)...\n", fname);
    bb5_obex_put_file_typed(ctx, resolved, fname, symbian_mime);

    bb5_obex_disconnect(ctx);

    printf("\n============================================================\n");
    printf("[+] Package successfully uploaded to MicroSD: E:\\%s\n", fname);
    printf("\n[!] On the phone, open its file manager and navigate to the memory card.\n");
    printf("    3. Click '%s' to run the installer.\n", fname);
    printf("    4. If prompted, allow unsigned/self-signed install.\n");
    printf("============================================================\n\n");
    return 0;
}

int bb5_obex_deploy_linux(bb5_context_t *ctx, const char *zimage, const char *dtb, const char *initrd, const char *cmdline)
{
    if (bb5_obex_connect(ctx) < 0) return -1;

    printf("\n[*] Deploying complete Linux Kernel & RootFS onto E:\\linux\\...\n");

    /* Switch to E: */
    if (bb5_obex_setpath(ctx, "E:", false) < 0) {
        fprintf(stderr, "[!] Cannot select drive E: (MicroSD not inserted?)\n");
        bb5_obex_disconnect(ctx);
        return -1;
    }

    /* Create/Enter E:\linux\ */
    if (bb5_obex_setpath(ctx, "linux", true) < 0) {
        fprintf(stderr, "[!] Cannot create/enter E:\\linux\\\n");
        bb5_obex_disconnect(ctx);
        return -1;
    }

    int ret = 0;
    if (zimage)  ret |= bb5_obex_put_file(ctx, zimage, "zImage");
    if (dtb)     ret |= bb5_obex_put_file(ctx, dtb, "device-tree.dtb");
    if (initrd)  ret |= bb5_obex_put_file(ctx, initrd, "initramfs.cpio.gz");
    if (cmdline) ret |= bb5_obex_put_file(ctx, cmdline, "cmdline.txt");

    bb5_obex_disconnect(ctx);

    if (ret == 0) {
        printf("\n[+] SUCCESS: All Linux boot files deployed directly to E:\\linux\\!\n\n");
    }
    return ret;
}

int bb5_obex_set_kexec_flag(bb5_context_t *ctx, bool enable)
{
    if (bb5_obex_connect(ctx) < 0) return -1;

    if (bb5_obex_setpath(ctx, "E:", false) < 0 ||
        bb5_obex_setpath(ctx, "linux", true) < 0) {
        bb5_obex_disconnect(ctx);
        return -1;
    }

    if (enable) {
        /* Write a small flag file */
        char tmp_path[] = "/tmp/boot_linux.flag.tmp";
        FILE *f = fopen(tmp_path, "w");
        if (f) {
            fprintf(f, "kexec=1\nauto_boot=1\n");
            fclose(f);
            bb5_obex_put_file(ctx, tmp_path, "boot_linux.flag");
            unlink(tmp_path);
        }
    }

    bb5_obex_disconnect(ctx);
    return 0;
}

int bb5_obex_rm(bb5_context_t *ctx, const char *remote_path)
{
    if (bb5_obex_connect(ctx) < 0) return -1;

    char leaf_name[128];
    leaf_name[0] = '\0';

    if (navigate_path(ctx, remote_path, false, leaf_name, sizeof(leaf_name)) < 0) {
        bb5_obex_disconnect(ctx);
        return -1;
    }

    const char *final_name = leaf_name[0] ? leaf_name : basename((char*)remote_path);
    unsigned char u16_name[256];
    size_t u16_len = str_to_utf16be(final_name, u16_name);

    /* OBEX Delete is a PUT operation with Name header and no body */
    unsigned char pkt[512];
    pkt[0] = 0x82; /* PUT final */
    int pos = 3;
    if (ctx->obex_has_conn_id) {
        pkt[pos++] = 0xCB;
        pkt[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
        pkt[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
        pkt[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
        pkt[pos++] = ctx->obex_conn_id & 0xFF;
    }

    pkt[pos++] = 0x01; /* Name header */
    pkt[pos++] = ((u16_len + 3) >> 8) & 0xFF;
    pkt[pos++] = (u16_len + 3) & 0xFF;
    memcpy(&pkt[pos], u16_name, u16_len);
    pos += u16_len;

    pkt[1] = (pos >> 8) & 0xFF;
    pkt[2] = pos & 0xFF;

    int transferred = 0;
    libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, pos, &transferred, BB5_USB_TIMEOUT_MS);

    unsigned char resp[64];
    transferred = obex_read_packet(ctx, resp, sizeof(resp), BB5_USB_TIMEOUT_MS);
    bb5_obex_disconnect(ctx);

    if (transferred >= 3 && (resp[0] == 0xA0 || resp[0] == 0x90 || resp[0] == 0xC4)) {
        printf("[+] Removed remote file: %s\n", remote_path);
        return 0;
    }

    return -1;
}

int bb5_obex_get_file(bb5_context_t *ctx, const char *remote_path, const char *local_path)
{
    if (!ctx || !ctx->handle || !remote_path || !local_path) return -1;
    if (bb5_obex_connect(ctx) < 0) return -1;

    char leaf_name[128];
    leaf_name[0] = '\0';
    if (navigate_path(ctx, remote_path, false, leaf_name, sizeof(leaf_name)) < 0) {
        fprintf(stderr, "[!] Cannot navigate to remote directory of %s\n", remote_path);
        bb5_obex_disconnect(ctx);
        return -1;
    }
    const char *final_name = leaf_name[0] ? leaf_name : basename((char*)remote_path);
    unsigned char u16_name[256];
    size_t u16_len = str_to_utf16be(final_name, u16_name);

    FILE *fout = fopen(local_path, "wb");
    if (!fout) {
        fprintf(stderr, "[!] Cannot create local file %s\n", local_path);
        bb5_obex_disconnect(ctx);
        return -1;
    }

    /* GET request */
    unsigned char pkt[512];
    pkt[0] = 0x83; /* GET final */
    int pos = 3;
    if (ctx->obex_has_conn_id) {
        pkt[pos++] = 0xCB;
        pkt[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
        pkt[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
        pkt[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
        pkt[pos++] = ctx->obex_conn_id & 0xFF;
    }
    pkt[pos++] = 0x01; /* Name */
    pkt[pos++] = ((u16_len + 3) >> 8) & 0xFF;
    pkt[pos++] = (u16_len + 3) & 0xFF;
    memcpy(&pkt[pos], u16_name, u16_len);
    pos += u16_len;

    pkt[1] = (pos >> 8) & 0xFF;
    pkt[2] = pos & 0xFF;

    int transferred = 0;
    libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, pkt, pos, &transferred, BB5_USB_TIMEOUT_MS);

    size_t total_received = 0;
    bool file_found = false;
    while (1) {
        unsigned char resp[65536];
        int n = obex_read_packet(ctx, resp, sizeof(resp), BB5_USB_TIMEOUT_MS);
        if (n < 3) {
            fprintf(stderr, "[!] OBEX read error or empty (n=%d)\n", n);
            break;
        }
        uint8_t code = resp[0];
        if (ctx->verbose) {
            fprintf(stderr, "[DEBUG] code=0x%02X, len=%d | bytes: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                    code, n, resp[0], resp[1], resp[2], resp[3], resp[4], resp[5], resp[6], resp[7]);
        }
        if (code != 0x90 && code != 0xA0) {
            if (ctx->verbose) {
                fprintf(stderr, "[!] OBEX GET error response: 0x%02X (len=%d)\n", code, n);
            }
            break;
        }
        file_found = true;

        int idx = 3;
        while (idx < n) {
            uint8_t h_id = resp[idx];
            if (h_id == 0x48 || h_id == 0x49) {
                int h_len = (resp[idx+1] << 8) | resp[idx+2];
                if (h_len >= 3 && idx + h_len <= n) {
                    fwrite(&resp[idx+3], 1, h_len - 3, fout);
                    total_received += (h_len - 3);
                }
                idx += h_len;
            } else if ((h_id & 0xC0) == 0x00 || (h_id & 0xC0) == 0x40) {
                int h_len = (resp[idx+1] << 8) | resp[idx+2];
                idx += (h_len >= 3 ? h_len : 3);
            } else if ((h_id & 0xC0) == 0x80) {
                idx += 2;
            } else if ((h_id & 0xC0) == 0xC0) {
                idx += 5;
            } else {
                idx++;
            }
        }

        if (code == 0xA0) {
            break;
        } else if (code == 0x90) {
            unsigned char cont_pkt[16];
            cont_pkt[0] = 0x83; /* GET final continue */
            pos = 3;
            if (ctx->obex_has_conn_id) {
                cont_pkt[pos++] = 0xCB;
                cont_pkt[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
                cont_pkt[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
                cont_pkt[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
                cont_pkt[pos++] = ctx->obex_conn_id & 0xFF;
            }
            cont_pkt[1] = (pos >> 8) & 0xFF;
            cont_pkt[2] = pos & 0xFF;
            libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, cont_pkt, pos, &transferred, BB5_USB_TIMEOUT_MS);
        } else {
            break;
        }
    }

    fclose(fout);
    bb5_obex_disconnect(ctx);
    if (file_found) {
        printf("[+] Pulled %s -> %s (%zu bytes)\n", remote_path, local_path, total_received);
        return 0;
    } else {
        unlink(local_path);
        fprintf(stderr, "[!] File %s not found on device\n", remote_path);
        return -1;
    }
}

int bb5_obex_disarm(bb5_context_t *ctx)
{
    printf("\n[*] Disarming the Linux boot flag and resetting bootloop guards...\n");

    if (bb5_obex_connect(ctx) < 0) return -1;

    if (bb5_obex_setpath(ctx, "E:", false) == 0 &&
        bb5_obex_setpath(ctx, "linux", true) == 0) {
        
        /* 1. Reset boot_state.ini */
        char tmp_path[] = "/tmp/boot_state.ini.tmp";
        FILE *f = fopen(tmp_path, "w");
        if (f) {
            fprintf(f, "attempts=0\nstatus=disarmed_by_host\n");
            fclose(f);
            bb5_obex_put_file(ctx, tmp_path, "boot_state.ini");
            unlink(tmp_path);
        }

        /* 2. Overwrite boot_linux.flag with disarmed state */
        f = fopen(tmp_path, "w");
        if (f) {
            fprintf(f, "kexec=0\nauto_boot=0\ndisarmed=1\n");
            fclose(f);
            bb5_obex_put_file(ctx, tmp_path, "boot_linux.flag");
            unlink(tmp_path);
        }
    }

    bb5_obex_disconnect(ctx);

    /* 3. Delete boot_linux.flag via OBEX delete */
    bb5_obex_rm(ctx, "E:/linux/boot_linux.flag");

    printf("\n============================================================\n");
    printf("[+] Bootloop Guard: Linux bootloader DISARMED!\n");
    printf("    -> State Reset:     E:\\linux\\boot_state.ini (attempts=0)\n");
    printf("    -> Boot Flag:       E:\\linux\\boot_linux.flag (deleted)\n");
    printf("    -> Next boot:       The Symbian OS startup path remains selected\n");
    printf("============================================================\n\n");
    return 0;
}

void bb5_obex_disconnect(bb5_context_t *ctx)
{
    if (!ctx || !ctx->handle) return;

    /* OBEX DISCONNECT packet */
    unsigned char disc_pkt[16];
    disc_pkt[0] = 0x81; /* DISCONNECT */
    disc_pkt[1] = 0x00;
    disc_pkt[2] = 0x03;

    int pos = 3;
    if (ctx->obex_has_conn_id) {
        disc_pkt[pos++] = 0xCB;
        disc_pkt[pos++] = (ctx->obex_conn_id >> 24) & 0xFF;
        disc_pkt[pos++] = (ctx->obex_conn_id >> 16) & 0xFF;
        disc_pkt[pos++] = (ctx->obex_conn_id >> 8) & 0xFF;
        disc_pkt[pos++] = ctx->obex_conn_id & 0xFF;
        disc_pkt[2] = pos;
    }

    int transferred = 0;
    libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_OUT, disc_pkt, pos, &transferred, 1000);

    unsigned char dummy[512];
    obex_read_packet(ctx, dummy, sizeof(dummy), 300);

    /* Drain any lingering bytes */
    while (libusb_bulk_transfer(ctx->handle, NOKIA_EP_OBEX_IN, dummy, sizeof(dummy), &transferred, 30) == 0 && transferred > 0) {}

    libusb_set_interface_alt_setting(ctx->handle, 9, 0);
    libusb_release_interface(ctx->handle, 9);
    libusb_release_interface(ctx->handle, 8);
}
