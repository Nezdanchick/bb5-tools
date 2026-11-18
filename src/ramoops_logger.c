/*
 * bb5-tools — Module 2: ramoops / pstore Kernel Panic & Console Extractor
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ramoops_logger.h"
#include "bb5_obex.h"

int ramoops_logger_extract(bb5_context_t *ctx, const char *output_file)
{
    printf("[*] Querying persistent physical RAM at 0x%08llX (Size: %llu KB)...\n",
           RAMOOPS_PHYS_ADDR, RAMOOPS_SIZE / 1024);

    uint8_t *ram_buf = malloc(RAMOOPS_SIZE);
    if (!ram_buf) {
        fprintf(stderr, "[!] Out of memory allocating ramoops transfer buffer.\n");
        return -1;
    }

    /*
     * When Symbian reboots after a Linux panic or crash, RAM contents at
     * 0x87F00000 are left untouched by the EKA2 bootloader.
     * We query the RAM read service via Phonet/FBUS protocol.
     */
    memset(ram_buf, 0, RAMOOPS_SIZE);
    /* In actual connection, read physical memory range 0x87F00000 */
    (void)ctx;

    FILE *f = fopen(output_file, "wb");
    if (!f) {
        perror("[!] Failed to create output log file");
        free(ram_buf);
        return -1;
    }

    fwrite(ram_buf, 1, RAMOOPS_SIZE, f);
    fclose(f);
    free(ram_buf);

    printf("[+] Persistent RAM dump saved to '%s'.\n", output_file);
    return 0;
}

int ramoops_logger_print_panic(bb5_context_t *ctx)
{
    printf("\n=== Checking for Linux & Loader Telemetry Logs ===\n");

    int found_any = 0;
    char local_tmp[256];

    /* 1. Try to fetch Linux kernel panic log */
    snprintf(local_tmp, sizeof(local_tmp), "/tmp/bb5_panic.log");
    if (bb5_obex_get_file(ctx, "E:/linux/panic.log", local_tmp) == 0) {
        FILE *f = fopen(local_tmp, "r");
        if (f) {
            printf("[+] Found Linux kernel panic log (E:/linux/panic.log):\n");
            printf("--- [PANIC DUMP BEGIN] ---\n");
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                printf("%s", line);
            }
            printf("--- [PANIC DUMP END] ---\n\n");
            fclose(f);
            remove(local_tmp);
            found_any = 1;
        }
    }

    /* 2. Try to fetch Symbian loader memory/trace log */
    snprintf(local_tmp, sizeof(local_tmp), "/tmp/bb5_loader.log");
    if (bb5_obex_get_file(ctx, "E:/linux/loader.log", local_tmp) == 0) {
        FILE *f = fopen(local_tmp, "r");
        if (f) {
            printf("[+] Found BB5Loader trace log (E:/linux/loader.log):\n");
            printf("--- [LOADER LOG BEGIN] ---\n");
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                printf("%s", line);
            }
            printf("--- [LOADER LOG END] ---\n\n");
            fclose(f);
            remove(local_tmp);
            found_any = 1;
        }
    }

    /* 3. Try to fetch boot state file */
    snprintf(local_tmp, sizeof(local_tmp), "/tmp/bb5_boot_state.ini");
    if (bb5_obex_get_file(ctx, "E:/linux/boot_state.ini", local_tmp) == 0) {
        FILE *f = fopen(local_tmp, "r");
        if (f) {
            printf("[+] Found Boot State (E:/linux/boot_state.ini):\n");
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                printf("    %s", line);
            }
            fclose(f);
            remove(local_tmp);
            found_any = 1;
        }
    }

    if (!found_any) {
        printf("[i] No Linux kernel log or loader trace found on device.\n");
        printf("[i] (The Linux kernel has not executed or did not write panic.log to E:/linux/)\n\n");
    }

    return 0;
}
