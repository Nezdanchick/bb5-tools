/*
 * bb5-tools — Universal Nokia BB5 Diagnostic, Safe Flasher & Early Logger
 * Platforms: RAP3G | RAP3GS | RAPIDO | RAPUYAMA | PEARL
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <getopt.h>

#include "bb5_common.h"
#include "security_policy.h"
#include "nand_engine.h"
#include "ramoops_logger.h"
#include "cmt_monitor.h"
#include "phonet_pipe.h"
#include "bb5_at.h"
#include "bb5_obex.h"
#include "bb5_trk.h"
#include <ctype.h>

static void print_banner(void)
{
    printf("====================================================================\n");
    printf(" bb5-tools: Universal Nokia BB5 Diagnostic, Flasher & Early Logger \n");
    printf(" Platforms: RAP3G | RAP3GS | RAPIDO | RAPUYAMA | PEARL (All BB5)    \n");
    printf(" Security : Hardware Safety Write Protection Mask Active            \n");
    printf("====================================================================\n\n");
}

static void print_usage(const char *prog)
{
    printf("Usage:\n"
           "  %s [--device <model|RM|auto>] <command> [arguments]\n\n"
           "Commands:\n"
           "  %s info [--device <model|RM>]\n"
           "  %s at <command>\n"
           "  %s obex --mkdir <remote_path>\n"
           "  %s obex --push <local_file> <remote_path>\n"
           "  %s obex --get <remote_path> <local_file>\n"
           "  %s obex --rm <remote_path>\n"
           "  %s obex --ls [remote_path]\n"
           "  %s install <package.sisx> [--drive <C|E>] [--port <path>]\n"
           "  %s deploy-linux <zImage> <dtb> <initramfs> [cmdline]\n"
           "  %s reboot [--kexec]\n"
           "  %s disarm\n"
           "  %s logs [app_UID|executable_path] [--port <path>]\n"
           "  %s flash <image.bin> <partition> [--dead-mode]\n"
           "  %s flash-dump <dump.dmp> [partition|all-safe] [--dead-mode]\n\n"
           "Examples:\n"
           "  %s info\n"
           "  %s obex --push build/zImage E:/linux/zImage\n"
           "  %s install build/package.sisx --drive E\n"
           "  %s logs 0x10005903\n"
           "  %s logs E:\\sys\\bin\\application.exe\n"
           "  %s flash-dump full_nand.dmp all-safe --dead-mode\n\n"
           "Legacy options are also available; use --help for the command list.\n",
           prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
           prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

typedef struct {
    uint32_t uid;
    const char *path;
    const char *name;
} bb5_app_uid_map_t;

static const bb5_app_uid_map_t kKnownAppUids[] = {
    { 0xE72F2C8F, "C:\\sys\\bin\\bb5loader.exe",    "bb5loader" },
    { 0xE72F2CA0, "E:\\sys\\bin\\bb5loader.exe",    "bb5loader" },
    { 0x10005903, "Z:\\sys\\bin\\clockapp.exe",    "Clock" },
    { 0x100058B3, "Z:\\sys\\bin\\phone.exe",       "Phone" },
    { 0x10005902, "Z:\\sys\\bin\\calendar.exe",    "Calendar" },
    { 0x10005907, "Z:\\sys\\bin\\mce.exe",         "Messaging" },
    { 0x100058B5, "Z:\\sys\\bin\\contacts.exe",    "Contacts" },
    { 0x10008D39, "Z:\\sys\\bin\\browser.exe",     "Web Browser" },
    { 0x100058EC, "Z:\\sys\\bin\\camapp.exe",      "Camera" },
    { 0x10005A3E, "Z:\\sys\\bin\\logengine.exe",   "Logs" },
    { 0x10005900, "Z:\\sys\\bin\\profiles.exe",    "Profiles" },
    { 0x10005901, "Z:\\sys\\bin\\menu.exe",        "Menu" },
    { 0x102750F2, "Z:\\sys\\bin\\standby.exe",     "Standby" },
    { 0x100058CC, "Z:\\sys\\bin\\filemanager.exe", "File Manager" },
    { 0x1000590A, "Z:\\sys\\bin\\notepad.exe",     "Notepad" },
    { 0x1000590B, "Z:\\sys\\bin\\calc.exe",        "Calculator" },
    { 0x10005906, "Z:\\sys\\bin\\recorder.exe",    "Recorder" },
    { 0x101F857A, "Z:\\sys\\bin\\mplayer.exe",     "Music Player" },
    { 0x102072C4, "Z:\\sys\\bin\\videoplayer.exe", "Video Player" },
};

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc < 2) {
        print_banner();
        print_usage(argv[0]);
        return 1;
    }

    bb5_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    /* Check for global --device or -d argument anywhere in args */
    int new_argc = 1;
    char *filtered_argv[64];
    filtered_argv[0] = argv[0];

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--device") == 0 || strcmp(argv[i], "-d") == 0) && (i + 1 < argc)) {
            strncpy(ctx.manual_device, argv[i + 1], sizeof(ctx.manual_device) - 1);
            i++; /* skip value */
        } else if (strncmp(argv[i], "--device=", 9) == 0) {
            strncpy(ctx.manual_device, argv[i] + 9, sizeof(ctx.manual_device) - 1);
        } else {
            if (new_argc < 63) {
                filtered_argv[new_argc++] = argv[i];
            }
        }
    }
    filtered_argv[new_argc] = NULL;
    argc = new_argc;
    argv = filtered_argv;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    /* ================================================================== */
    /* 1. Subcommand: obex                                                */
    /* Syntax:                                                            */
    /*   bb5-tools obex --mkdir "E:/linux"                                */
    /*   bb5-tools obex --push <file> "E:/linux/file"                     */
    /*   bb5-tools obex --rm "E:/linux/file"                              */
    /*   bb5-tools obex --ls "E:/linux"                                   */
    /* ================================================================== */
    if (strcmp(argv[1], "obex") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s obex [--mkdir <path> | --push <local> <remote> | --get <remote> <local> | --rm <path> | --ls <path>]\n", argv[0]);
            return 1;
        }

        if (bb5_usb_connect(&ctx, false) < 0) return 1;

        int res = 0;
        if (strcmp(argv[2], "--mkdir") == 0) {
            if (argc < 4) {
                fprintf(stderr, "Usage: %s obex --mkdir <remote_path>\n", argv[0]);
                res = 1;
            } else {
                res = bb5_obex_mkdir(&ctx, argv[3]);
            }
        } else if (strcmp(argv[2], "--push") == 0) {
            if (argc < 5) {
                fprintf(stderr, "Usage: %s obex --push <local_file> <remote_path>\n", argv[0]);
                res = 1;
            } else {
                res = bb5_obex_push(&ctx, argv[3], argv[4]);
            }
        } else if (strcmp(argv[2], "--get") == 0 || strcmp(argv[2], "--pull") == 0) {
            if (argc < 5) {
                fprintf(stderr, "Usage: %s obex --get <remote_path> <local_file>\n", argv[0]);
                res = 1;
            } else {
                res = bb5_obex_get_file(&ctx, argv[3], argv[4]);
            }
        } else if (strcmp(argv[2], "--rm") == 0) {
            if (argc < 4) {
                fprintf(stderr, "Usage: %s obex --rm <remote_path>\n", argv[0]);
                res = 1;
            } else {
                res = bb5_obex_rm(&ctx, argv[3]);
            }
        } else if (strcmp(argv[2], "--ls") == 0) {
            const char *path = (argc >= 4) ? argv[3] : "E:";
            res = bb5_obex_ls(&ctx, path);
        } else {
            fprintf(stderr, "[!] Unknown obex command: %s\n", argv[2]);
            res = 1;
        }

        bb5_usb_disconnect(&ctx);
        return res;
    }

    if (strcmp(argv[1], "deploy-linux") == 0) {
        if (argc < 5 || argc > 6) {
            fprintf(stderr, "Usage: %s deploy-linux <zImage> <dtb> <initramfs> [cmdline]\n", argv[0]);
            return 1;
        }
        if (bb5_usb_connect(&ctx, false) < 0) return 1;
        int res = bb5_obex_deploy_linux(&ctx, argv[2], argv[3], argv[4],
                                        argc == 6 ? argv[5] : NULL);
        bb5_usb_disconnect(&ctx);
        return res;
    }

    /* ================================================================== */
    /* Subcommand: cat / pull (via TRK)                                    */
    /* Syntax:                                                            */
    /*   bb5-tools cat <remote_path> [--port <port>]                      */
    /*   bb5-tools pull <remote_path> <local_path> [--port <port>]        */
    /* ================================================================== */
    /* Subcommand: cat / pull (download remote file via TRK)              */
    /* Syntax:                                                            */
    /*   bb5-tools cat  <remote_path>              [--port <port>]        */
    /*   bb5-tools pull <remote_path> <local_path> [--port <port>]        */
    /* ================================================================== */
    if (strcmp(argv[1], "cat") == 0 || strcmp(argv[1], "pull") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s %s <remote_path> %s[--port <port>]\n",
                    argv[0], argv[1], strcmp(argv[1], "pull") == 0 ? "<local_path> " : "");
            return 1;
        }

        const char *remote_path = argv[2];
        const char *local_path = (strcmp(argv[1], "cat") == 0) ? "-" : NULL;
        const char *preferred_port = NULL;

        int arg_idx = 3;
        if (strcmp(argv[1], "pull") == 0) {
            if (argc < 4) {
                fprintf(stderr, "Usage: %s pull <remote_path> <local_path> [--port <port>]\n", argv[0]);
                return 1;
            }
            local_path = argv[3];
            arg_idx = 4;
        }

        for (int i = arg_idx; i < argc; i++) {
            if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
                preferred_port = argv[++i];
            }
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, preferred_port) != 0) {
            fprintf(stderr, "[!] Failed to open TRK port\n");
            return 1;
        }
        if (bb5_trk_connect(&trk) != 0) {
            fprintf(stderr, "[!] Failed to connect to TRK\n");
            bb5_trk_close(&trk);
            return 1;
        }

        int res = bb5_trk_download_file(&trk, remote_path, local_path);
        bb5_trk_close(&trk);
        return (res == 0) ? 0 : 1;
    }

    /* ================================================================== */
    /* Subcommand: push (upload local file via TRK)                       */
    /* Syntax:                                                            */
    /*   bb5-tools push <local_path> <remote_path> [--port <port>]        */
    /* ================================================================== */
    if (strcmp(argv[1], "push") == 0) {
        if (argc < 4) {
            fprintf(stderr, "Usage: %s push <local_path> <remote_path> [--port <port>]\n", argv[0]);
            return 1;
        }

        const char *local_path = argv[2];
        const char *remote_path = argv[3];
        const char *preferred_port = NULL;

        for (int i = 4; i < argc; i++) {
            if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
                preferred_port = argv[++i];
            }
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, preferred_port) != 0) {
            fprintf(stderr, "[!] Failed to open TRK port\n");
            return 1;
        }
        if (bb5_trk_connect(&trk) != 0) {
            fprintf(stderr, "[!] Failed to connect to TRK\n");
            bb5_trk_close(&trk);
            return 1;
        }

        int res = bb5_trk_upload_file(&trk, local_path, remote_path);
        bb5_trk_close(&trk);
        return (res == 0) ? 0 : 1;
    }

    /* ================================================================== */
    /* Subcommand: peek (read memory via TRK)                             */
    /* Syntax:                                                            */
    /*   bb5-tools peek <addr> [len] [--port <port>]                      */
    /* ================================================================== */
    if (strcmp(argv[1], "peek") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s peek <addr> [len] [--port <port>]\n", argv[0]);
            return 1;
        }

        uint32_t addr = (uint32_t)strtoul(argv[2], NULL, 0);
        uint16_t length = 64;
        const char *preferred_port = NULL;

        int idx = 3;
        if (idx < argc && argv[idx][0] != '-') {
            length = (uint16_t)strtoul(argv[idx++], NULL, 0);
        }

        for (int i = idx; i < argc; i++) {
            if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
                preferred_port = argv[++i];
            }
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, preferred_port) != 0 || bb5_trk_connect(&trk) != 0) {
            fprintf(stderr, "[!] TRK connection failed\n");
            return 1;
        }

        uint8_t buf[2048];
        if (length > sizeof(buf)) length = sizeof(buf);
        int n = bb5_trk_read_memory(&trk, addr, length, buf);
        bb5_trk_close(&trk);

        if (n < 0) {
            fprintf(stderr, "[!] Failed to read memory at 0x%08X\n", addr);
            return 1;
        }

        printf("[*] Memory dump at 0x%08X (%d bytes):\n", addr, n);
        for (int i = 0; i < n; i += 16) {
            printf("  %08X: ", addr + i);
            for (int j = 0; j < 16 && (i + j) < n; j++) {
                printf("%02X ", buf[i + j]);
            }
            printf(" | ");
            for (int j = 0; j < 16 && (i + j) < n; j++) {
                char c = (char)buf[i + j];
                putchar((c >= 32 && c <= 126) ? c : '.');
            }
            putchar('\n');
        }
        return 0;
    }

    /* ================================================================== */
    /* 2. Subcommand: install                                             */
    /* Syntax:                                                            */
    /*   bb5-tools install <package.sisx> [--drive <C|E>] [--port <port>] */
    /* ================================================================== */
    if (strcmp(argv[1], "install") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s install <package.sisx> [--drive <C|E>] [--port <port>]\n", argv[0]);
            return 1;
        }

        const char *sis_path = NULL;
        const char *preferred_port = NULL;
        char target_drive = 'E';
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--drive") == 0 || strcmp(argv[i], "-d") == 0) {
                if (i + 1 < argc) target_drive = (char)toupper((unsigned char)argv[++i][0]);
            } else if (strcmp(argv[i], "--port") == 0) {
                if (i + 1 < argc) preferred_port = argv[++i];
            } else if (strncmp(argv[i], "/dev/", 5) == 0) {
                preferred_port = argv[i];
            } else if (strcasecmp(argv[i], "E") == 0 || strcasecmp(argv[i], "E:") == 0) {
                target_drive = 'E';
            } else if (strcasecmp(argv[i], "C") == 0 || strcasecmp(argv[i], "C:") == 0) {
                target_drive = 'C';
            } else if (!sis_path) {
                sis_path = argv[i];
            }
        }

        if (!sis_path) {
            fprintf(stderr, "[!] Error: No SIS/SISX package path specified.\n");
            return 1;
        }

        /* Attempt 1: Native App TRK Silent Installation (Matching Nokia Qt Creator runonphone) */
        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, preferred_port) == 0) {
            if (bb5_trk_connect(&trk) == 0) {
                int trk_rc = bb5_trk_install_sis(&trk, sis_path, target_drive);
                if (trk_rc == 0) {
                    /* EOpRun launches the loader asynchronously: keep listening
                       briefly so its RDebug trace and any handover teardown are
                       captured before the link closes. */
                    bb5_trk_listen_logs(&trk, 15000);
                }
                bb5_trk_close(&trk);
                return trk_rc;
            }
            bb5_trk_close(&trk);
        }

        if (preferred_port) {
            fprintf(stderr, "[!] App TRK installation failed on %s. Refusing OBEX fallback to protect CDC-ACM connection.\n", preferred_port);
            return 1;
        }

        /* Do NOT touch OBEX automatically - it resets USB interfaces and crashes App TRK on the phone */
        fprintf(stderr, "[!] App TRK installation failed or TRK not detected.\n");
        return 1;
    }

    /* ================================================================== */
    /* 3. Subcommand: reboot                                              */
    /* Syntax:                                                            */
    /*   bb5-tools reboot [--kexec]                                       */
    /* ================================================================== */
    if (strcmp(argv[1], "reboot") == 0) {
        bool kexec_mode = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--kexec") == 0) {
                kexec_mode = true;
            }
        }

        if (bb5_usb_connect(&ctx, false) < 0) return 1;

        if (kexec_mode) {
            printf("[*] Arming kexec boot flag (boot_linux.flag) on E:\\linux\\...\n");
            bb5_obex_set_kexec_flag(&ctx, true);
            printf("[+] Kexec arming complete.\n");
        }

        int res = bb5_at_reboot(&ctx);
        bb5_usb_disconnect(&ctx);

        printf("\n============================================================\n");
        printf("[*] Sent AT+CFUN reset command.\n");
        printf("[!] NOTE: Nokia Symbian S60 modem firmware may ignore AT reboot.\n");
        printf("    If the phone does not restart automatically, restart it manually.\n");
        printf("    To boot Linux: open Menu -> Applications -> bb5nix Loader.\n");
        printf("============================================================\n\n");
        return res;
    }

    /* ================================================================== */
    /* 3b. Subcommand: disarm (Anti-Bootloop Failsafe)                    */
    /* Syntax:                                                            */
    /*   bb5-tools disarm                                                 */
    /* ================================================================== */
    if (strcmp(argv[1], "disarm") == 0) {
        if (bb5_usb_connect(&ctx, false) < 0) return 1;
        int res = bb5_obex_disarm(&ctx);
        bb5_usb_disconnect(&ctx);
        return res;
    }

    /* ================================================================== */
    /* 4. Subcommand: info                                                */
    /* ================================================================== */
    if (strcmp(argv[1], "info") == 0) {
        print_banner();
        ctx.verbose = 1;
        if (bb5_usb_connect(&ctx, false) < 0) return 1;
        int res = bb5_at_info(&ctx);
        bb5_usb_disconnect(&ctx);
        return res;
    }

    /* ================================================================== */
    /* 5. Subcommand: at / cmd                                            */
    /* ================================================================== */
    if (strcmp(argv[1], "at") == 0 || strcmp(argv[1], "cmd") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s at \"<command>\"\n", argv[0]);
            return 1;
        }
        if (bb5_usb_connect(&ctx, false) < 0) return 1;
        if (bb5_at_init(&ctx) == 0) {
            char resp[2048];
            printf("[*] Executing: %s\n", argv[2]);
            bb5_at_exec(&ctx, argv[2], resp, sizeof(resp));
            printf("%s\n", resp);
            bb5_at_close(&ctx);
        }
        bb5_usb_disconnect(&ctx);
        return 0;
    }

    /* ================================================================== */
    /* 6. Subcommand: logs [UID|exe_path] [--port <path>]                 */
    /* ================================================================== */
    if (strcmp(argv[1], "logs") == 0) {
        const char *target = NULL;
        const char *preferred_port = NULL;
        uint32_t app_uid = 0;
        bool uid_requested = false;
        const char *exe_path = NULL;
        const char *launch_args = NULL;
        char uid_arg[11];
        const char *uid_launcher = getenv("BB5_TRK_UID_LAUNCHER");
        if (!uid_launcher || uid_launcher[0] == '\0')
            uid_launcher = "C:\\sys\\bin\\bb5uidlaunch.exe";

        for (int i = 2; i < argc; i++) {
            if (strncmp(argv[i], "/dev/", 5) == 0) {
                preferred_port = argv[i];
            } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
                preferred_port = argv[++i];
            } else if (!target) {
                target = argv[i];
            }
        }

        if (target) {
            if (strncasecmp(target, "0x", 2) == 0) {
                char *end = NULL;
                unsigned long parsed = strtoul(target + 2, &end, 16);
                if (!target[2] || !end || *end || parsed == 0 || parsed > UINT32_MAX) {
                    fprintf(stderr, "[!] Invalid application UID: %s\n", target);
                    return 2;
                }
                app_uid = (uint32_t)parsed;
                uid_requested = true;
            } else if (strlen(target) == 8 && strspn(target, "0123456789abcdefABCDEF") == 8) {
                app_uid = (uint32_t)strtoul(target, NULL, 16);
                if (app_uid == 0) {
                    fprintf(stderr, "[!] Application UID must be nonzero.\n");
                    return 2;
                }
                uid_requested = true;
            } else if (strstr(target, "\\") || strstr(target, "/") || strstr(target, ".exe")) {
                exe_path = target;
            } else {
                fprintf(stderr, "[!] Expected an application UID or a phone-side executable path.\n");
                return 2;
            }
        }

        if (uid_requested) {
            bool resolved_known = false;
            for (size_t i = 0; i < sizeof(kKnownAppUids) / sizeof(kKnownAppUids[0]); i++) {
                if (kKnownAppUids[i].uid == app_uid) {
                    exe_path = kKnownAppUids[i].path;
                    launch_args = "";
                    printf("[*] Resolved UID 0x%08X to '%s' (%s)\n",
                           app_uid, exe_path, kKnownAppUids[i].name);
                    resolved_known = true;
                    break;
                }
            }

            if (!resolved_known) {
                exe_path = uid_launcher;
                snprintf(uid_arg, sizeof(uid_arg), "0x%08X", app_uid);
                launch_args = uid_arg;
                printf("[*] Resolving application UID 0x%08X through Symbian AppArc bridge...\n",
                       app_uid);
            }
        }

        /* Try discovered USB serial ports without USB reset or AT commands. */
        bb5_trk_t trk;
        int tty_rc = bb5_trk_open(&trk, NULL, preferred_port);
        if (tty_rc == 0) {
            if (bb5_trk_connect(&trk) == 0) {
                if (target) {
                    int launch_rc = -1;
                    if (exe_path) {
                        launch_rc = bb5_trk_launch(&trk, exe_path, launch_args);
                        if (launch_rc < 0) {
                            char alt_path[128];
                            if (exe_path[0] == 'E' || exe_path[0] == 'e') {
                                snprintf(alt_path, sizeof(alt_path), "C%s", exe_path + 1);
                            } else if (exe_path[0] == 'C' || exe_path[0] == 'c') {
                                snprintf(alt_path, sizeof(alt_path), "E%s", exe_path + 1);
                            } else {
                                alt_path[0] = '\0';
                            }
                            if (alt_path[0]) {
                                printf("[*] Trying alternate path '%s'...\n", alt_path);
                                launch_rc = bb5_trk_launch(&trk, alt_path, launch_args);
                            }
                        }
                    }
                    if (launch_rc < 0) {
                        fprintf(stderr, "[!] Launch via TRK returned error. Proceeding to listen for logs...\n");
                    }
                }
                bb5_trk_listen_logs(&trk, -1);
                bb5_trk_close(&trk);
                return 0;
            }
            bb5_trk_close(&trk);
            return 1;
        }

        return 1;
    }

    /* ================================================================== */
    /* 7. Subcommand: flash                                               */
    /* Syntax:                                                            */
    /*   bb5-tools flash <image.bin> <partition> [--dead-mode]            */
    /* ================================================================== */
    if (strcmp(argv[1], "flash") == 0) {
        if (argc < 4) {
            fprintf(stderr, "Usage: %s flash <image.bin> <partition> [--dead-mode]\n", argv[0]);
            return 1;
        }
        bool dead = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--dead-mode") == 0 || strcmp(argv[i], "-D") == 0) {
                dead = true;
            }
        }
        const char *img_path = argv[2];
        const char *part_name = argv[3];

        if (bb5_usb_connect(&ctx, dead) < 0) return 1;
        int res = nand_engine_safe_flash_partition(&ctx, img_path, part_name);
        bb5_usb_disconnect(&ctx);
        return res;
    }

    /* ================================================================== */
    /* 8. Subcommand: flash-dump (Selective Safe Dump Flashing)          */
    /* Syntax:                                                            */
    /*   bb5-tools flash-dump <dump.dmp> [partition|all-safe] [--dead-mode] */
    /* ================================================================== */
    if (strcmp(argv[1], "flash-dump") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s flash-dump <dump.dmp> [partition_name|all-safe] [--dead-mode]\n", argv[0]);
            return 1;
        }
        bool dead = false;
        const char *target_part = (argc >= 4 && argv[3][0] != '-') ? argv[3] : "all-safe";
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--dead-mode") == 0 || strcmp(argv[i], "-D") == 0) {
                dead = true;
            }
        }
        const char *dump_path = argv[2];

        if (bb5_usb_connect(&ctx, dead) < 0) return 1;
        int res = nand_engine_safe_flash_dump(&ctx, dump_path, target_part);
        bb5_usb_disconnect(&ctx);
        return res;
    }

    /* ================================================================== */
    /* 7. Legacy Option-based dispatcher (--info, --reboot, --flash...)    */
    /* ================================================================== */
    enum {
        CMD_NONE = 0,
        CMD_INFO,
        CMD_REBOOT,
        CMD_AT,
        CMD_INSTALL_SIS,
        CMD_LOGS,
        CMD_LIST_PARTS,
        CMD_DUMP_ALL,
        CMD_DUMP_PART,
        CMD_FLASH,
        CMD_FLASH_DUMP,
        CMD_RAMOOPS_EXTRACT,
        CMD_PANIC_LOG,
        CMD_PIPE_STREAM,
        CMD_PIPE_BRIDGE,
        CMD_CMT_STATUS,
        CMD_CMT_HEARTBEAT,
        CMD_CMT_KILL_WDT,
        CMD_CMT_SLEEP
    } cmd = CMD_NONE;

    const char *out_dir = NULL;
    const char *out_file = NULL;
    const char *part_name = NULL;
    const char *img_path = NULL;
    const char *at_cmd = NULL;
    const char *sis_path = NULL;
    int tcp_port = 9999;
    bool force_dead = false;

    static struct option long_options[] = {
        {"info",             no_argument,       NULL, 'I'},
        {"reboot",           no_argument,       NULL, 'X'},
        {"at",               required_argument, NULL, 'T'},
        {"cmd",              required_argument, NULL, 'T'},
        {"install-sis",      required_argument, NULL, 'U'},
        {"install",          required_argument, NULL, 'U'},
        {"logs",             no_argument,       NULL, 'G'},
        {"list-partitions",  no_argument,       NULL, 'L'},
        {"dump-all",         no_argument,       NULL, 'A'},
        {"dump-part",        required_argument, NULL, 'P'},
        {"flash",            no_argument,       NULL, 'F'},
        {"flash-dump",       no_argument,       NULL, 'J'},
        {"ramoops-extract",  no_argument,       NULL, 'R'},
        {"panic-log",        no_argument,       NULL, 'K'},
        {"pipe-stream",      no_argument,       NULL, 'S'},
        {"pipe-bridge",      required_argument, NULL, 'B'},
        {"cmt-status",       no_argument,       NULL, 'M'},
        {"cmt-heartbeat",    no_argument,       NULL, 'H'},
        {"cmt-kill-wdt",     no_argument,       NULL, 'W'},
        {"cmt-sleep",        no_argument,       NULL, 'Z'},
        {"dead-mode",        no_argument,       NULL, 'D'},
        {"verbose",          no_argument,       NULL, 'v'},
        {"output",           required_argument, NULL, 'o'},
        {"image",            required_argument, NULL, 'i'},
        {"partition",        required_argument, NULL, 'p'},
        {"device",           required_argument, NULL, 'd'},
        {"help",             no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "o:i:p:d:vh", long_options, NULL)) != -1) {
        switch (opt) {
            case 'I': cmd = CMD_INFO; break;
            case 'X': cmd = CMD_REBOOT; break;
            case 'T': cmd = CMD_AT; at_cmd = optarg; break;
            case 'U': cmd = CMD_INSTALL_SIS; sis_path = optarg; break;
            case 'G': cmd = CMD_LOGS; break;
            case 'L': cmd = CMD_LIST_PARTS; break;
            case 'A': cmd = CMD_DUMP_ALL; break;
            case 'P': cmd = CMD_DUMP_PART; part_name = optarg; break;
            case 'F': cmd = CMD_FLASH; break;
            case 'J': cmd = CMD_FLASH_DUMP; break;
            case 'R': cmd = CMD_RAMOOPS_EXTRACT; break;
            case 'K': cmd = CMD_PANIC_LOG; break;
            case 'S': cmd = CMD_PIPE_STREAM; break;
            case 'B': cmd = CMD_PIPE_BRIDGE; tcp_port = atoi(optarg); break;
            case 'M': cmd = CMD_CMT_STATUS; break;
            case 'H': cmd = CMD_CMT_HEARTBEAT; break;
            case 'W': cmd = CMD_CMT_KILL_WDT; break;
            case 'Z': cmd = CMD_CMT_SLEEP; break;
            case 'D': force_dead = true; break;
            case 'v': ctx.verbose = 1; break;
            case 'o': out_dir = optarg; out_file = optarg; break;
            case 'i': img_path = optarg; break;
            case 'p': part_name = optarg; break;
            case 'd': strncpy(ctx.manual_device, optarg, sizeof(ctx.manual_device) - 1); break;
            case 'h':
            default:
                print_usage(argv[0]);
                return 0;
        }
    }

    if (cmd == CMD_LIST_PARTS) {
        if (!ctx.device && ctx.manual_device[0] != '\0') {
            ctx.device = bb5_find_device_by_name(ctx.manual_device);
        }
        nand_engine_print_partitions(&ctx);
        return 0;
    }

    if (bb5_usb_connect(&ctx, force_dead) < 0) {
        fprintf(stderr, "[!] Cannot communicate with device.\n");
        return 1;
    }

    int result = 0;
    switch (cmd) {
        case CMD_INFO:
            result = bb5_at_info(&ctx);
            break;
        case CMD_REBOOT:
            result = bb5_at_reboot(&ctx);
            break;
        case CMD_AT:
            if (bb5_at_init(&ctx) == 0) {
                char resp[2048];
                printf("[*] Executing: %s\n", at_cmd);
                bb5_at_exec(&ctx, at_cmd, resp, sizeof(resp));
                printf("%s\n", resp);
                bb5_at_close(&ctx);
            }
            break;
        case CMD_INSTALL_SIS:
            result = bb5_obex_install_sis(&ctx, sis_path);
            break;
        case CMD_LOGS:
            printf("[*] Checking persistent RAM (ramoops) for Linux crash logs...\n");
            ramoops_logger_print_panic(&ctx);
            break;
        case CMD_DUMP_ALL:
            result = nand_engine_dump_all(&ctx, out_dir);
            break;
        case CMD_DUMP_PART:
            result = nand_engine_dump_partition(&ctx, part_name, out_dir);
            break;
        case CMD_FLASH:
            result = nand_engine_safe_flash_partition(&ctx, img_path, part_name);
            break;
        case CMD_FLASH_DUMP:
            result = nand_engine_safe_flash_dump(&ctx, img_path, part_name);
            break;
        case CMD_RAMOOPS_EXTRACT:
            if (!out_file) out_file = "ramoops_dump.bin";
            result = ramoops_logger_extract(&ctx, out_file);
            break;
        case CMD_PANIC_LOG:
            result = ramoops_logger_print_panic(&ctx);
            break;
        case CMD_PIPE_STREAM:
            result = phonet_pipe_stream_console(&ctx);
            break;
        case CMD_PIPE_BRIDGE:
            result = phonet_pipe_bridge_to_tcp(&ctx, tcp_port);
            break;
        case CMD_CMT_STATUS:
            result = cmt_monitor_query_status(&ctx);
            break;
        case CMD_CMT_HEARTBEAT:
            result = cmt_monitor_send_heartbeat(&ctx);
            break;
        case CMD_CMT_KILL_WDT:
            result = cmt_monitor_run_heartbeat_loop(&ctx, 15);
            break;
        case CMD_CMT_SLEEP:
            result = cmt_monitor_send_sleep_command(&ctx);
            break;
        default:
            print_usage(argv[0]);
            result = 1;
            break;
    }

    bb5_usb_disconnect(&ctx);
    return result;
}
