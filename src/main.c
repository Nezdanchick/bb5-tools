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
#include <zlib.h>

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
           "  %s install <package.sisx> [--drive <C|E>]\n"
           "  %s uninstall <package.sisx|app_UID> [--drive <C|E>] [--dry-run]\n"
           "  %s reinstall <package.sisx> [--drive <C|E>]\n"
           "  %s deploy-linux <zImage> <dtb> <initramfs> [cmdline]\n"
           "  %s reboot [--kexec]\n"
           "  %s disarm\n"
           "  %s debug [app_UID|executable_path] [--gdb-port <port>]\n"
           "  %s flash <image.bin> <partition> [--dead-mode]\n"
           "  %s flash-dump <dump.dmp> [partition|all-safe] [--dead-mode]\n\n"
           "Examples:\n"
           "  %s info\n"
           "  %s obex --push build/zImage E:/linux/zImage\n"
           "  %s install build/package.sisx --drive C\n"
           "  %s uninstall build/package.sisx --drive C\n"
           "  %s uninstall 0xE72F2C8F\n"
           "  %s reinstall build/package.sisx --drive C\n"
           "  %s debug 0x10005903\n"
           "  %s debug E:\\sys\\bin\\application.exe\n"
           "  %s debug --gdb-port 3333 0xE72F2C8F\n"
           "  %s flash-dump full_nand.dmp all-safe --dead-mode\n\n"
           "Legacy options are also available; use --help for the command list.\n",
           prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
           prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
           prog, prog, prog, prog, prog);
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

static bool is_protected_uid(uint32_t uid)
{
    return uid < 0x20000000U ||
           uid == 0x200170BBU || uid == 0x200159D9U ||
           uid == 0xE0000BB9U || uid == 0xE0000BBAU;
}

static const char *find_helper_sis_path(char *buf, size_t max_len)
{
    const char *env = getenv("BB5_TRK_HELPER_SIS");
    if (env && env[0] && access(env, F_OK) == 0) return env;

    char exe_dir[PATH_MAX];
    ssize_t el = readlink("/proc/self/exe", exe_dir, sizeof(exe_dir) - 1);
    if (el > 0) {
        exe_dir[el] = '\0';
        char *sl = strrchr(exe_dir, '/');
        if (sl) *sl = '\0';
        snprintf(buf, max_len, "%s/../share/bb5-tools/bb5helper.sisx", exe_dir);
        if (access(buf, F_OK) == 0) return buf;
    }

    const char *cands[] = {
        "bb5-tools/device/helper/build/bb5helper.sisx",
        "device/helper/build/bb5helper.sisx",
        "/usr/local/share/bb5-tools/bb5helper.sisx",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], F_OK) == 0) return cands[i];
    }
    return NULL;
}

static int launch_helper(bb5_trk_t *trk, const char *args, bool stopped)
{
    const char *helper_exe = getenv("BB5_TRK_HELPER");
    if (!helper_exe || !helper_exe[0]) helper_exe = "C:\\sys\\bin\\bb5helper.exe";

    int rc = stopped
        ? bb5_trk_launch_stopped(trk, helper_exe, args)
        : bb5_trk_launch(trk, helper_exe, args);
    if (rc >= 0) return rc;

    char sis_buf[PATH_MAX + 64];
    const char *sis_path = find_helper_sis_path(sis_buf, sizeof(sis_buf));
    if (!sis_path) {
        fprintf(stderr, "[!] %s not on phone and bb5helper.sisx not found locally.\n", helper_exe);
        return -1;
    }
    printf("[*] Deploying bb5-tools Helper '%s' to C:...\n", sis_path);
    if (bb5_trk_install_sis(trk, sis_path, 'C') < 0) return -1;

    rc = stopped
        ? bb5_trk_launch_stopped(trk, helper_exe, args)
        : bb5_trk_launch(trk, helper_exe, args);
    if (rc < 0) {
        fprintf(stderr, "[!] Failed to launch %s after install.\n", helper_exe);
    }
    return rc;
}

/* -------------------------------------------------------------------------- */
/* Minimal Symbian SISX (SISv9) controller parser for uninstall manifest      */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint32_t uid;
    char   **paths;
    size_t   num_paths;
    size_t   cap_paths;
} sisx_manifest_t;

static void sisx_manifest_free(sisx_manifest_t *m)
{
    for (size_t i = 0; i < m->num_paths; i++) free(m->paths[i]);
    free(m->paths);
    memset(m, 0, sizeof(*m));
}

static void sisx_manifest_add_path(sisx_manifest_t *m, const char *path)
{
    if (!path || strlen(path) < 4) return;
    for (size_t i = 0; i < m->num_paths; i++) {
        if (strcasecmp(m->paths[i], path) == 0) return;
    }
    if (m->num_paths == m->cap_paths) {
        size_t ncap = m->cap_paths ? m->cap_paths * 2 : 16;
        char **np = realloc(m->paths, ncap * sizeof(char *));
        if (!np) return;
        m->paths = np;
        m->cap_paths = ncap;
    }
    m->paths[m->num_paths++] = strdup(path);
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool sis_next_tlv(const uint8_t *buf, size_t *pos, size_t end,
                         uint32_t *out_tag, const uint8_t **out_val, size_t *out_len)
{
    if (*pos + 8 > end) return false;
    uint32_t tag = rd_le32(buf + *pos);
    uint32_t llo = rd_le32(buf + *pos + 4);
    size_t hdr = 8;
    uint64_t len = llo;
    if (llo & 0x80000000U) {
        if (*pos + 12 > end) return false;
        uint32_t lhi = rd_le32(buf + *pos + 8);
        len = ((uint64_t)lhi << 32) | (llo & 0x7FFFFFFFU);
        hdr = 12;
    }
    size_t padded = (size_t)((len + 3ULL) & ~3ULL);
    if (len > (uint64_t)(end - *pos - hdr) || padded > (end - *pos - hdr)) return false;
    *out_tag = tag;
    *out_val = buf + *pos + hdr;
    *out_len = (size_t)len;
    *pos += hdr + padded;
    return true;
}

static char *utf16le_to_ascii(const uint8_t *p, size_t byte_len)
{
    size_t units = byte_len / 2;
    char *s = malloc(units + 1);
    if (!s) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < units; i++) {
        uint16_t ch = (uint16_t)p[i * 2] | ((uint16_t)p[i * 2 + 1] << 8);
        if (ch == 0) break;
        s[o++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
    }
    s[o] = '\0';
    return s;
}

static void parse_install_block(const uint8_t *buf, size_t len, sisx_manifest_t *m);

static void parse_sis_array(const uint8_t *buf, size_t len, sisx_manifest_t *m)
{
    if (len < 4) return;
    uint32_t elem_type = rd_le32(buf);
    size_t pos = 4;
    while (pos + 4 <= len) {
        uint32_t elen = rd_le32(buf + pos);
        pos += 4;
        size_t padded = ((size_t)elen + 3U) & ~3U;
        if ((size_t)elen > len - pos || padded > len - pos) break;
        const uint8_t *eval = buf + pos;
        pos += padded;

        if (elem_type == 0x18) { /* SISFileDescription: first SISString (0x01) is target path */
            size_t fp = 0;
            uint32_t ftag;
            const uint8_t *fval;
            size_t flen;
            if (sis_next_tlv(eval, &fp, elen, &ftag, &fval, &flen) && ftag == 0x01) {
                char *p = utf16le_to_ascii(fval, flen);
                if (p) {
                    sisx_manifest_add_path(m, p);
                    free(p);
                }
            }
        } else if (elem_type == 0x1D || elem_type == 0x1E) { /* SISIf / SISElseIf */
            size_t ip = 0;
            uint32_t itag;
            const uint8_t *ival;
            size_t ilen;
            while (sis_next_tlv(eval, &ip, elen, &itag, &ival, &ilen)) {
                if (itag == 0x1C) {
                    parse_install_block(ival, ilen, m);
                } else if (itag == 0x02) {
                    parse_sis_array(ival, ilen, m);
                }
            }
        }
    }
}

static void parse_install_block(const uint8_t *buf, size_t len, sisx_manifest_t *m)
{
    size_t pos = 0;
    uint32_t tag;
    const uint8_t *val;
    size_t vlen;
    while (sis_next_tlv(buf, &pos, len, &tag, &val, &vlen)) {
        if (tag == 0x02) {
            parse_sis_array(val, vlen, m);
        } else if (tag == 0x1C) {
            parse_install_block(val, vlen, m);
        }
    }
}

static void parse_controller_tlv(const uint8_t *buf, size_t len, sisx_manifest_t *m)
{
    size_t pos = 0;
    uint32_t tag;
    const uint8_t *val;
    size_t vlen;
    /* Unwrap outer SISController (0x0D) if present */
    if (sis_next_tlv(buf, &pos, len, &tag, &val, &vlen) && tag == 0x0D) {
        buf = val;
        len = vlen;
    }
    pos = 0;
    while (sis_next_tlv(buf, &pos, len, &tag, &val, &vlen)) {
        if (tag == 0x0E) { /* SISInfo */
            size_t ip = 0;
            uint32_t itag;
            const uint8_t *ival;
            size_t ilen;
            if (sis_next_tlv(val, &ip, vlen, &itag, &ival, &ilen) && itag == 0x09 && ilen >= 4) {
                m->uid = rd_le32(ival);
            }
        } else if (tag == 0x1C) { /* SISInstallBlock */
            parse_install_block(val, vlen, m);
        }
    }
}

static bool parse_sisx_manifest(const char *path, sisx_manifest_t *m)
{
    memset(m, 0, sizeof(*m));
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "[!] Cannot open SISX file '%s'\n", path);
        return false;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 24 || sz > 64 * 1024 * 1024L) {
        fclose(fp);
        fprintf(stderr, "[!] Invalid SISX size for '%s'\n", path);
        return false;
    }
    uint8_t *raw = malloc((size_t)sz);
    if (!raw || fread(raw, 1, (size_t)sz, fp) != (size_t)sz) {
        fclose(fp);
        free(raw);
        fprintf(stderr, "[!] Failed to read SISX file '%s'\n", path);
        return false;
    }
    fclose(fp);

    if (rd_le32(raw) != 0x10201A7AU) {
        free(raw);
        fprintf(stderr, "[!] '%s' is not a valid Symbian 9 SISX package (bad magic)\n", path);
        return false;
    }
    m->uid = rd_le32(raw + 8);

    size_t pos = 16;
    uint32_t ctag;
    const uint8_t *cval;
    size_t clen;
    if (!sis_next_tlv(raw, &pos, (size_t)sz, &ctag, &cval, &clen) || ctag != 0x0C) {
        free(raw);
        fprintf(stderr, "[!] Missing SISContents in '%s'\n", path);
        return false;
    }

    size_t cp = 0;
    uint32_t tag;
    const uint8_t *val;
    size_t vlen;
    while (sis_next_tlv(cval, &cp, clen, &tag, &val, &vlen)) {
        if (tag == 0x0D) {
            parse_controller_tlv(val, vlen, m);
            break;
        } else if (tag == 0x03 && vlen > 12) { /* SISCompressed controller */
            uint32_t method = rd_le32(val);
            uint64_t ulen64 = (uint64_t)rd_le32(val + 4) | ((uint64_t)rd_le32(val + 8) << 32);
            if (method == 0 && ulen64 <= vlen - 12) {
                parse_controller_tlv(val + 12, (size_t)ulen64, m);
            } else if (method == 1 && ulen64 > 0 && ulen64 <= 16ULL * 1024ULL * 1024ULL) {
                uLongf dlen = (uLongf)ulen64;
                uint8_t *dec = malloc((size_t)dlen);
                if (dec && uncompress(dec, &dlen, val + 12, (uLong)(vlen - 12)) == Z_OK) {
                    parse_controller_tlv(dec, (size_t)dlen, m);
                }
                free(dec);
            }
            break;
        }
    }

    free(raw);
    return m->uid != 0;
}

static bool looks_like_sisx_arg(const char *s)
{
    if (!s || !*s) return false;
    size_t len = strlen(s);
    if (len >= 5 && strcasecmp(s + len - 5, ".sisx") == 0) return true;
    if (len >= 4 && strcasecmp(s + len - 4, ".sis") == 0) return true;
    return (access(s, F_OK) == 0);
}

static int run_uninstall_trk(bb5_trk_t *trk, const char *target, char drive_override, bool dry_run)
{
    if (looks_like_sisx_arg(target)) {
        sisx_manifest_t m;
        if (!parse_sisx_manifest(target, &m)) return -1;
        if (is_protected_uid(m.uid)) {
            fprintf(stderr, "[!] Refusing to uninstall protected/system UID 0x%08X.\n", m.uid);
            sisx_manifest_free(&m);
            return -2;
        }

        printf("[*] %s SISX '%s' (UID 0x%08X, %zu manifest entries)...\n",
               dry_run ? "Inspecting (dry-run)" : "Uninstalling", target, m.uid, m.num_paths);

        char tmp_job[64];
        snprintf(tmp_job, sizeof(tmp_job), "/tmp/bb5h_job_%d.txt", (int)getpid());
        FILE *jf = fopen(tmp_job, "w");
        if (!jf) {
            fprintf(stderr, "[!] Cannot create temp job file '%s'\n", tmp_job);
            sisx_manifest_free(&m);
            return -1;
        }
        fprintf(jf, "DRY=%d\nUID=%08x\n", dry_run ? 1 : 0, m.uid);
        for (size_t i = 0; i < m.num_paths; i++) {
            const char *p = m.paths[i];
            if (p[0] == '!' && p[1] == ':') {
                if (drive_override == 'C' || drive_override == 'E') {
                    fprintf(jf, "DEL=%c:%s\n", drive_override, p + 2);
                } else {
                    fprintf(jf, "DEL=C:%s\n", p + 2);
                    fprintf(jf, "DEL=E:%s\n", p + 2);
                }
            } else {
                fprintf(jf, "DEL=%s\n", p);
            }
        }
        fprintf(jf, "END\n");
        fclose(jf);
        sisx_manifest_free(&m);

        int urc = bb5_trk_upload_file(trk, tmp_job, "C:\\data\\bb5h_in.txt");
        unlink(tmp_job);
        if (urc < 0) return -1;

        if (launch_helper(trk, "job C:\\data\\bb5h_in.txt", false) < 0) return -1;
        bb5_trk_listen_logs(trk, 5000);
        return 0;
    }

    const char *hex = target;
    if (strncasecmp(hex, "0x", 2) == 0) hex += 2;
    if (!*hex || strlen(hex) > 8 || strspn(hex, "0123456789abcdefABCDEF") != strlen(hex)) {
        fprintf(stderr, "[!] Expected a .sisx/.sis path or hex UID (got '%s').\n", target);
        return -2;
    }
    uint32_t target_uid = (uint32_t)strtoul(hex, NULL, 16);
    if (is_protected_uid(target_uid)) {
        fprintf(stderr, "[!] Refusing to uninstall protected/system UID 0x%08X.\n", target_uid);
        return -2;
    }

    char launch_args[48];
    if (dry_run) snprintf(launch_args, sizeof(launch_args), "uninstall --dry-run %08x", target_uid);
    else snprintf(launch_args, sizeof(launch_args), "uninstall %08x", target_uid);

    printf("[*] %s package UID 0x%08X via TRK...\n",
           dry_run ? "Inspecting (dry-run)" : "Uninstalling", target_uid);

    if (launch_helper(trk, launch_args, false) < 0) return -1;
    bb5_trk_listen_logs(trk, 5000);
    return 0;
}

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
            fprintf(stderr, "Usage: %s %s <remote_path> %s\n",
                    argv[0], argv[1], strcmp(argv[1], "pull") == 0 ? "<local_path> " : "");
            return 1;
        }

        const char *remote_path = argv[2];
        const char *local_path = (strcmp(argv[1], "cat") == 0) ? "-" : NULL;

        int arg_idx = 3;
        if (strcmp(argv[1], "pull") == 0) {
            if (argc < 4) {
                fprintf(stderr, "Usage: %s pull <remote_path> <local_path>\n", argv[0]);
                return 1;
            }
            local_path = argv[3];
            arg_idx = 4;
        }
        (void)arg_idx;

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) != 0) {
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
            fprintf(stderr, "Usage: %s push <local_path> <remote_path>\n", argv[0]);
            return 1;
        }

        const char *local_path = argv[2];
        const char *remote_path = argv[3];

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) != 0) {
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
            fprintf(stderr, "Usage: %s peek <addr> [len]\n", argv[0]);
            return 1;
        }

        uint32_t addr = (uint32_t)strtoul(argv[2], NULL, 0);
        uint16_t length = 64;

        int idx = 3;
        if (idx < argc && argv[idx][0] != '-') {
            length = (uint16_t)strtoul(argv[idx++], NULL, 0);
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) != 0 || bb5_trk_connect(&trk) != 0) {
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
            fprintf(stderr, "Usage: %s install <package.sisx> [--drive <C|E>]\n", argv[0]);
            return 1;
        }

        const char *sis_path = NULL;
        char target_drive = 'E';
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--drive") == 0 || strcmp(argv[i], "-d") == 0) {
                if (i + 1 < argc) target_drive = (char)toupper((unsigned char)argv[++i][0]);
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
        if (bb5_trk_open(&trk, NULL, NULL) == 0) {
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

        /* Do NOT touch OBEX automatically - it resets USB interfaces and crashes App TRK on the phone */
        fprintf(stderr, "[!] App TRK installation failed or TRK not detected.\n");
        return 1;
    }

    /* ================================================================== */
    /* 2b. Subcommand: uninstall                                          */
    /* Syntax:                                                            */
    /*   bb5-tools uninstall <pkg.sisx|UID> [--drive C|E] [--dry-run]     */
    /* ================================================================== */
    if (strcmp(argv[1], "uninstall") == 0) {
        const char *target = NULL;
        char drive_override = '\0';
        bool dry_run = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--dry-run") == 0 || strcmp(argv[i], "-n") == 0) {
                dry_run = true;
            } else if ((strcmp(argv[i], "--drive") == 0 || strcmp(argv[i], "-d") == 0) && i + 1 < argc) {
                drive_override = (char)toupper((unsigned char)argv[++i][0]);
            } else if (!target) {
                target = argv[i];
            }
        }
        if (!target) {
            fprintf(stderr, "Usage: %s uninstall <package.sisx|app_UID> [--drive <C|E>] [--dry-run]\n", argv[0]);
            return 1;
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) != 0) {
            fprintf(stderr, "[!] Failed to open TRK port\n");
            return 1;
        }
        if (bb5_trk_connect(&trk) != 0) {
            fprintf(stderr, "[!] Failed to connect to TRK\n");
            bb5_trk_close(&trk);
            return 1;
        }
        int rc = run_uninstall_trk(&trk, target, drive_override, dry_run);
        bb5_trk_close(&trk);
        return (rc == 0) ? 0 : ((rc == -2) ? 2 : 1);
    }

    /* ================================================================== */
    /* 2c. Subcommand: reinstall                                          */
    /* Syntax:                                                            */
    /*   bb5-tools reinstall <package.sisx> [--drive <C|E>]               */
    /* ================================================================== */
    if (strcmp(argv[1], "reinstall") == 0) {
        const char *sis_path = NULL;
        char target_drive = 'E';
        char drive_override = '\0';
        for (int i = 2; i < argc; i++) {
            if ((strcmp(argv[i], "--drive") == 0 || strcmp(argv[i], "-d") == 0) && i + 1 < argc) {
                target_drive = (char)toupper((unsigned char)argv[++i][0]);
                drive_override = target_drive;
            } else if (strcasecmp(argv[i], "E") == 0 || strcasecmp(argv[i], "E:") == 0) {
                target_drive = 'E';
                drive_override = 'E';
            } else if (strcasecmp(argv[i], "C") == 0 || strcasecmp(argv[i], "C:") == 0) {
                target_drive = 'C';
                drive_override = 'C';
            } else if (!sis_path) {
                sis_path = argv[i];
            }
        }
        if (!sis_path) {
            fprintf(stderr, "Usage: %s reinstall <package.sisx> [--drive <C|E>]\n", argv[0]);
            return 1;
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) != 0) {
            fprintf(stderr, "[!] Failed to open TRK port\n");
            return 1;
        }
        if (bb5_trk_connect(&trk) != 0) {
            fprintf(stderr, "[!] Failed to connect to TRK\n");
            bb5_trk_close(&trk);
            return 1;
        }
        int urc = run_uninstall_trk(&trk, sis_path, drive_override, false);
        int irc = (urc == 0) ? bb5_trk_install_sis(&trk, sis_path, target_drive) : urc;
        if (irc == 0) {
            bb5_trk_listen_logs(&trk, 5000);
        }
        bb5_trk_close(&trk);
        return (irc == 0) ? 0 : 1;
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
    /* 6. Subcommand: debug [UID|exe_path] [--gdb-port <port>]            */
    /* ================================================================== */
    if (strcmp(argv[1], "debug") == 0 || strcmp(argv[1], "logs") == 0) {
        const char *target = NULL;
        uint16_t gdb_port = 0;
        uint32_t app_uid = 0;
        bool uid_requested = false;
        bool use_helper = false;
        const char *exe_path = NULL;
        const char *launch_args = "";
        char uid_arg[11];

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--gdb-port") == 0 && i + 1 < argc) {
                gdb_port = (uint16_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--args") == 0 && i + 1 < argc) {
                launch_args = argv[++i];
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
                use_helper = true;
                snprintf(uid_arg, sizeof(uid_arg), "0x%08X", app_uid);
                launch_args = uid_arg;
                printf("[*] Resolving application UID 0x%08X through bb5-tools Helper...\n",
                       app_uid);
            }
        }

        /* Try discovered USB serial ports without USB reset or AT commands. */
        bb5_trk_t trk;
        int tty_rc = bb5_trk_open(&trk, NULL, NULL);
        if (tty_rc == 0) {
            if (bb5_trk_connect(&trk) == 0) {
                if (target) {
                    int launch_rc = -1;
                    if (use_helper) {
                        launch_rc = launch_helper(&trk, launch_args, gdb_port != 0);
                    } else if (exe_path) {
                        /* With a GDB port we leave the inferior stopped so the
                           debugger can inspect registers/memory first. */
                        launch_rc = gdb_port
                            ? bb5_trk_launch_stopped(&trk, exe_path, launch_args)
                            : bb5_trk_launch(&trk, exe_path, launch_args);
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
                                launch_rc = gdb_port
                                    ? bb5_trk_launch_stopped(&trk, alt_path, launch_args)
                                    : bb5_trk_launch(&trk, alt_path, launch_args);
                            }
                        }
                    }
                    if (launch_rc < 0) {
                        fprintf(stderr, "[!] Launch via TRK returned error. Proceeding to listen for logs...\n");
                    }
                }
                if (gdb_port) {
                    bb5_trk_gdb_proxy(&trk, gdb_port);
                } else {
                    bb5_trk_listen_logs(&trk, -1);
                }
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
        {"debug",            no_argument,       NULL, 'G'},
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
