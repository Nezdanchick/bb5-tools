/*
 * bb5-tools — Nokia BB5 diagnostics and Symbian development
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bb5_common.h"
#include "bb5_at.h"
#include "bb5_obex.h"
#include "bb5_trk.h"
#include <ctype.h>
#include <zlib.h>

static void print_usage(const char *prog)
{
    printf("Nokia BB5 diagnostics and file transfer\n\n"
           "Usage: %s [--device MODEL|RM|auto] COMMAND [arguments]\n\n"
           "Commands:\n"
           "  info                              Show phone information\n"
           "  at <command>                      Send an AT command\n"
           "  reboot                            Restart the phone\n"
           "  ls [path]                         List phone files via OBEX (default: E:)\n"
           "  mkdir <path>                      Create a phone directory via OBEX\n"
           "  rm <path>                         Delete a phone file via OBEX\n"
           "  upload <local> <remote>           Upload a file via OBEX\n"
           "  download <remote> [local_path]    Download via OBEX (default: current directory)\n"
           "\nApp TRK file and memory operations:\n"
           "  cat <phone_path>                  Print a phone file\n"
           "  pull <phone_path> [local_path]    Download (default: current directory)\n"
           "  push <local_path> <phone_path>    Upload a file\n"
           "  peek <address> [length]           Read phone memory (default: 64 bytes)\n"
           "\nApp TRK package operations:\n"
           "  install <package.sisx> [--drive C|E]  Install a package (default: E:)\n"
           "  uninstall <package.sisx|UID> [--drive C|E] [--dry-run]\n"
           "                                    Remove a package or inspect removal\n"
           "  reinstall <package.sisx> [--drive C|E]\n"
           "                                    Uninstall, then install a package\n"
           "\nApp TRK debugging:\n"
           "  debug [UID|path] [--gdb-port PORT] [--args ARGS]\n"
           "                                    Launch an app and stream logs\n"
           "                                    Without UID/path, only listen for logs\n"
           "\n"
           "OBEX commands may interrupt an active App TRK connection.\n",
           prog);
}

static const char *remote_file_name(const char *path)
{
    const char *name = path;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') name = p + 1;
    }
    return name;
}

static char *resolve_local_download_path(const char *remote_path, const char *local_path)
{
    const char *name = remote_file_name(remote_path);
    if (!*name) {
        fprintf(stderr, "[!] Remote path has no file name: %s\n", remote_path);
        return NULL;
    }

    const char *requested = (local_path && *local_path) ? local_path : ".";
    size_t dir_len = strlen(requested);
    struct stat st;
    bool is_directory = (stat(requested, &st) == 0 && S_ISDIR(st.st_mode)) ||
                        requested[dir_len - 1] == '/';
    if (!is_directory) {
        char *result = malloc(dir_len + 1);
        if (!result) {
            fprintf(stderr, "[!] Cannot allocate local path\n");
            return NULL;
        }
        memcpy(result, requested, dir_len + 1);
        return result;
    }

    size_t name_len = strlen(name);
    bool needs_separator = requested[dir_len - 1] != '/';
    char *result = malloc(dir_len + (needs_separator ? 1 : 0) + name_len + 1);
    if (!result) {
        fprintf(stderr, "[!] Cannot allocate local path\n");
        return NULL;
    }
    memcpy(result, requested, dir_len);
    size_t offset = dir_len;
    if (needs_separator) result[offset++] = '/';
    memcpy(result + offset, name, name_len + 1);
    return result;
}

typedef struct {
    uint32_t uid;
    const char *path;
    const char *name;
} bb5_app_uid_map_t;

static const bb5_app_uid_map_t kKnownAppUids[] = {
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
        print_usage(argv[0]);
        return 2;
    }

    bb5_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    int new_argc = 1;
    char *filtered_argv[64];
    filtered_argv[0] = argv[0];

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--device") == 0 && (i + 1 < argc)) {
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
        return 2;
    }

    if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "ls") == 0 || strcmp(argv[1], "mkdir") == 0 ||
        strcmp(argv[1], "rm") == 0 || strcmp(argv[1], "upload") == 0 ||
        strcmp(argv[1], "download") == 0) {
        bool is_ls = strcmp(argv[1], "ls") == 0;
        bool is_mkdir = strcmp(argv[1], "mkdir") == 0;
        bool is_rm = strcmp(argv[1], "rm") == 0;
        bool is_upload = strcmp(argv[1], "upload") == 0;
        bool is_download = strcmp(argv[1], "download") == 0;

        int expected_argc = (is_ls || is_mkdir || is_rm) ? 3 : 4;
        if (argc != expected_argc && !(is_ls && argc == 2) &&
            !(is_download && argc == 3)) {
            if (is_ls) fprintf(stderr, "Usage: %s ls [phone_path]\n", argv[0]);
            else if (is_mkdir) fprintf(stderr, "Usage: %s mkdir <phone_path>\n", argv[0]);
            else if (is_rm) fprintf(stderr, "Usage: %s rm <phone_path>\n", argv[0]);
            else if (is_upload) fprintf(stderr, "Usage: %s upload <local_file> <phone_path>\n", argv[0]);
            else fprintf(stderr, "Usage: %s download <phone_path> [local_file_or_directory]\n", argv[0]);
            return 2;
        }

        const char *path = (argc >= 3) ? argv[2] : "E:";
        char *download_path = is_download
            ? resolve_local_download_path(argv[2], argc == 4 ? argv[3] : NULL)
            : NULL;
        if (is_download && !download_path) return 1;
        if (bb5_usb_connect(&ctx) < 0) {
            free(download_path);
            return 1;
        }
        int res;
        if (is_ls) res = bb5_obex_ls(&ctx, path);
        else if (is_mkdir) res = bb5_obex_mkdir(&ctx, argv[2]);
        else if (is_rm) res = bb5_obex_rm(&ctx, argv[2]);
        else if (is_upload) res = bb5_obex_push(&ctx, argv[2], argv[3]);
        else res = bb5_obex_get_file(&ctx, argv[2], download_path);
        bb5_usb_disconnect(&ctx);
        free(download_path);
        return res;
    }

    /* Download a phone file over App TRK. */
    if (strcmp(argv[1], "cat") == 0 || strcmp(argv[1], "pull") == 0) {
        bool is_pull = strcmp(argv[1], "pull") == 0;
        if (argc < 3 || (is_pull && argc > 4)) {
            if (is_pull)
                fprintf(stderr, "Usage: %s pull <remote_path> [local_file_or_directory]\n", argv[0]);
            else
                fprintf(stderr, "Usage: %s cat <remote_path>\n", argv[0]);
            return 1;
        }

        const char *remote_path = argv[2];
        const char *local_path = is_pull ? NULL : "-";
        char *resolved_local_path = NULL;
        if (is_pull) {
            if (argc == 4 && strcmp(argv[3], "-") == 0) {
                local_path = "-";
            } else {
                resolved_local_path = resolve_local_download_path(
                    remote_path, argc == 4 ? argv[3] : NULL);
                if (!resolved_local_path) return 1;
                local_path = resolved_local_path;
            }
        }

        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) != 0) {
            fprintf(stderr, "[!] Failed to open TRK port\n");
            free(resolved_local_path);
            return 1;
        }
        if (bb5_trk_connect(&trk) != 0) {
            fprintf(stderr, "[!] Failed to connect to TRK\n");
            bb5_trk_close(&trk);
            free(resolved_local_path);
            return 1;
        }

        int res = bb5_trk_download_file(&trk, remote_path, local_path);
        bb5_trk_close(&trk);
        free(resolved_local_path);
        return (res == 0) ? 0 : 1;
    }

    /* Upload a phone file over App TRK. */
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

    /* Read phone memory over App TRK. */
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

    /* Install a SIS/SISX package through App TRK. */
    if (strcmp(argv[1], "install") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s install <package.sisx> [--drive <C|E>]\n", argv[0]);
            return 1;
        }

        const char *sis_path = NULL;
        char target_drive = 'E';
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--drive") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Usage: %s install <package.sisx> [--drive <C|E>]\n", argv[0]);
                    return 2;
                }
                target_drive = (char)toupper((unsigned char)argv[++i][0]);
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[!] Unknown install option: %s\n", argv[i]);
                return 2;
            } else if (!sis_path) {
                sis_path = argv[i];
            } else {
                fprintf(stderr, "[!] Unexpected install argument: %s\n", argv[i]);
                return 2;
            }
        }

        if (!sis_path) {
            fprintf(stderr, "[!] Error: No SIS/SISX package path specified.\n");
            return 1;
        }
        if (target_drive != 'C' && target_drive != 'E') {
            fprintf(stderr, "[!] Invalid install drive: %c (expected C or E)\n", target_drive);
            return 2;
        }

        /* Use App TRK silent installation; do not fall back to OBEX. */
        bb5_trk_t trk;
        if (bb5_trk_open(&trk, NULL, NULL) == 0) {
            if (bb5_trk_connect(&trk) == 0) {
                int trk_rc = bb5_trk_install_sis(&trk, sis_path, target_drive);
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
            if (strcmp(argv[i], "--dry-run") == 0) {
                dry_run = true;
            } else if (strcmp(argv[i], "--drive") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Usage: %s uninstall <package.sisx|app_UID> [--drive <C|E>] [--dry-run]\n", argv[0]);
                    return 2;
                }
                drive_override = (char)toupper((unsigned char)argv[++i][0]);
                if (drive_override != 'C' && drive_override != 'E') {
                    fprintf(stderr, "[!] Invalid uninstall drive: %c (expected C or E)\n", drive_override);
                    return 2;
                }
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[!] Unknown uninstall option: %s\n", argv[i]);
                return 2;
            } else if (!target) {
                target = argv[i];
            } else {
                fprintf(stderr, "[!] Unexpected uninstall argument: %s\n", argv[i]);
                return 2;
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
            if (strcmp(argv[i], "--drive") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Usage: %s reinstall <package.sisx> [--drive <C|E>]\n", argv[0]);
                    return 2;
                }
                target_drive = (char)toupper((unsigned char)argv[++i][0]);
                if (target_drive != 'C' && target_drive != 'E') {
                    fprintf(stderr, "[!] Invalid install drive: %c (expected C or E)\n", target_drive);
                    return 2;
                }
                drive_override = target_drive;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[!] Unknown reinstall option: %s\n", argv[i]);
                return 2;
            } else if (!sis_path) {
                sis_path = argv[i];
            } else {
                fprintf(stderr, "[!] Unexpected reinstall argument: %s\n", argv[i]);
                return 2;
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
        bb5_trk_close(&trk);
        return (irc == 0) ? 0 : 1;
    }

    /* ================================================================== */
    /* 3. Subcommand: reboot                                              */
    /* ================================================================== */
    if (strcmp(argv[1], "reboot") == 0) {
        if (argc != 2) {
            fprintf(stderr, "Usage: %s reboot\n", argv[0]);
            return 2;
        }
        if (bb5_usb_connect(&ctx) < 0) return 1;

        int res = bb5_at_reboot(&ctx);
        bb5_usb_disconnect(&ctx);

        printf("\n============================================================\n");
        printf("[*] Sent AT+CFUN reset command.\n");
        printf("[!] NOTE: Nokia Symbian S60 modem firmware may ignore AT reboot.\n");
        printf("    If the phone does not restart automatically, restart it manually.\n");
        printf("============================================================\n\n");
        return res;
    }

    /* ================================================================== */
    /* 4. Subcommand: info                                                */
    /* ================================================================== */
    if (strcmp(argv[1], "info") == 0) {
        ctx.verbose = 1;
        if (bb5_usb_connect(&ctx) < 0) return 1;
        int res = bb5_at_info(&ctx);
        bb5_usb_disconnect(&ctx);
        return res;
    }

    /* ================================================================== */
    /* 5. Subcommand: at                                                  */
    /* ================================================================== */
    if (strcmp(argv[1], "at") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s at \"<command>\"\n", argv[0]);
            return 1;
        }
        if (bb5_usb_connect(&ctx) < 0) return 1;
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
    if (strcmp(argv[1], "debug") == 0) {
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

    fprintf(stderr, "[!] Unknown command: %s\n", argv[1]);
    print_usage(argv[0]);
    return 2;
}
