/*
 * elf2e32.c — Native ARM ELF/Binary to Symbian OS v9 (EKA2) E32Image Converter
 * Also acts as a transparent linker wrapper (--ld <lld>) for CMake toolchains.
 *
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
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* -------------------------------------------------------------------------- */
/* Byte-order helpers (little-endian host / target)                           */
/* -------------------------------------------------------------------------- */

static inline uint16_t rd16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static inline void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

/* -------------------------------------------------------------------------- */
/* Dynamic byte buffer                                                        */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} buf_t;

static bool buf_reserve(buf_t *b, size_t extra) {
    if (b->len + extra <= b->cap) return true;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + extra) ncap *= 2;
    uint8_t *nd = realloc(b->data, ncap);
    if (!nd) return false;
    b->data = nd;
    b->cap = ncap;
    return true;
}

static bool buf_append(buf_t *b, const void *src, size_t n) {
    if (!buf_reserve(b, n)) return false;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    return true;
}

static bool buf_append_u16(buf_t *b, uint16_t v) {
    uint8_t raw[2];
    wr16(raw, v);
    return buf_append(b, raw, 2);
}

static bool buf_append_u32(buf_t *b, uint32_t v) {
    uint8_t raw[4];
    wr32(raw, v);
    return buf_append(b, raw, 4);
}

static bool buf_append_zeros(buf_t *b, size_t n) {
    if (!buf_reserve(b, n)) return false;
    if (n > 0) memset(b->data + b->len, 0, n);
    b->len += n;
    return true;
}

/* -------------------------------------------------------------------------- */
/* Symbian ABI Database (symbian_abi.json + built-in fallback ordinals)       */
/* -------------------------------------------------------------------------- */

#define DEFAULT_EUSER_DLL "euser{000a0000}[100039e5].dll"

typedef struct {
    char    *sym;
    char    *dll;
    uint32_t ordinal;
    int      prio;
} abi_entry_t;

typedef struct {
    abi_entry_t *entries;
    size_t       count;
    size_t       cap;
} abi_db_t;

static int dll_priority(const char *dll_name, bool prefer_kernel) {
    if (prefer_kernel) {
        if (strncmp(dll_name, "ekern", 5) == 0) return 0;
        if (strncmp(dll_name, "euser", 5) == 0) return 1;
        if (strncmp(dll_name, "efsrv", 5) == 0) return 2;
        if (strncmp(dll_name, "iscapi", 6) == 0) return 3;
    } else {
        if (strncmp(dll_name, "euser", 5) == 0) return 0;
        if (strncmp(dll_name, "efsrv", 5) == 0) return 1;
        if (strncmp(dll_name, "iscapi", 6) == 0) return 2;
        if (strncmp(dll_name, "ekern", 5) == 0) return 3;
    }
    return 99;
}

static void abi_db_add(abi_db_t *db, const char *sym, const char *dll, uint32_t ord, int prio) {
    if (db->count == db->cap) {
        size_t ncap = db->cap ? db->cap * 2 : 512;
        abi_entry_t *ne = realloc(db->entries, ncap * sizeof(*ne));
        if (!ne) return;
        db->entries = ne;
        db->cap = ncap;
    }
    db->entries[db->count].sym = strdup(sym);
    db->entries[db->count].dll = strdup(dll);
    db->entries[db->count].ordinal = ord;
    db->entries[db->count].prio = prio;
    db->count++;
}

static void abi_db_free(abi_db_t *db) {
    for (size_t i = 0; i < db->count; i++) {
        free(db->entries[i].sym);
        free(db->entries[i].dll);
    }
    free(db->entries);
    memset(db, 0, sizeof(*db));
}

static int abi_cmp_sort(const void *a, const void *b) {
    const abi_entry_t *ea = (const abi_entry_t *)a;
    const abi_entry_t *eb = (const abi_entry_t *)b;
    int c = strcmp(ea->sym, eb->sym);
    if (c != 0) return c;
    return (ea->prio < eb->prio) ? -1 : (ea->prio > eb->prio ? 1 : 0);
}

static int abi_cmp_search(const void *key, const void *elem) {
    const char *sym = (const char *)key;
    const abi_entry_t *e = (const abi_entry_t *)elem;
    return strcmp(sym, e->sym);
}

static void abi_db_finalize(abi_db_t *db) {
    if (db->count <= 1) return;
    qsort(db->entries, db->count, sizeof(db->entries[0]), abi_cmp_sort);
    /* Deduplicate keeping lowest prio (already sorted first) */
    size_t w = 0;
    for (size_t r = 0; r < db->count; r++) {
        if (w > 0 && strcmp(db->entries[r].sym, db->entries[w - 1].sym) == 0) {
            free(db->entries[r].sym);
            free(db->entries[r].dll);
            continue;
        }
        if (w != r) db->entries[w] = db->entries[r];
        w++;
    }
    db->count = w;
}

static const abi_entry_t *abi_db_find(const abi_db_t *db, const char *sym) {
    if (!db->entries || db->count == 0) return NULL;
    return bsearch(sym, db->entries, db->count, sizeof(db->entries[0]), abi_cmp_search);
}

static void abi_db_add_fallbacks(abi_db_t *db, bool prefer_kernel) {
    static const struct {
        const char *sym;
        uint32_t ord;
    } kFallbacks[] = {
        { "_ZN8UserHeap15SetupThreadHeapEiR24SStdEpocThreadCreateInfo", 1360 },
        { "_ZN4User11InitProcessEv", 585 },
        { "_ZN4User4ExitEi", 641 },
        { "_ZN4User17LoadLogicalDeviceERK7TDesC16", 624 },
        { "_ZN4User17FreeLogicalDeviceERK7TDesC16", 623 },
        { "_ZN4User9InfoPrintERK7TDesC16", 668 },
        { "_ZN4User5AfterE27TTimeIntervalMicroSeconds32", 645 },
        { "_ZN4User11CommandLineER6TDes16", 583 },
        { "_ZN4User17CommandLineLengthEv", 622 },
        { "_ZN4User12LeaveIfErrorEi", 593 },
        { "_ZN4User5PanicERK7TDesC16i", 650 },
        { "_ZN8RProcess6CreateERK7TDesC16S2_10TOwnerType", 1324 },
        { "_ZN8RProcess6ResumeEv", 1326 },
        { "_ZN11RHandleBase5CloseEv", 120 },
        { "_ZN6RDebug6PrintfEPKcz", 915 },
        { "_ZN6RDebug8RawPrintERK7TDesC16", 916 },
    };
    int prio = prefer_kernel ? 50 : 10;
    for (size_t i = 0; i < sizeof(kFallbacks) / sizeof(kFallbacks[0]); i++) {
        abi_db_add(db, kFallbacks[i].sym, DEFAULT_EUSER_DLL, kFallbacks[i].ord, prio);
    }
}

/* Minimal JSON parser specifically for { "dll_name": { "symbol": ordinal, ... }, ... } */
static const char *skip_ws(const char *p) {
    while (*p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    return p;
}

static bool parse_json_str(const char **pp, char *out, size_t out_sz) {
    const char *p = skip_ws(*pp);
    if (*p != '"') return false;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p) {
            char esc = *p++;
            switch (esc) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            default: c = esc; break;
            }
        }
        if (n + 1 < out_sz) out[n++] = c;
    }
    if (*p != '"') return false;
    out[n] = '\0';
    *pp = p + 1;
    return true;
}

static bool parse_json_uint(const char **pp, uint32_t *out) {
    const char *p = skip_ws(*pp);
    if (!isdigit((unsigned char)*p)) return false;
    char *end = NULL;
    unsigned long v = strtoul(p, &end, 10);
    if (end == p) return false;
    *out = (uint32_t)v;
    *pp = end;
    return true;
}

static bool abi_db_load_json(abi_db_t *db, const char *path, bool prefer_kernel) {
    size_t sz = 0;
    uint8_t *raw = symbian_read_file(path, &sz);
    if (!raw) return false;

    const char *p = skip_ws((const char *)raw);
    if (*p != '{') {
        free(raw);
        return false;
    }
    p++;

    size_t dll_count = 0;
    char dll_name[256];
    char sym_name[1024];

    while (1) {
        p = skip_ws(p);
        if (*p == '}') { p++; break; }
        if (*p == ',') { p++; continue; }
        if (!parse_json_str(&p, dll_name, sizeof(dll_name))) break;
        p = skip_ws(p);
        if (*p != ':') break;
        p++;
        p = skip_ws(p);
        if (*p != '{') break;
        p++;

        int prio = dll_priority(dll_name, prefer_kernel);
        dll_count++;

        while (1) {
            p = skip_ws(p);
            if (*p == '}') { p++; break; }
            if (*p == ',') { p++; continue; }
            if (!parse_json_str(&p, sym_name, sizeof(sym_name))) break;
            p = skip_ws(p);
            if (*p != ':') break;
            p++;
            uint32_t ord = 0;
            if (!parse_json_uint(&p, &ord)) break;
            abi_db_add(db, sym_name, dll_name, ord, prio);
        }
    }

    free(raw);
    (void)dll_count;
    return true;
}

/* -------------------------------------------------------------------------- */
/* E32 Image Builder                                                          */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint32_t uid1;
    uint32_t uid2;
    uint32_t uid3;
    uint32_t secure_id;
    uint32_t vendor_id;
    uint64_t capabilities;
    uint32_t entry_point_offset;
    uint32_t export_point_offset;
    uint32_t heap_min;
    uint32_t heap_max;
    uint32_t stack_size;
    uint16_t priority;
    uint16_t cpu_id;
    bool     is_dll;
    bool     is_ldd;
    bool     uid1_set;
    bool     uid2_set;
    bool     sid_set;
    bool     entry_set;
    bool     raw_input;
    const char *abi_db_path;
} e32_opts_t;

typedef struct {
    char     *dll_name;
    uint32_t *iat_slots;
    size_t    count;
    size_t    cap;
} dll_import_grp_t;

static void add_dll_import(dll_import_grp_t **grps, size_t *num_grps,
                           const char *dll_name, uint32_t iat_slot) {
    for (size_t i = 0; i < *num_grps; i++) {
        if (strcmp((*grps)[i].dll_name, dll_name) == 0) {
            dll_import_grp_t *g = &(*grps)[i];
            if (g->count == g->cap) {
                g->cap = g->cap ? g->cap * 2 : 16;
                g->iat_slots = realloc(g->iat_slots, g->cap * sizeof(uint32_t));
            }
            g->iat_slots[g->count++] = iat_slot;
            return;
        }
    }
    *grps = realloc(*grps, (*num_grps + 1) * sizeof(dll_import_grp_t));
    dll_import_grp_t *g = &(*grps)[*num_grps];
    g->dll_name = strdup(dll_name);
    g->cap = 16;
    g->iat_slots = malloc(g->cap * sizeof(uint32_t));
    g->iat_slots[0] = iat_slot;
    g->count = 1;
    (*num_grps)++;
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t ua = *(const uint32_t *)a;
    uint32_t ub = *(const uint32_t *)b;
    return (ua < ub) ? -1 : (ua > ub ? 1 : 0);
}

static bool build_e32_image(const e32_opts_t *opts,
                            const uint8_t *in_code, size_t in_code_sz,
                            const uint8_t *import_bytes, size_t import_sz,
                            size_t dll_ref_count,
                            const uint32_t *relocs_in, size_t num_relocs_in,
                            const char *out_path) {
    const uint32_t header_size = 156;
    buf_t code = {0};
    if (!buf_append(&code, in_code, in_code_sz)) return false;

    uint32_t flags = 0x0200002A; /* HdrFmt_V | EKA2 | EABI | NoCallEntryPoint */
    if (import_sz > 0) flags |= 0x10000000; /* KImageImpFmt_ELF */

    uint32_t *relocs = NULL;
    size_t num_relocs = num_relocs_in;
    if (num_relocs > 0) {
        relocs = malloc((num_relocs + (opts->is_dll ? 1 : 0)) * sizeof(uint32_t));
        memcpy(relocs, relocs_in, num_relocs * sizeof(uint32_t));
    } else if (opts->is_dll) {
        relocs = malloc(sizeof(uint32_t));
    }

    uint32_t export_dir_offset = 0;
    int32_t  export_dir_count = 0;
    if (opts->is_dll) {
        flags |= 0x01; /* KImageDll */
        if (opts->is_ldd) flags &= ~0x02U; /* LDDs have _E32Dll entry point */
        export_dir_count = 1;
        while (code.len % 4 != 0) buf_append_zeros(&code, 1);
        uint32_t exp_val = opts->export_point_offset ? opts->export_point_offset : opts->entry_point_offset;
        export_dir_offset = header_size + (uint32_t)code.len + 4;
        buf_append_u32(&code, (uint32_t)export_dir_count);
        /* Export dir entries are relocated relative to iCodeBase (0x8000) */
        buf_append_u32(&code, 0x8000U + exp_val);
        relocs[num_relocs++] = export_dir_offset - header_size;
    }

    uint32_t code_size = (uint32_t)code.len;
    uint32_t code_offset = header_size;
    uint32_t data_offset = 0;
    uint32_t import_offset = (import_sz > 0) ? (code_offset + code_size) : 0;

    buf_t imp = {0};
    if (import_sz > 0) {
        buf_append(&imp, import_bytes, import_sz);
        while (imp.len % 4 != 0) buf_append_zeros(&imp, 1);
    }

    buf_t reloc_sec = {0};
    uint32_t code_reloc_offset = 0;
    if (num_relocs > 0) {
        qsort(relocs, num_relocs, sizeof(uint32_t), u32_cmp);
        /* Deduplicate */
        size_t uniq = 0;
        for (size_t i = 0; i < num_relocs; i++) {
            if (uniq == 0 || relocs[i] != relocs[uniq - 1]) {
                relocs[uniq++] = relocs[i];
            }
        }

        buf_t blocks = {0};
        size_t i = 0;
        while (i < uniq) {
            uint32_t page = relocs[i] & 0xFFFFF000U;
            size_t j = i;
            while (j < uniq && (relocs[j] & 0xFFFFF000U) == page) j++;
            uint32_t n_entries = (uint32_t)(j - i);
            uint32_t block_size = 8 + 2 * n_entries;
            bool pad = (block_size % 4 != 0);
            if (pad) block_size += 2;
            buf_append_u32(&blocks, page);
            buf_append_u32(&blocks, block_size);
            for (size_t k = i; k < j; k++) {
                buf_append_u16(&blocks, (uint16_t)((relocs[k] & 0x0FFFU) | 0x3000U));
            }
            if (pad) buf_append_u16(&blocks, 0);
            i = j;
        }

        buf_append_u32(&reloc_sec, (uint32_t)blocks.len);
        buf_append_u32(&reloc_sec, (uint32_t)uniq);
        buf_append(&reloc_sec, blocks.data, blocks.len);
        free(blocks.data);

        code_reloc_offset = code_offset + code_size + (uint32_t)imp.len;
    }

    uint32_t uid_chk = symbian_uid_checksum(opts->uid1, opts->uid2, opts->uid3);
    uint8_t hdr[156];
    memset(hdr, 0, sizeof(hdr));
    wr32(hdr + 0x00, opts->uid1);
    wr32(hdr + 0x04, opts->uid2);
    wr32(hdr + 0x08, opts->uid3);
    wr32(hdr + 0x0C, uid_chk);
    memcpy(hdr + 0x10, "EPOC", 4);
    wr32(hdr + 0x14, 0); /* iHeaderCrc placeholder */
    wr32(hdr + 0x18, 0x000A0000); /* iModuleVersion 10.0 */
    wr32(hdr + 0x1C, 0); /* uncompressed */
    wr32(hdr + 0x20, 0x01000000); /* iToolsVersion */
    wr32(hdr + 0x24, 0);
    wr32(hdr + 0x28, 0);
    wr32(hdr + 0x2C, flags);
    wr32(hdr + 0x30, code_size);
    wr32(hdr + 0x34, 0); /* iDataSize */
    wr32(hdr + 0x38, opts->heap_min);
    wr32(hdr + 0x3C, opts->heap_max);
    wr32(hdr + 0x40, opts->stack_size);
    wr32(hdr + 0x44, 0); /* iBssSize */
    wr32(hdr + 0x48, opts->entry_point_offset);
    wr32(hdr + 0x4C, 0x8000); /* iCodeBase */
    wr32(hdr + 0x50, opts->is_dll ? 0 : 0x400000); /* iDataBase */
    wr32(hdr + 0x54, (uint32_t)dll_ref_count);
    wr32(hdr + 0x58, export_dir_offset);
    wr32(hdr + 0x5C, (uint32_t)export_dir_count);
    wr32(hdr + 0x60, code_size); /* iTextSize */
    wr32(hdr + 0x64, code_offset);
    wr32(hdr + 0x68, data_offset);
    wr32(hdr + 0x6C, import_offset);
    wr32(hdr + 0x70, code_reloc_offset);
    wr32(hdr + 0x74, 0); /* iDataRelocOffset */
    wr16(hdr + 0x78, opts->priority);
    wr16(hdr + 0x7A, opts->cpu_id);
    wr32(hdr + 0x7C, 0); /* iUncompressedSize */
    wr32(hdr + 0x80, opts->secure_id);
    wr32(hdr + 0x84, opts->vendor_id);
    wr64(hdr + 0x88, opts->capabilities);

    uint32_t hcrc = symbian_e32_header_crc32(hdr);
    wr32(hdr + 0x14, hcrc);

    buf_t final_img = {0};
    buf_append(&final_img, hdr, sizeof(hdr));
    buf_append(&final_img, code.data, code.len);
    buf_append(&final_img, imp.data, imp.len);
    buf_append(&final_img, reloc_sec.data, reloc_sec.len);

    bool ok = symbian_write_file(out_path, final_img.data, final_img.len);
    if (ok) {
        printf("[+] Generated E32Image: %s (%zu bytes, UID3: 0x%08X, Caps: 0x%llX)\n",
               out_path, final_img.len, opts->uid3, (unsigned long long)opts->capabilities);
    } else {
        fprintf(stderr, "[!] Failed to write E32Image: %s\n", out_path);
    }

    free(final_img.data);
    free(reloc_sec.data);
    free(imp.data);
    free(code.data);
    free(relocs);
    return ok;
}

static int convert_elf_to_e32(const char *in_path, const char *out_path,
                              e32_opts_t *opts, const char *argv0) {
    size_t in_sz = 0;
    uint8_t *in_data = symbian_read_file(in_path, &in_sz);
    if (!in_data) {
        fprintf(stderr, "[!] Failed to read input file '%s': %s\n", in_path, strerror(errno));
        return 1;
    }

    if (opts->is_ldd) {
        opts->is_dll = true;
        if (!opts->uid1_set) opts->uid1 = 0x10000079; /* KDynamicLibraryUidValue */
        if (!opts->uid2_set) opts->uid2 = 0x100000AF; /* KLogicalDeviceUidValue */
    } else if (opts->is_dll) {
        if (!opts->uid1_set) opts->uid1 = 0x10000079;
        if (!opts->uid2_set) opts->uid2 = 0x1000008D;
    }
    if (!opts->sid_set) opts->secure_id = opts->uid3;

    abi_db_t abi = {0};
    abi_db_add_fallbacks(&abi, opts->is_ldd);
    char abi_path[PATH_MAX];
    if (symbian_find_data_file(opts->abi_db_path, "BB5_SYMBIAN_ABI", argv0,
                               "symbian_abi.json", abi_path, sizeof(abi_path))) {
        if (!abi_db_load_json(&abi, abi_path, opts->is_ldd)) {
            fprintf(stderr, "[!] Warning: failed to parse ABI DB '%s'\n", abi_path);
        }
    }
    abi_db_finalize(&abi);

    uint8_t *code_buf = NULL;
    size_t   code_sz = 0;
    uint32_t *relocs = NULL;
    size_t    num_relocs = 0;
    size_t    cap_relocs = 0;
    buf_t     imp_sec = {0};
    size_t    dll_ref_count = 0;

    bool is_elf = (!opts->raw_input && in_sz >= 52 &&
                   in_data[0] == 0x7F && in_data[1] == 'E' &&
                   in_data[2] == 'L' && in_data[3] == 'F');

    if (!is_elf) {
        code_buf = malloc(in_sz);
        memcpy(code_buf, in_data, in_sz);
        code_sz = in_sz;
    } else {
        uint32_t e_entry     = rd32(in_data + 24);
        uint32_t e_phoff     = rd32(in_data + 28);
        uint32_t e_shoff     = rd32(in_data + 32);
        uint16_t e_phentsize = rd16(in_data + 42);
        uint16_t e_phnum     = rd16(in_data + 44);
        uint16_t e_shentsize = rd16(in_data + 46);
        uint16_t e_shnum     = rd16(in_data + 48);
        uint16_t e_shstrndx  = rd16(in_data + 50);

        bool have_load = false;
        uint32_t min_vaddr = 0;
        uint32_t max_end = 0;

        for (uint16_t i = 0; i < e_phnum; i++) {
            size_t off = (size_t)e_phoff + i * e_phentsize;
            if (off + 32 > in_sz) break;
            uint32_t p_type   = rd32(in_data + off + 0);
            uint32_t p_vaddr  = rd32(in_data + off + 8);
            uint32_t p_filesz = rd32(in_data + off + 16);
            uint32_t p_memsz  = rd32(in_data + off + 20);
            if (p_type == 1) { /* PT_LOAD */
                uint32_t seg_end = p_vaddr + (p_memsz > p_filesz ? p_memsz : p_filesz);
                if (!have_load || p_vaddr < min_vaddr) min_vaddr = p_vaddr;
                if (!have_load || seg_end > max_end) max_end = seg_end;
                have_load = true;
            }
        }

        if (have_load && max_end > min_vaddr) {
            code_sz = max_end - min_vaddr;
            code_buf = calloc(1, code_sz);
            for (uint16_t i = 0; i < e_phnum; i++) {
                size_t off = (size_t)e_phoff + i * e_phentsize;
                if (off + 32 > in_sz) break;
                uint32_t p_type   = rd32(in_data + off + 0);
                uint32_t p_offset = rd32(in_data + off + 4);
                uint32_t p_vaddr  = rd32(in_data + off + 8);
                uint32_t p_filesz = rd32(in_data + off + 16);
                if (p_type == 1 && p_filesz > 0 && p_offset + p_filesz <= in_sz) {
                    memcpy(code_buf + (p_vaddr - min_vaddr), in_data + p_offset, p_filesz);
                }
            }
            if (!opts->entry_set) {
                opts->entry_point_offset = e_entry - min_vaddr;
            }
        } else {
            code_sz = in_sz;
            code_buf = malloc(in_sz);
            memcpy(code_buf, in_data, in_sz);
        }

        /* Locate dynamic sections */
        const uint8_t *rel_plt = NULL, *rel_dyn = NULL, *dynsym = NULL, *dynstr = NULL;
        size_t rel_plt_sz = 0, rel_dyn_sz = 0, dynsym_sz = 0, dynstr_sz = 0;

        if (e_shoff > 0 && e_shstrndx < e_shnum &&
            (size_t)e_shoff + (size_t)e_shnum * e_shentsize <= in_sz) {
            size_t shstr_hdr = (size_t)e_shoff + (size_t)e_shstrndx * e_shentsize;
            uint32_t shstr_off = rd32(in_data + shstr_hdr + 16);
            uint32_t shstr_sz  = rd32(in_data + shstr_hdr + 20);
            const char *shstrtab = (const char *)(in_data + shstr_off);

            for (uint16_t i = 0; i < e_shnum; i++) {
                const uint8_t *sh = in_data + e_shoff + i * e_shentsize;
                uint32_t sh_name   = rd32(sh + 0);
                uint32_t sh_offset = rd32(sh + 16);
                uint32_t sh_size   = rd32(sh + 20);
                if (sh_name >= shstr_sz || sh_offset + sh_size > in_sz) continue;
                const char *sname = shstrtab + sh_name;
                if (strcmp(sname, ".rel.plt") == 0) {
                    rel_plt = in_data + sh_offset;
                    rel_plt_sz = sh_size;
                } else if (strcmp(sname, ".rel.dyn") == 0) {
                    rel_dyn = in_data + sh_offset;
                    rel_dyn_sz = sh_size;
                } else if (strcmp(sname, ".dynsym") == 0) {
                    dynsym = in_data + sh_offset;
                    dynsym_sz = sh_size;
                } else if (strcmp(sname, ".dynstr") == 0) {
                    dynstr = in_data + sh_offset;
                    dynstr_sz = sh_size;
                }
            }
        }

        dll_import_grp_t *grps = NULL;
        size_t num_grps = 0;

        /* Process .rel.dyn (local relocs + imported R_ARM_ABS32 / R_ARM_GLOB_DAT) */
        if (rel_dyn && rel_dyn_sz >= 8) {
            size_t n = rel_dyn_sz / 8;
            for (size_t i = 0; i < n; i++) {
                uint32_t r_offset = rd32(rel_dyn + i * 8);
                uint32_t r_info   = rd32(rel_dyn + i * 8 + 4);
                uint32_t r_type   = r_info & 0xFF;
                uint32_t r_sym    = r_info >> 8;
                if (r_type != 2 && r_type != 21 && r_type != 23) continue;

                bool is_undef_imp = false;
                if ((r_type == 2 || r_type == 21) && r_sym != 0 &&
                    dynsym && dynstr && (size_t)r_sym * 16 + 16 <= dynsym_sz) {
                    uint16_t st_shndx = rd16(dynsym + r_sym * 16 + 14);
                    if (st_shndx == 0) is_undef_imp = true;
                }

                if (is_undef_imp) {
                    uint32_t st_name = rd32(dynsym + r_sym * 16);
                    if (st_name >= dynstr_sz) continue;
                    const char *sym_name = (const char *)(dynstr + st_name);
                    char base_name[1024];
                    snprintf(base_name, sizeof(base_name), "%s", sym_name);
                    char *at = strchr(base_name, '@');
                    if (at) *at = '\0';

                    const abi_entry_t *ent = abi_db_find(&abi, base_name);
                    if (!ent) ent = abi_db_find(&abi, sym_name);
                    if (!ent) {
                        fprintf(stderr, "[!] Error: No EKA2 import ordinal for symbol '%s'\n", base_name);
                        for (size_t g = 0; g < num_grps; g++) {
                            free(grps[g].dll_name);
                            free(grps[g].iat_slots);
                        }
                        free(grps);
                        free(code_buf);
                        free(relocs);
                        abi_db_free(&abi);
                        free(in_data);
                        return 1;
                    }
                    uint32_t iat_slot = r_offset - (have_load ? min_vaddr : 0);
                    if ((size_t)iat_slot + 4 > code_sz) {
                        fprintf(stderr, "[!] Error: IAT slot 0x%X out of code bounds\n", iat_slot);
                        free(grps);
                        free(code_buf);
                        free(relocs);
                        abi_db_free(&abi);
                        free(in_data);
                        return 1;
                    }
                    wr32(code_buf + iat_slot, ent->ordinal);
                    add_dll_import(&grps, &num_grps, ent->dll, iat_slot);
                } else {
                    uint32_t reloc_off = r_offset - (have_load ? min_vaddr : 0);
                    if (num_relocs == cap_relocs) {
                        cap_relocs = cap_relocs ? cap_relocs * 2 : 64;
                        relocs = realloc(relocs, cap_relocs * sizeof(uint32_t));
                    }
                    relocs[num_relocs++] = reloc_off;
                }
            }
        }

        /* Find entry / LDD export in .dynsym if needed */
        if (dynsym && dynstr && dynsym_sz >= 16) {
            size_t nsyms = dynsym_sz / 16;
            if (!opts->entry_set && opts->entry_point_offset == 0) {
                static const char *kCands[] = { "_E32Startup", "E32Main", "CreateLogicalDevice", "main" };
                for (size_t c = 0; c < 4; c++) {
                    bool found = false;
                    for (size_t s = 0; s < nsyms; s++) {
                        uint32_t st_name  = rd32(dynsym + s * 16);
                        uint32_t st_value = rd32(dynsym + s * 16 + 4);
                        if (st_name < dynstr_sz && strcmp((const char *)(dynstr + st_name), kCands[c]) == 0) {
                            opts->entry_point_offset = st_value - (have_load ? min_vaddr : 0);
                            found = true;
                            break;
                        }
                    }
                    if (found) break;
                }
            }

            if (opts->is_ldd) {
                for (size_t s = 0; s < nsyms; s++) {
                    uint32_t st_name  = rd32(dynsym + s * 16);
                    uint32_t st_value = rd32(dynsym + s * 16 + 4);
                    if (st_name < dynstr_sz) {
                        const char *sn = (const char *)(dynstr + st_name);
                        if (strcmp(sn, "_Z19CreateLogicalDevicev") == 0 ||
                            strcmp(sn, "CreateLogicalDevice") == 0) {
                            opts->export_point_offset = st_value - (have_load ? min_vaddr : 0);
                            break;
                        }
                    }
                }
            }
        }

        /* Process .rel.plt (EKA2 IAT imports) */
        if (rel_plt && dynsym && dynstr && rel_plt_sz >= 8) {
            size_t nrels = rel_plt_sz / 8;

            for (size_t i = 0; i < nrels; i++) {
                uint32_t r_offset = rd32(rel_plt + i * 8);
                uint32_t r_info   = rd32(rel_plt + i * 8 + 4);
                uint32_t r_type   = r_info & 0xFF;
                uint32_t r_sym    = r_info >> 8;
                if (r_type != 22) continue; /* R_ARM_JUMP_SLOT */
                if ((size_t)r_sym * 16 + 16 > dynsym_sz) continue;
                uint32_t st_name = rd32(dynsym + r_sym * 16);
                if (st_name >= dynstr_sz) continue;

                const char *sym_name = (const char *)(dynstr + st_name);
                char base_name[1024];
                snprintf(base_name, sizeof(base_name), "%s", sym_name);
                char *at = strchr(base_name, '@');
                if (at) *at = '\0';

                const abi_entry_t *ent = abi_db_find(&abi, base_name);
                if (!ent) ent = abi_db_find(&abi, sym_name);
                if (!ent) {
                    fprintf(stderr, "[!] Error: No EKA2 import ordinal for symbol '%s'\n", base_name);
                    for (size_t g = 0; g < num_grps; g++) {
                        free(grps[g].dll_name);
                        free(grps[g].iat_slots);
                    }
                    free(grps);
                    free(code_buf);
                    free(relocs);
                    abi_db_free(&abi);
                    free(in_data);
                    return 1;
                }

                uint32_t iat_slot = r_offset - (have_load ? min_vaddr : 0);
                if ((size_t)iat_slot + 4 > code_sz) {
                    fprintf(stderr, "[!] Error: IAT slot 0x%X out of code bounds\n", iat_slot);
                    free(grps);
                    free(code_buf);
                    free(relocs);
                    abi_db_free(&abi);
                    free(in_data);
                    return 1;
                }
                wr32(code_buf + iat_slot, ent->ordinal);
                add_dll_import(&grps, &num_grps, ent->dll, iat_slot);
            }
        }

        if (num_grps > 0) {
            dll_ref_count = num_grps;
            uint32_t cur_name_off = 4;
            for (size_t g = 0; g < num_grps; g++) {
                cur_name_off += 8 + 4 * (uint32_t)grps[g].count;
            }

            uint32_t *name_offs = calloc(num_grps, sizeof(uint32_t));
            for (size_t g = 0; g < num_grps; g++) {
                name_offs[g] = cur_name_off;
                size_t nlen = strlen(grps[g].dll_name) + 1;
                size_t padded = (nlen + 3) & ~3U;
                cur_name_off += (uint32_t)padded;
            }

            buf_append_u32(&imp_sec, cur_name_off);
            for (size_t g = 0; g < num_grps; g++) {
                buf_append_u32(&imp_sec, name_offs[g]);
                buf_append_u32(&imp_sec, (uint32_t)grps[g].count);
                for (size_t s = 0; s < grps[g].count; s++) {
                    buf_append_u32(&imp_sec, grps[g].iat_slots[s]);
                }
            }
            for (size_t g = 0; g < num_grps; g++) {
                size_t nlen = strlen(grps[g].dll_name) + 1;
                size_t pad = ((nlen + 3) & ~3U) - nlen;
                buf_append(&imp_sec, grps[g].dll_name, nlen);
                buf_append_zeros(&imp_sec, pad);
            }

            free(name_offs);
            for (size_t g = 0; g < num_grps; g++) {
                free(grps[g].dll_name);
                free(grps[g].iat_slots);
            }
            free(grps);
        }
    }

    bool ok = build_e32_image(opts, code_buf, code_sz,
                              imp_sec.data, imp_sec.len, dll_ref_count,
                              relocs, num_relocs, out_path);

    free(imp_sec.data);
    free(relocs);
    free(code_buf);
    abi_db_free(&abi);
    free(in_data);
    return ok ? 0 : 1;
}

/* -------------------------------------------------------------------------- */
/* CLI & Linker Wrapper                                                       */
/* -------------------------------------------------------------------------- */

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s <input.elf|raw> <output.exe|ldd> [options]\n"
            "  %s --ld <ld.lld> [linker flags and --e32-* options] -o <output.exe|ldd>\n\n"
            "Options (use --e32-<opt>=<val> in --ld mode):\n"
            "  --uid1 <val>             UID1 (default: 0x1000007A EXE, 0x10000079 DLL/LDD)\n"
            "  --uid2 <val>             UID2 (default: 0x100039CE EXE, 0x100000AF LDD)\n"
            "  --uid3 <val>             UID3 (default: 0xE0000BB5)\n"
            "  --sid <val>              Secure ID (default: UID3)\n"
            "  --vid <val>              Vendor ID (default: 0)\n"
            "  --caps <mask|names>      Capabilities (e.g. 0x18001, All-TCB, NetworkServices)\n"
            "  --heap-min <val>         Min heap size (default: 0x1000)\n"
            "  --heap-max <val>         Max heap size (default: 0x1000000)\n"
            "  --stack <val>            Stack size (default: 0x8000)\n"
            "  --priority <val>         Process priority (default: 350)\n"
            "  --cpu <val>              E32 CPU ID (default: 0x2001)\n"
            "  --symbian-version <ver>  9.1 | 9.2 | 9.3 | 9.4 (sets CPU/defaults)\n"
            "  --entry <off>            Entry point offset\n"
            "  --ldd                    Build Logical Device Driver (.ldd)\n"
            "  --dll                    Build Symbian DLL (.dll)\n"
            "  --raw                    Treat input as raw binary\n"
            "  --abi-db <path>          Path to symbian_abi.json\n",
            prog, prog);
}

static bool apply_e32_option(e32_opts_t *opts, const char *opt, const char *val, bool *needs_val) {
    *needs_val = false;
    if (strcmp(opt, "ldd") == 0) { opts->is_ldd = true; opts->is_dll = true; return true; }
    if (strcmp(opt, "dll") == 0) { opts->is_dll = true; return true; }
    if (strcmp(opt, "raw") == 0) { opts->raw_input = true; return true; }

    *needs_val = true;
    if (!val) return false;

    if (strcmp(opt, "uid1") == 0) { opts->uid1_set = true; return symbian_parse_u32(val, &opts->uid1); }
    if (strcmp(opt, "uid2") == 0) { opts->uid2_set = true; return symbian_parse_u32(val, &opts->uid2); }
    if (strcmp(opt, "uid3") == 0) return symbian_parse_u32(val, &opts->uid3);
    if (strcmp(opt, "sid") == 0) { opts->sid_set = true; return symbian_parse_u32(val, &opts->secure_id); }
    if (strcmp(opt, "vid") == 0) return symbian_parse_u32(val, &opts->vendor_id);
    if (strcmp(opt, "caps") == 0) return symbian_parse_capabilities(val, &opts->capabilities);
    if (strcmp(opt, "heap-min") == 0) return symbian_parse_u32(val, &opts->heap_min);
    if (strcmp(opt, "heap-max") == 0) return symbian_parse_u32(val, &opts->heap_max);
    if (strcmp(opt, "stack") == 0) return symbian_parse_u32(val, &opts->stack_size);
    if (strcmp(opt, "entry") == 0) { opts->entry_set = true; return symbian_parse_u32(val, &opts->entry_point_offset); }
    if (strcmp(opt, "abi-db") == 0) { opts->abi_db_path = val; return true; }
    if (strcmp(opt, "priority") == 0) {
        uint32_t v = 0;
        if (!symbian_parse_u32(val, &v)) return false;
        opts->priority = (uint16_t)v;
        return true;
    }
    if (strcmp(opt, "cpu") == 0) {
        uint32_t v = 0;
        if (!symbian_parse_u32(val, &v)) return false;
        opts->cpu_id = (uint16_t)v;
        return true;
    }
    if (strcmp(opt, "symbian-version") == 0) {
        const symbian_os_profile_t *p = symbian_lookup_os_profile(val);
        if (!p) {
            fprintf(stderr, "[!] Unknown Symbian OS version: %s\n", val);
            return false;
        }
        opts->cpu_id = p->e32_cpu;
        return true;
    }
    *needs_val = false;
    return false;
}

static int run_ld_mode(int argc, char **argv, e32_opts_t *opts) {
    const char *ld_path = NULL;
    const char *out_target = NULL;
    const char *override_lds = NULL;
    const char *override_crt0 = NULL;
    const char *override_entry = NULL;

    char **ld_argv = calloc((size_t)argc + 16, sizeof(char *));
    int ld_argc = 0;
    ld_argv[ld_argc++] = NULL; /* placeholder for ld_path */

    int out_idx = -1;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--ld") == 0 && i + 1 < argc) {
            ld_path = argv[++i];
            continue;
        }
        if (strncmp(arg, "--ld=", 5) == 0) {
            ld_path = arg + 5;
            continue;
        }

        /* Strip optional -Wl, prefix if someone passed -Wl,--e32-... */
        const char *e32_arg = arg;
        if (strncmp(e32_arg, "-Wl,", 4) == 0) e32_arg += 4;

        if (strncmp(e32_arg, "--e32-", 6) == 0) {
            const char *opt = e32_arg + 6;
            const char *eq = strchr(opt, '=');
            char opt_name[64];
            const char *val = NULL;
            if (eq) {
                size_t len = (size_t)(eq - opt);
                if (len >= sizeof(opt_name)) len = sizeof(opt_name) - 1;
                memcpy(opt_name, opt, len);
                opt_name[len] = '\0';
                val = eq + 1;
            } else {
                snprintf(opt_name, sizeof(opt_name), "%s", opt);
                if (i + 1 < argc) val = argv[i + 1];
            }

            if (strcmp(opt_name, "lds") == 0 && val) {
                override_lds = val;
                if (!eq) i++;
                continue;
            }
            if (strcmp(opt_name, "crt0") == 0 && val) {
                override_crt0 = val;
                if (!eq) i++;
                continue;
            }
            if (strcmp(opt_name, "entry-sym") == 0 && val) {
                override_entry = val;
                if (!eq) i++;
                continue;
            }

            bool needs_val = false;
            if (!apply_e32_option(opts, opt_name, val, &needs_val)) {
                fprintf(stderr, "[!] Invalid linker option: %s\n", e32_arg);
                free(ld_argv);
                return 1;
            }
            if (needs_val && !eq) i++;
            continue;
        }

        if (strcmp(arg, "-o") == 0 && i + 1 < argc) {
            out_target = argv[++i];
            ld_argv[ld_argc++] = "-o";
            out_idx = ld_argc;
            ld_argv[ld_argc++] = NULL; /* placeholder for elf_path */
            continue;
        }

        ld_argv[ld_argc++] = (char *)arg;
    }

    if (!ld_path || !out_target) {
        fprintf(stderr, "[!] --ld mode requires --ld <linker> and -o <target>\n");
        free(ld_argv);
        return 1;
    }

    /* Apply LDD/override defaults for -T and -e and CRT0 if tagged via --e32-* */
    if (override_lds || override_entry || override_crt0) {
        for (int j = 1; j < ld_argc; j++) {
            if (!ld_argv[j]) continue;
            if (override_lds && strcmp(ld_argv[j], "-T") == 0 && j + 1 < ld_argc) {
                ld_argv[j + 1] = (char *)override_lds;
            } else if (override_entry && strcmp(ld_argv[j], "-e") == 0 && j + 1 < ld_argc) {
                ld_argv[j + 1] = (char *)override_entry;
            } else if (override_crt0 && strstr(ld_argv[j], "crt0_exe.o") != NULL) {
                ld_argv[j] = (char *)override_crt0;
            }
        }
    }

    char elf_path[PATH_MAX];
    snprintf(elf_path, sizeof(elf_path), "%s.elf", out_target);
    ld_argv[0] = (char *)ld_path;
    ld_argv[out_idx] = elf_path;
    ld_argv[ld_argc] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        free(ld_argv);
        return 1;
    }
    if (pid == 0) {
        execvp(ld_path, ld_argv);
        perror("execvp");
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        free(ld_argv);
        return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    }

    free(ld_argv);
    return convert_elf_to_e32(elf_path, out_target, opts, argv[0]);
}

int main(int argc, char **argv) {
    e32_opts_t opts = {
        .uid1 = 0x1000007A,
        .uid2 = 0x100039CE,
        .uid3 = 0xE0000BB5,
        .secure_id = 0xE0000BB5,
        .vendor_id = 0,
        .capabilities = 0x00002000, /* NetworkServices */
        .entry_point_offset = 0,
        .export_point_offset = 0,
        .heap_min = 0x1000,
        .heap_max = 0x1000000,
        .stack_size = 0x8000,
        .priority = 350,
        .cpu_id = 0x2001,
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ld") == 0 || strncmp(argv[i], "--ld=", 5) == 0) {
            return run_ld_mode(argc, argv, &opts);
        }
    }

    const char *in_path = NULL;
    const char *out_path = NULL;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strncmp(arg, "--", 2) == 0) {
            const char *opt = arg + 2;
            const char *eq = strchr(opt, '=');
            char opt_name[64];
            const char *val = NULL;
            if (eq) {
                size_t len = (size_t)(eq - opt);
                if (len >= sizeof(opt_name)) len = sizeof(opt_name) - 1;
                memcpy(opt_name, opt, len);
                opt_name[len] = '\0';
                val = eq + 1;
            } else {
                snprintf(opt_name, sizeof(opt_name), "%s", opt);
                if (i + 1 < argc) val = argv[i + 1];
            }
            bool needs_val = false;
            if (!apply_e32_option(&opts, opt_name, val, &needs_val)) {
                fprintf(stderr, "[!] Unknown or invalid option: %s\n", arg);
                print_usage(argv[0]);
                return 1;
            }
            if (needs_val && !eq) i++;
        } else if (!in_path) {
            in_path = arg;
        } else if (!out_path) {
            out_path = arg;
        } else {
            fprintf(stderr, "[!] Unexpected argument: %s\n", arg);
            return 1;
        }
    }

    if (!in_path || !out_path) {
        print_usage(argv[0]);
        return 1;
    }

    return convert_elf_to_e32(in_path, out_path, &opts, argv[0]);
}
