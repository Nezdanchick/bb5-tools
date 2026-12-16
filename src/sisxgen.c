/*
 * sisxgen.c — Native Symbian OS v9.x SISX Packager, Resource Compiler & Signer
 *
 * Replaces sisx.py with zero Python dependencies using zlib, OpenSSL libcrypto,
 * libpng, and libjpeg.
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
#include <zlib.h>
#include <png.h>
#include <jpeglib.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#define SISX_MAGIC 0x10201A7AU

/* -------------------------------------------------------------------------- */
/* Byte buffer helpers                                                        */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} sbuf_t;

static void sbuf_init(sbuf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void sbuf_free(sbuf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool sbuf_reserve(sbuf_t *b, size_t extra) {
    if (b->len + extra <= b->cap) return true;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + extra) ncap *= 2;
    uint8_t *nd = realloc(b->data, ncap);
    if (!nd) return false;
    b->data = nd;
    b->cap = ncap;
    return true;
}

static bool sbuf_append(sbuf_t *b, const void *src, size_t n) {
    if (!sbuf_reserve(b, n)) return false;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    return true;
}

static bool sbuf_zeros(sbuf_t *b, size_t n) {
    if (!sbuf_reserve(b, n)) return false;
    if (n > 0) memset(b->data + b->len, 0, n);
    b->len += n;
    return true;
}

static bool sbuf_u8(sbuf_t *b, uint8_t v) {
    return sbuf_append(b, &v, 1);
}

static bool sbuf_u16(sbuf_t *b, uint16_t v) {
    uint8_t raw[2] = { (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF) };
    return sbuf_append(b, raw, 2);
}

static bool sbuf_u32(sbuf_t *b, uint32_t v) {
    uint8_t raw[4] = {
        (uint8_t)(v & 0xFF),
        (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF),
        (uint8_t)((v >> 24) & 0xFF)
    };
    return sbuf_append(b, raw, 4);
}

static bool sbuf_u64(sbuf_t *b, uint64_t v) {
    return sbuf_u32(b, (uint32_t)(v & 0xFFFFFFFFULL)) &&
           sbuf_u32(b, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

/* UTF-8 -> UTF-16LE */
static void utf8_to_utf16le(const char *s, sbuf_t *out, size_t *out_code_units) {
    size_t units = 0;
    const uint8_t *p = (const uint8_t *)(s ? s : "");
    while (*p) {
        uint32_t cp = 0;
        if ((*p & 0x80) == 0) {
            cp = *p++;
        } else if ((*p & 0xE0) == 0xC0 && p[1]) {
            cp = ((uint32_t)(p[0] & 0x1F) << 6) | (p[1] & 0x3F);
            p += 2;
        } else if ((*p & 0xF0) == 0xE0 && p[1] && p[2]) {
            cp = ((uint32_t)(p[0] & 0x0F) << 12) | ((uint32_t)(p[1] & 0x3F) << 6) | (p[2] & 0x3F);
            p += 3;
        } else if ((*p & 0xF8) == 0xF0 && p[1] && p[2] && p[3]) {
            cp = ((uint32_t)(p[0] & 0x07) << 18) | ((uint32_t)(p[1] & 0x3F) << 12) |
                 ((uint32_t)(p[2] & 0x3F) << 6) | (p[3] & 0x3F);
            p += 4;
        } else {
            cp = *p++;
        }

        if (cp <= 0xFFFF) {
            sbuf_u16(out, (uint16_t)cp);
            units++;
        } else {
            cp -= 0x10000;
            sbuf_u16(out, (uint16_t)(0xD800 + (cp >> 10)));
            sbuf_u16(out, (uint16_t)(0xDC00 + (cp & 0x3FF)));
            units += 2;
        }
    }
    if (out_code_units) *out_code_units = units;
}

/* -------------------------------------------------------------------------- */
/* SISX TLV builders                                                          */
/* -------------------------------------------------------------------------- */

static void append_tlv(sbuf_t *out, uint32_t tag, const uint8_t *val, size_t len) {
    size_t pad = ((len + 3U) & ~3U) - len;
    sbuf_u32(out, tag);
    sbuf_u32(out, (uint32_t)len);
    sbuf_append(out, val, len);
    sbuf_zeros(out, pad);
}

static void append_tlv_buf(sbuf_t *out, uint32_t tag, const sbuf_t *val) {
    append_tlv(out, tag, val->data, val->len);
}

static void append_sis_string(sbuf_t *out, const char *s) {
    sbuf_t u16;
    sbuf_init(&u16);
    utf8_to_utf16le(s, &u16, NULL);
    append_tlv_buf(out, 0x01, &u16);
    sbuf_free(&u16);
}

static void append_sis_array(sbuf_t *out, uint32_t elem_type,
                             const sbuf_t *elems, size_t count) {
    sbuf_t body;
    sbuf_init(&body);
    sbuf_u32(&body, elem_type);
    for (size_t i = 0; i < count; i++) {
        size_t len = elems[i].len;
        size_t pad = ((len + 3U) & ~3U) - len;
        sbuf_u32(&body, (uint32_t)len);
        sbuf_append(&body, elems[i].data, len);
        sbuf_zeros(&body, pad);
    }
    append_tlv_buf(out, 0x02, &body);
    sbuf_free(&body);
}

/* -------------------------------------------------------------------------- */
/* Symbian S60 Resource Compiler (RSC)                                        */
/* -------------------------------------------------------------------------- */

typedef enum {
    RSC_BYTE,
    RSC_WORD,
    RSC_LONG,
    RSC_LTEXT
} rsc_field_type_t;

typedef struct {
    rsc_field_type_t type;
    uint32_t num;
    const char *str;
} rsc_field_t;

static void rsc_pack_fields(const rsc_field_t *fields, size_t count, sbuf_t *out) {
    for (size_t i = 0; i < count; i++) {
        switch (fields[i].type) {
        case RSC_BYTE:
            sbuf_u8(out, (uint8_t)(fields[i].num & 0xFF));
            break;
        case RSC_WORD:
            sbuf_u16(out, (uint16_t)(fields[i].num & 0xFFFF));
            break;
        case RSC_LONG:
            sbuf_u32(out, fields[i].num);
            break;
        case RSC_LTEXT: {
            sbuf_t u16;
            sbuf_init(&u16);
            size_t units = 0;
            utf8_to_utf16le(fields[i].str ? fields[i].str : "", &u16, &units);
            if (units > 255) units = 255;
            sbuf_u8(out, (uint8_t)units);
            if (units > 0) {
                if ((out->len & 1U) != 0) sbuf_u8(out, 0xAB);
                sbuf_append(out, u16.data, units * 2);
            }
            sbuf_free(&u16);
            break;
        }
        }
    }
}

static void build_rsc_file(uint32_t uid2, uint32_t uid3, uint8_t flags,
                           const sbuf_t *resources, size_t num_res, sbuf_t *out) {
    uint32_t crc = symbian_uid_checksum(0x101F4A6BU, uid2, uid3);
    size_t bitmap_sz = (num_res + 7) / 8;
    size_t header_sz = 16 + 1 + 2 + bitmap_sz;

    uint16_t max_rlen = 0;
    uint16_t *offsets = malloc((num_res + 1) * sizeof(uint16_t));
    size_t curr = header_sz;
    for (size_t i = 0; i < num_res; i++) {
        offsets[i] = (uint16_t)curr;
        if (resources[i].len > max_rlen) max_rlen = (uint16_t)resources[i].len;
        curr += resources[i].len;
    }
    offsets[num_res] = (uint16_t)curr;

    sbuf_u32(out, 0x101F4A6BU);
    sbuf_u32(out, uid2);
    sbuf_u32(out, uid3);
    sbuf_u32(out, crc);
    sbuf_u8(out, flags);
    sbuf_u16(out, max_rlen);
    sbuf_zeros(out, bitmap_sz);

    for (size_t i = 0; i < num_res; i++) {
        sbuf_append(out, resources[i].data, resources[i].len);
    }
    for (size_t i = 0; i <= num_res; i++) {
        sbuf_u16(out, offsets[i]);
    }
    free(offsets);
}

static void build_reg_rsc(uint32_t uid3, const char *app_file, const char *loc_path, sbuf_t *out) {
    const rsc_field_t fields[] = {
        { RSC_LONG,  0, NULL },
        { RSC_LONG,  0, NULL },
        { RSC_LTEXT, 0, app_file },
        { RSC_LONG,  0, NULL },
        { RSC_LTEXT, 0, loc_path },
        { RSC_LONG,  1, NULL },
        { RSC_BYTE,  0, NULL },
        { RSC_BYTE,  0, NULL },
        { RSC_BYTE,  0, NULL },
        { RSC_BYTE,  0, NULL },
        { RSC_LTEXT, 0, "" },
        { RSC_BYTE,  0, NULL },
        { RSC_WORD,  0, NULL },
        { RSC_WORD,  0, NULL },
        { RSC_WORD,  0, NULL },
        { RSC_LONG,  0, NULL },
    };
    sbuf_t res;
    sbuf_init(&res);
    rsc_pack_fields(fields, sizeof(fields) / sizeof(fields[0]), &res);
    build_rsc_file(0x101F8021U, uid3, 0x00, &res, 1, out);
    sbuf_free(&res);
}

static void build_app_rsc(const char *caption, const char *short_caption,
                          const char *mif_path, sbuf_t *out) {
    uint16_t num_icons = (mif_path && *mif_path) ? 1 : 0;
    const rsc_field_t fields[] = {
        { RSC_LONG,  0, NULL },
        { RSC_LONG,  0, NULL },
        { RSC_LTEXT, 0, short_caption },
        { RSC_LONG,  0, NULL },
        { RSC_LONG,  0, NULL },
        { RSC_LTEXT, 0, caption },
        { RSC_WORD,  num_icons, NULL },
        { RSC_LTEXT, 0, mif_path ? mif_path : "" },
        { RSC_WORD,  0, NULL },
        { RSC_LTEXT, 0, "" },
    };
    sbuf_t res;
    sbuf_init(&res);
    rsc_pack_fields(fields, sizeof(fields) / sizeof(fields[0]), &res);
    build_rsc_file(0x00000000U, 0x00000000U, 0x01, &res, 1, out);
    sbuf_free(&res);
}

/* -------------------------------------------------------------------------- */
/* Icon Converter (PNG / JPEG / SVG -> SVG Tiny 1.1 -> MIF)                   */
/* -------------------------------------------------------------------------- */

static bool decode_png_rgba(const char *path, uint8_t **out_rgba, int *out_w, int *out_h) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;

    uint8_t sig[8];
    if (fread(sig, 1, 8, fp) != 8 || png_sig_cmp(sig, 0, 8) != 0) {
        fclose(fp);
        return false;
    }

    png_structp png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) { fclose(fp); return false; }
    png_infop info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_read_struct(&png_ptr, NULL, NULL);
        fclose(fp);
        return false;
    }
    if (setjmp(png_jmpbuf(png_ptr))) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        fclose(fp);
        return false;
    }

    png_init_io(png_ptr, fp);
    png_set_sig_bytes(png_ptr, 8);
    png_read_info(png_ptr, info_ptr);

    int w = (int)png_get_image_width(png_ptr, info_ptr);
    int h = (int)png_get_image_height(png_ptr, info_ptr);
    png_byte color_type = png_get_color_type(png_ptr, info_ptr);
    png_byte bit_depth  = png_get_bit_depth(png_ptr, info_ptr);

    if (bit_depth == 16) png_set_strip_16(png_ptr);
    if (color_type == PNG_COLOR_TYPE_PALETTE) png_set_palette_to_rgb(png_ptr);
    if (color_type == PNG_COLOR_TYPE_GRAY && bit_depth < 8) png_set_expand_gray_1_2_4_to_8(png_ptr);
    if (png_get_valid(png_ptr, info_ptr, PNG_INFO_tRNS)) png_set_tRNS_to_alpha(png_ptr);
    if (color_type == PNG_COLOR_TYPE_RGB || color_type == PNG_COLOR_TYPE_GRAY ||
        color_type == PNG_COLOR_TYPE_PALETTE) {
        png_set_filler(png_ptr, 0xFF, PNG_FILLER_AFTER);
    }
    if (color_type == PNG_COLOR_TYPE_GRAY || color_type == PNG_COLOR_TYPE_GRAY_ALPHA) {
        png_set_gray_to_rgb(png_ptr);
    }

    png_read_update_info(png_ptr, info_ptr);

    uint8_t *rgba = malloc((size_t)w * (size_t)h * 4);
    png_bytep *rows = malloc((size_t)h * sizeof(png_bytep));
    for (int y = 0; y < h; y++) rows[y] = rgba + (size_t)y * (size_t)w * 4;
    png_read_image(png_ptr, rows);

    free(rows);
    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    fclose(fp);

    *out_rgba = rgba;
    *out_w = w;
    *out_h = h;
    return true;
}

typedef struct {
    struct jpeg_error_mgr pub;
    jmp_buf env;
} my_jpeg_err_t;

static void my_jpeg_error_exit(j_common_ptr cinfo) {
    my_jpeg_err_t *err = (my_jpeg_err_t *)cinfo->err;
    longjmp(err->env, 1);
}

static bool decode_jpeg_rgba(const char *path, uint8_t **out_rgba, int *out_w, int *out_h) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;

    struct jpeg_decompress_struct cinfo;
    my_jpeg_err_t jerr;
    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = my_jpeg_error_exit;

    uint8_t *rgba = NULL;
    uint8_t *row_buf = NULL;
    if (setjmp(jerr.env)) {
        jpeg_destroy_decompress(&cinfo);
        free(row_buf);
        free(rgba);
        fclose(fp);
        return false;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_stdio_src(&cinfo, fp);
    jpeg_read_header(&cinfo, TRUE);
    cinfo.out_color_space = JCS_RGB;
    jpeg_start_decompress(&cinfo);

    int w = (int)cinfo.output_width;
    int h = (int)cinfo.output_height;
    rgba = malloc((size_t)w * (size_t)h * 4);
    row_buf = malloc((size_t)w * 3);

    while ((int)cinfo.output_scanline < h) {
        int y = (int)cinfo.output_scanline;
        JSAMPROW ptr = row_buf;
        jpeg_read_scanlines(&cinfo, &ptr, 1);
        for (int x = 0; x < w; x++) {
            size_t di = ((size_t)y * (size_t)w + (size_t)x) * 4;
            rgba[di + 0] = row_buf[x * 3 + 0];
            rgba[di + 1] = row_buf[x * 3 + 1];
            rgba[di + 2] = row_buf[x * 3 + 2];
            rgba[di + 3] = 255;
        }
    }

    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    free(row_buf);
    fclose(fp);

    *out_rgba = rgba;
    *out_w = w;
    *out_h = h;
    return true;
}

static void resize_rgba_bilinear(const uint8_t *src, int sw, int sh,
                                 uint8_t *dst, int dw, int dh) {
    for (int y = 0; y < dh; y++) {
        float sy = ((y + 0.5f) * sh / (float)dh) - 0.5f;
        if (sy < 0) sy = 0;
        if (sy > sh - 1) sy = (float)(sh - 1);
        int y0 = (int)sy;
        int y1 = (y0 + 1 < sh) ? y0 + 1 : y0;
        float fy = sy - y0;

        for (int x = 0; x < dw; x++) {
            float sx = ((x + 0.5f) * sw / (float)dw) - 0.5f;
            if (sx < 0) sx = 0;
            if (sx > sw - 1) sx = (float)(sw - 1);
            int x0 = (int)sx;
            int x1 = (x0 + 1 < sw) ? x0 + 1 : x0;
            float fx = sx - x0;

            for (int c = 0; c < 4; c++) {
                float p00 = src[((size_t)y0 * sw + x0) * 4 + c];
                float p10 = src[((size_t)y0 * sw + x1) * 4 + c];
                float p01 = src[((size_t)y1 * sw + x0) * 4 + c];
                float p11 = src[((size_t)y1 * sw + x1) * 4 + c];
                float v = (p00 * (1 - fx) + p10 * fx) * (1 - fy) +
                          (p01 * (1 - fx) + p11 * fx) * fy;
                int iv = (int)(v + 0.5f);
                if (iv < 0) iv = 0;
                if (iv > 255) iv = 255;
                dst[((size_t)y * dw + x) * 4 + c] = (uint8_t)iv;
            }
        }
    }
}

static void resize_rgba_area(const uint8_t *src, int sw, int sh,
                             uint8_t *dst, int dw, int dh) {
    if (sw < dw || sh < dh) {
        resize_rgba_bilinear(src, sw, sh, dst, dw, dh);
        return;
    }

    for (int y = 0; y < dh; y++) {
        int y0 = (int)((int64_t)y * sh / dh);
        int y1 = (int)((int64_t)(y + 1) * sh / dh);
        if (y1 <= y0) y1 = y0 + 1;
        if (y1 > sh) y1 = sh;

        for (int x = 0; x < dw; x++) {
            int x0 = (int)((int64_t)x * sw / dw);
            int x1 = (int)((int64_t)(x + 1) * sw / dw);
            if (x1 <= x0) x1 = x0 + 1;
            if (x1 > sw) x1 = sw;

            uint64_t sum_r = 0, sum_g = 0, sum_b = 0, sum_a = 0, count = 0;
            for (int sy = y0; sy < y1; sy++) {
                const uint8_t *row = src + (size_t)sy * (size_t)sw * 4;
                for (int sx = x0; sx < x1; sx++) {
                    const uint8_t *p = row + (size_t)sx * 4;
                    uint64_t a = p[3];
                    sum_a += a;
                    sum_r += (uint64_t)p[0] * a;
                    sum_g += (uint64_t)p[1] * a;
                    sum_b += (uint64_t)p[2] * a;
                    count++;
                }
            }

            uint8_t *out = dst + ((size_t)y * (size_t)dw + (size_t)x) * 4;
            if (count == 0) {
                out[0] = out[1] = out[2] = out[3] = 0;
                continue;
            }
            out[3] = (uint8_t)((sum_a + count / 2) / count);
            if (sum_a > 0) {
                out[0] = (uint8_t)((sum_r + sum_a / 2) / sum_a);
                out[1] = (uint8_t)((sum_g + sum_a / 2) / sum_a);
                out[2] = (uint8_t)((sum_b + sum_a / 2) / sum_a);
            } else {
                out[0] = out[1] = out[2] = 0;
            }
        }
    }
}

/* Median-cut 28-color quantizer + greedy 2D rectangle merger -> SVG Tiny 1.1 */
typedef struct {
    uint8_t r, g, b;
} qrgb_t;

typedef struct {
    qrgb_t *pts;
    size_t  count;
} qbox_t;

static int cmp_r(const void *a, const void *b) {
    return ((const qrgb_t *)a)->r - ((const qrgb_t *)b)->r;
}
static int cmp_g(const void *a, const void *b) {
    return ((const qrgb_t *)a)->g - ((const qrgb_t *)b)->g;
}
static int cmp_b(const void *a, const void *b) {
    return ((const qrgb_t *)a)->b - ((const qrgb_t *)b)->b;
}

static uint8_t rgb_max(const uint8_t *px) {
    uint8_t mx = px[0];
    if (px[1] > mx) mx = px[1];
    if (px[2] > mx) mx = px[2];
    return mx;
}

static bool generate_svg_from_rgba(const uint8_t *src, int sw, int sh,
                                   int size, int num_colors, sbuf_t *svg_out) {
    size_t npix = (size_t)sw * (size_t)sh;
    uint8_t *src_work = malloc(npix * 4);
    if (!src_work) return false;
    memcpy(src_work, src, npix * 4);

    /* Check if image already has real transparency */
    bool has_alpha = false;
    for (size_t i = 0; i < npix; i++) {
        if (src_work[i * 4 + 3] < 128) {
            has_alpha = true;
            break;
        }
    }

    if (!has_alpha) {
        /* Flood-fill outer dark background from image borders at full resolution */
        bool *visited = calloc(npix, sizeof(bool));
        uint32_t *queue = malloc(npix * sizeof(uint32_t));
        size_t qh = 0, qt = 0;

        if (visited && queue) {
            for (int x = 0; x < sw; x++) {
                int ys[2] = { 0, sh - 1 };
                for (int k = 0; k < 2; k++) {
                    size_t idx = (size_t)ys[k] * (size_t)sw + (size_t)x;
                    if (!visited[idx] && rgb_max(&src_work[idx * 4]) < 25) {
                        visited[idx] = true;
                        src_work[idx * 4 + 3] = 0;
                        queue[qt++] = (uint32_t)idx;
                    }
                }
            }
            for (int y = 0; y < sh; y++) {
                int xs[2] = { 0, sw - 1 };
                for (int k = 0; k < 2; k++) {
                    size_t idx = (size_t)y * (size_t)sw + (size_t)xs[k];
                    if (!visited[idx] && rgb_max(&src_work[idx * 4]) < 25) {
                        visited[idx] = true;
                        src_work[idx * 4 + 3] = 0;
                        queue[qt++] = (uint32_t)idx;
                    }
                }
            }

            while (qh < qt) {
                uint32_t cur = queue[qh++];
                int r = (int)(cur / (uint32_t)sw);
                int c = (int)(cur % (uint32_t)sw);
                if (r > 0) {
                    size_t nidx = cur - (size_t)sw;
                    if (!visited[nidx] && rgb_max(&src_work[nidx * 4]) < 25) {
                        visited[nidx] = true;
                        src_work[nidx * 4 + 3] = 0;
                        queue[qt++] = (uint32_t)nidx;
                    }
                }
                if (r + 1 < sh) {
                    size_t nidx = cur + (size_t)sw;
                    if (!visited[nidx] && rgb_max(&src_work[nidx * 4]) < 25) {
                        visited[nidx] = true;
                        src_work[nidx * 4 + 3] = 0;
                        queue[qt++] = (uint32_t)nidx;
                    }
                }
                if (c > 0) {
                    size_t nidx = cur - 1;
                    if (!visited[nidx] && rgb_max(&src_work[nidx * 4]) < 25) {
                        visited[nidx] = true;
                        src_work[nidx * 4 + 3] = 0;
                        queue[qt++] = (uint32_t)nidx;
                    }
                }
                if (c + 1 < sw) {
                    size_t nidx = cur + 1;
                    if (!visited[nidx] && rgb_max(&src_work[nidx * 4]) < 25) {
                        visited[nidx] = true;
                        src_work[nidx * 4 + 3] = 0;
                        queue[qt++] = (uint32_t)nidx;
                    }
                }
            }
        }
        free(visited);
        free(queue);
    }

    uint8_t *img = malloc((size_t)size * (size_t)size * 4);
    resize_rgba_area(src_work, sw, sh, img, size, size);
    free(src_work);

    bool *bg_mask = calloc((size_t)size * (size_t)size, sizeof(bool));
    for (int i = 0; i < size * size; i++) {
        if (img[i * 4 + 3] < 128) bg_mask[i] = true;
    }

    /* Collect foreground pixels for median-cut quantization */
    qrgb_t *fg_pts = malloc((size_t)size * (size_t)size * sizeof(qrgb_t));
    size_t fg_cnt = 0;
    for (int i = 0; i < size * size; i++) {
        if (!bg_mask[i]) {
            fg_pts[fg_cnt].r = img[i * 4 + 0];
            fg_pts[fg_cnt].g = img[i * 4 + 1];
            fg_pts[fg_cnt].b = img[i * 4 + 2];
            fg_cnt++;
        }
    }

    qbox_t *boxes = calloc((size_t)num_colors, sizeof(qbox_t));
    size_t nboxes = 0;
    if (fg_cnt > 0) {
        boxes[0].pts = fg_pts;
        boxes[0].count = fg_cnt;
        nboxes = 1;
        while ((int)nboxes < num_colors) {
            int best_box = -1;
            int best_range = -1;
            int best_axis = 0;
            for (size_t b = 0; b < nboxes; b++) {
                if (boxes[b].count < 2) continue;
                uint8_t rmin = 255, rmax = 0, gmin = 255, gmax = 0, bmin = 255, bmax = 0;
                for (size_t k = 0; k < boxes[b].count; k++) {
                    qrgb_t p = boxes[b].pts[k];
                    if (p.r < rmin) rmin = p.r;
                    if (p.r > rmax) rmax = p.r;
                    if (p.g < gmin) gmin = p.g;
                    if (p.g > gmax) gmax = p.g;
                    if (p.b < bmin) bmin = p.b;
                    if (p.b > bmax) bmax = p.b;
                }
                int rr = rmax - rmin, gr = gmax - gmin, br = bmax - bmin;
                int mx = rr, ax = 0;
                if (gr > mx) { mx = gr; ax = 1; }
                if (br > mx) { mx = br; ax = 2; }
                if (mx > best_range) {
                    best_range = mx;
                    best_box = (int)b;
                    best_axis = ax;
                }
            }
            if (best_box < 0 || best_range <= 0) break;
            qbox_t *bx = &boxes[best_box];
            qsort(bx->pts, bx->count, sizeof(qrgb_t),
                  best_axis == 0 ? cmp_r : (best_axis == 1 ? cmp_g : cmp_b));
            size_t mid = bx->count / 2;
            boxes[nboxes].pts = bx->pts + mid;
            boxes[nboxes].count = bx->count - mid;
            bx->count = mid;
            nboxes++;
        }
    }

    qrgb_t *palette = calloc((size_t)num_colors, sizeof(qrgb_t));
    for (size_t b = 0; b < nboxes; b++) {
        uint64_t sr = 0, sg = 0, sb = 0;
        for (size_t k = 0; k < boxes[b].count; k++) {
            sr += boxes[b].pts[k].r;
            sg += boxes[b].pts[k].g;
            sb += boxes[b].pts[k].b;
        }
        palette[b].r = (uint8_t)(sr / boxes[b].count);
        palette[b].g = (uint8_t)(sg / boxes[b].count);
        palette[b].b = (uint8_t)(sb / boxes[b].count);
    }

    int *grid = malloc((size_t)size * (size_t)size * sizeof(int));
    for (int i = 0; i < size * size; i++) {
        if (bg_mask[i] || nboxes == 0) {
            grid[i] = -1;
            continue;
        }
        int r = img[i * 4 + 0], g = img[i * 4 + 1], bl = img[i * 4 + 2];
        int best_c = 0;
        int best_dist = INT_MAX;
        for (size_t c = 0; c < nboxes; c++) {
            int dr = r - palette[c].r;
            int dg = g - palette[c].g;
            int db = bl - palette[c].b;
            int d = dr * dr + dg * dg + db * db;
            if (d < best_dist) {
                best_dist = d;
                best_c = (int)c;
            }
        }
        grid[i] = best_c;
    }

    bool *rect_visited = calloc((size_t)size * (size_t)size, sizeof(bool));
    sbuf_t *color_paths = calloc(nboxes ? nboxes : 1, sizeof(sbuf_t));
    for (size_t c = 0; c < nboxes; c++) sbuf_init(&color_paths[c]);

    for (int y = 0; y < size; y++) {
        for (int x = 0; x < size; x++) {
            int idx = y * size + x;
            if (rect_visited[idx] || grid[idx] == -1) continue;
            int c = grid[idx];
            int rw = 0;
            while (x + rw < size && !rect_visited[y * size + (x + rw)] &&
                   grid[y * size + (x + rw)] == c) {
                rw++;
            }
            int rh = 1;
            bool can_ext = true;
            while (y + rh < size && can_ext) {
                for (int k = 0; k < rw; k++) {
                    int nidx = (y + rh) * size + (x + k);
                    if (rect_visited[nidx] || grid[nidx] != c) {
                        can_ext = false;
                        break;
                    }
                }
                if (can_ext) rh++;
            }
            for (int dy = 0; dy < rh; dy++) {
                for (int dx = 0; dx < rw; dx++) {
                    rect_visited[(y + dy) * size + (x + dx)] = true;
                }
            }
            char seg[64];
            int sl = snprintf(seg, sizeof(seg), "M%d,%dh%dv%dh%dz", x, y, rw, rh, -rw);
            sbuf_append(&color_paths[c], seg, (size_t)sl);
        }
    }

    char header[512];
    int hlen = snprintf(header, sizeof(header),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1 Tiny//EN\" "
        "\"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11-tiny.dtd\">\n"
        "<svg baseProfile=\"tiny\" version=\"1.1\" xmlns=\"http://www.w3.org/2000/svg\" "
        "width=\"%d\" height=\"%d\" viewBox=\"0 0 %d %d\">\n",
        size, size, size, size);
    sbuf_append(svg_out, header, (size_t)hlen);

    for (size_t c = 0; c < nboxes; c++) {
        if (color_paths[c].len == 0) continue;
        char prefix[64];
        int plen = snprintf(prefix, sizeof(prefix), "<path fill=\"#%02x%02x%02x\" d=\"",
                            palette[c].r, palette[c].g, palette[c].b);
        sbuf_append(svg_out, prefix, (size_t)plen);
        sbuf_append(svg_out, color_paths[c].data, color_paths[c].len);
        sbuf_append(svg_out, "\"/>\n", 4);
    }
    sbuf_append(svg_out, "</svg>", 6);

    for (size_t c = 0; c < nboxes; c++) sbuf_free(&color_paths[c]);
    free(color_paths);
    free(rect_visited);
    free(grid);
    free(palette);
    free(boxes);
    free(fg_pts);
    free(bg_mask);
    free(img);
    return true;
}

static void build_mif_from_svg(const uint8_t *svg_data, size_t svg_len, sbuf_t *mif_out) {
    uint32_t clen = (uint32_t)svg_len + 32U;
    uint32_t offset = 32U;
    sbuf_append(mif_out, "B##4", 4);
    sbuf_u32(mif_out, 2);
    sbuf_u32(mif_out, 16);
    sbuf_u32(mif_out, 2);
    sbuf_u32(mif_out, offset);
    sbuf_u32(mif_out, clen);
    sbuf_u32(mif_out, offset);
    sbuf_u32(mif_out, clen);

    sbuf_append(mif_out, "C##4", 4);
    sbuf_u32(mif_out, 1);
    sbuf_u32(mif_out, 32);
    sbuf_u32(mif_out, (uint32_t)svg_len);
    sbuf_u32(mif_out, 1);
    sbuf_u32(mif_out, 0);
    sbuf_u32(mif_out, 0);
    sbuf_u32(mif_out, 0);
    sbuf_append(mif_out, svg_data, svg_len);
}

static bool has_ext_ci(const char *path, const char *ext) {
    size_t lp = strlen(path);
    size_t le = strlen(ext);
    return lp >= le && strcasecmp(path + lp - le, ext) == 0;
}

static bool convert_icon_to_mif(const char *icon_path, sbuf_t *mif_out, sbuf_t *svg_opt_out) {
    if (has_ext_ci(icon_path, ".mif")) {
        size_t sz = 0;
        uint8_t *raw = symbian_read_file(icon_path, &sz);
        if (!raw) return false;
        sbuf_append(mif_out, raw, sz);
        free(raw);
        return true;
    }
    if (has_ext_ci(icon_path, ".svg")) {
        size_t sz = 0;
        uint8_t *raw = symbian_read_file(icon_path, &sz);
        if (!raw) return false;
        if (svg_opt_out) sbuf_append(svg_opt_out, raw, sz);
        build_mif_from_svg(raw, sz, mif_out);
        free(raw);
        return true;
    }

    uint8_t *rgba = NULL;
    int w = 0, h = 0;
    if (has_ext_ci(icon_path, ".png")) {
        if (!decode_png_rgba(icon_path, &rgba, &w, &h)) return false;
    } else if (has_ext_ci(icon_path, ".jpg") || has_ext_ci(icon_path, ".jpeg")) {
        if (!decode_jpeg_rgba(icon_path, &rgba, &w, &h)) return false;
    } else {
        /* Try PNG then JPEG */
        if (!decode_png_rgba(icon_path, &rgba, &w, &h) &&
            !decode_jpeg_rgba(icon_path, &rgba, &w, &h)) {
            return false;
        }
    }

    sbuf_t svg;
    sbuf_init(&svg);
    bool ok = generate_svg_from_rgba(rgba, w, h, 64, 28, &svg);
    free(rgba);
    if (ok) {
        if (svg_opt_out) sbuf_append(svg_opt_out, svg.data, svg.len);
        build_mif_from_svg(svg.data, svg.len, mif_out);
    }
    sbuf_free(&svg);
    return ok;
}

/* -------------------------------------------------------------------------- */
/* OpenSSL RSA-1024 Certificate & Signing                                     */
/* -------------------------------------------------------------------------- */

static bool get_or_create_rsa_cert(const char *cert_dir, const char *vendor,
                                   EVP_PKEY **out_key, sbuf_t *out_der) {
    symbian_mkdir_p(cert_dir);

    char key_path[PATH_MAX + 32], crt_path[PATH_MAX + 32], der_path[PATH_MAX + 32];
    snprintf(key_path, sizeof(key_path), "%s/hw_rsa1024.key", cert_dir);
    snprintf(crt_path, sizeof(crt_path), "%s/hw_rsa1024.crt", cert_dir);
    snprintf(der_path, sizeof(der_path), "%s/hw_rsa1024.der", cert_dir);

    FILE *kf = fopen(key_path, "rb");
    FILE *df = fopen(der_path, "rb");
    if (kf && df) {
        EVP_PKEY *pkey = PEM_read_PrivateKey(kf, NULL, NULL, NULL);
        fclose(kf);
        fclose(df);
        size_t der_sz = 0;
        uint8_t *der = symbian_read_file(der_path, &der_sz);
        if (pkey && der) {
            *out_key = pkey;
            sbuf_append(out_der, der, der_sz);
            free(der);
            return true;
        }
        EVP_PKEY_free(pkey);
        free(der);
    } else {
        if (kf) fclose(kf);
        if (df) fclose(df);
    }

    EVP_PKEY *pkey = EVP_RSA_gen(1024);
    if (!pkey) {
        fprintf(stderr, "[!] OpenSSL failed to generate RSA-1024 key\n");
        return false;
    }

    X509 *x509 = X509_new();
    if (!x509) {
        EVP_PKEY_free(pkey);
        return false;
    }

    X509_set_version(x509, 2); /* X509 v3 */
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 7300L * 24L * 3600L);
    X509_set_pubkey(x509, pkey);

    char cn[256];
    snprintf(cn, sizeof(cn), "%s Development", vendor);
    X509_NAME *name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "OU", MBSTRING_ASC, (const unsigned char *)vendor, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O",  MBSTRING_ASC, (const unsigned char *)"BB5 Project", -1, -1, 0);
    X509_set_subject_name(x509, name);
    X509_set_issuer_name(x509, name);
    X509_NAME_free(name);

    /* Add standard X.509 v3 extensions matching `openssl req -x509` */
    {
        X509V3_CTX v3ctx;
        X509V3_set_ctx_nodb(&v3ctx);
        X509V3_set_ctx(&v3ctx, x509, x509, NULL, NULL, 0);
        const struct { int nid; const char *val; } exts[] = {
            { NID_basic_constraints,      "critical,CA:TRUE" },
            { NID_subject_key_identifier, "hash" },
            { NID_authority_key_identifier, "keyid:always,issuer" },
        };
        for (size_t e = 0; e < sizeof(exts) / sizeof(exts[0]); e++) {
            X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &v3ctx, exts[e].nid, exts[e].val);
            if (ext) {
                X509_add_ext(x509, ext, -1);
                X509_EXTENSION_free(ext);
            }
        }
    }

    if (X509_sign(x509, pkey, EVP_sha1()) == 0) {
        fprintf(stderr, "[!] OpenSSL failed to sign certificate\n");
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return false;
    }

    FILE *fk = fopen(key_path, "wb");
    if (fk) {
        PEM_write_PrivateKey(fk, pkey, NULL, NULL, 0, NULL, NULL);
        fclose(fk);
    }
    FILE *fc = fopen(crt_path, "wb");
    if (fc) {
        PEM_write_X509(fc, x509);
        fclose(fc);
    }

    int der_len = i2d_X509(x509, NULL);
    if (der_len <= 0) {
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return false;
    }
    uint8_t *der_buf = malloc((size_t)der_len);
    uint8_t *p = der_buf;
    i2d_X509(x509, &p);
    symbian_write_file(der_path, der_buf, (size_t)der_len);

    sbuf_append(out_der, der_buf, (size_t)der_len);
    free(der_buf);
    X509_free(x509);
    *out_key = pkey;
    return true;
}

static bool sign_rsa_sha1(EVP_PKEY *pkey, const uint8_t *data, size_t len, sbuf_t *sig_out) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    size_t sig_len = 0;
    bool ok = false;
    if (EVP_DigestSignInit(ctx, NULL, EVP_sha1(), NULL, pkey) == 1 &&
        EVP_DigestSignUpdate(ctx, data, len) == 1 &&
        EVP_DigestSignFinal(ctx, NULL, &sig_len) == 1) {
        uint8_t *sig = malloc(sig_len);
        if (sig && EVP_DigestSignFinal(ctx, sig, &sig_len) == 1) {
            sbuf_append(sig_out, sig, sig_len);
            ok = true;
        }
        free(sig);
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* -------------------------------------------------------------------------- */
/* Package Description & Manifest                                             */
/* -------------------------------------------------------------------------- */

typedef struct {
    char    *src;
    char    *dst;
    bool     executable;
    uint32_t options;
    uint32_t operation;
} pkg_file_t;

typedef struct {
    char    *name;
    char    *vendor;
    uint32_t uid;
    uint32_t version[3];
    uint32_t languages[16];
    size_t   num_languages;

    uint32_t target_uid;
    uint32_t target_ver[3];

    /* Optional S60 application registration */
    bool     has_app;
    uint32_t app_uid;
    bool     app_uid_set;
    char    *app_file;
    char    *resource_name;
    char    *caption;
    char    *short_caption;
    char    *icon_source;
    char    *mif_path;
    char    *mif_dst;
    char    *loc_path;
    char    *reg_dst;
    char    *app_drive;

    pkg_file_t *files;
    size_t      num_files;
    size_t      cap_files;

    char    *res_dir;
    char    *cert_dir;
    char    *root_dir;
} pkg_spec_t;

static void add_pkg_file(pkg_spec_t *spec, const char *src, const char *dst,
                         bool executable, uint32_t options, uint32_t operation) {
    if (spec->num_files == spec->cap_files) {
        spec->cap_files = spec->cap_files ? spec->cap_files * 2 : 16;
        spec->files = realloc(spec->files, spec->cap_files * sizeof(pkg_file_t));
    }
    pkg_file_t *f = &spec->files[spec->num_files++];
    f->src = strdup(src);
    f->dst = strdup(dst);
    f->executable = executable;
    f->options = options;
    f->operation = operation;
}

static char *resolve_project_path(const char *root, const char *path) {
    if (!path) return NULL;
    if (path[0] == '/' || !root || !*root) return strdup(path);
    char buf[PATH_MAX];
    snprintf(buf, sizeof(buf), "%s/%s", root, path);
    return strdup(buf);
}

/* Minimal recursive-descent JSON reader for package.json manifests */
typedef struct {
    const char *p;
} jcur_t;

static void jskip(jcur_t *c) {
    while (*c->p && (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r')) c->p++;
}

static char *jstr(jcur_t *c) {
    jskip(c);
    if (*c->p != '"') return NULL;
    c->p++;
    sbuf_t s;
    sbuf_init(&s);
    while (*c->p && *c->p != '"') {
        char ch = *c->p++;
        if (ch == '\\' && *c->p) {
            char e = *c->p++;
            switch (e) {
            case '"': ch = '"'; break;
            case '\\': ch = '\\'; break;
            case '/': ch = '/'; break;
            case 'n': ch = '\n'; break;
            case 'r': ch = '\r'; break;
            case 't': ch = '\t'; break;
            default: ch = e; break;
            }
        }
        sbuf_u8(&s, (uint8_t)ch);
    }
    if (*c->p == '"') c->p++;
    sbuf_u8(&s, 0);
    return (char *)s.data;
}

static bool jnum(jcur_t *c, uint32_t *out) {
    jskip(c);
    char *end = NULL;
    unsigned long v = strtoul(c->p, &end, 0);
    if (end == c->p) return false;
    c->p = end;
    *out = (uint32_t)v;
    return true;
}

static bool jbool(jcur_t *c, bool *out) {
    jskip(c);
    if (strncmp(c->p, "true", 4) == 0) { c->p += 4; *out = true; return true; }
    if (strncmp(c->p, "false", 5) == 0) { c->p += 5; *out = false; return true; }
    return false;
}

static void jskip_value(jcur_t *c);

static void jskip_value(jcur_t *c) {
    jskip(c);
    if (*c->p == '"') {
        free(jstr(c));
    } else if (*c->p == '{') {
        c->p++;
        while (*c->p) {
            jskip(c);
            if (*c->p == '}') { c->p++; break; }
            if (*c->p == ',') { c->p++; continue; }
            free(jstr(c));
            jskip(c);
            if (*c->p == ':') c->p++;
            jskip_value(c);
        }
    } else if (*c->p == '[') {
        c->p++;
        while (*c->p) {
            jskip(c);
            if (*c->p == ']') { c->p++; break; }
            if (*c->p == ',') { c->p++; continue; }
            jskip_value(c);
        }
    } else {
        while (*c->p && *c->p != ',' && *c->p != '}' && *c->p != ']') c->p++;
    }
}

static bool load_manifest_json(const char *path, pkg_spec_t *spec) {
    size_t sz = 0;
    uint8_t *raw = symbian_read_file(path, &sz);
    if (!raw) return false;

    jcur_t cur = { (const char *)raw };
    jskip(&cur);
    if (*cur.p != '{') { free(raw); return false; }
    cur.p++;

    while (*cur.p) {
        jskip(&cur);
        if (*cur.p == '}') { cur.p++; break; }
        if (*cur.p == ',') { cur.p++; continue; }
        char *key = jstr(&cur);
        if (!key) break;
        jskip(&cur);
        if (*cur.p == ':') cur.p++;
        jskip(&cur);

        if (strcmp(key, "name") == 0) {
            free(spec->name); spec->name = jstr(&cur);
        } else if (strcmp(key, "vendor") == 0) {
            free(spec->vendor); spec->vendor = jstr(&cur);
        } else if (strcmp(key, "uid") == 0) {
            if (*cur.p == '"') {
                char *s = jstr(&cur);
                symbian_parse_u32(s, &spec->uid);
                free(s);
            } else {
                jnum(&cur, &spec->uid);
            }
        } else if (strcmp(key, "target_uid") == 0) {
            if (*cur.p == '"') {
                char *s = jstr(&cur);
                symbian_parse_u32(s, &spec->target_uid);
                free(s);
            } else {
                jnum(&cur, &spec->target_uid);
            }
        } else if (strcmp(key, "version") == 0 && *cur.p == '[') {
            cur.p++;
            size_t idx = 0;
            while (*cur.p) {
                jskip(&cur);
                if (*cur.p == ']') { cur.p++; break; }
                if (*cur.p == ',') { cur.p++; continue; }
                uint32_t v = 0;
                if (jnum(&cur, &v) && idx < 3) spec->version[idx++] = v;
            }
        } else if (strcmp(key, "languages") == 0 && *cur.p == '[') {
            cur.p++;
            spec->num_languages = 0;
            while (*cur.p) {
                jskip(&cur);
                if (*cur.p == ']') { cur.p++; break; }
                if (*cur.p == ',') { cur.p++; continue; }
                uint32_t v = 1;
                if (jnum(&cur, &v) && spec->num_languages < 16) {
                    spec->languages[spec->num_languages++] = v;
                }
            }
        } else if (strcmp(key, "application") == 0 && *cur.p == '{') {
            spec->has_app = true;
            cur.p++;
            while (*cur.p) {
                jskip(&cur);
                if (*cur.p == '}') { cur.p++; break; }
                if (*cur.p == ',') { cur.p++; continue; }
                char *ak = jstr(&cur);
                if (!ak) break;
                jskip(&cur);
                if (*cur.p == ':') cur.p++;
                jskip(&cur);
                if (strcmp(ak, "uid") == 0) {
                    spec->app_uid_set = true;
                    if (*cur.p == '"') {
                        char *s = jstr(&cur);
                        symbian_parse_u32(s, &spec->app_uid);
                        free(s);
                    } else jnum(&cur, &spec->app_uid);
                } else if (strcmp(ak, "file") == 0) {
                    free(spec->app_file); spec->app_file = jstr(&cur);
                } else if (strcmp(ak, "resource_name") == 0) {
                    free(spec->resource_name); spec->resource_name = jstr(&cur);
                } else if (strcmp(ak, "caption") == 0) {
                    free(spec->caption); spec->caption = jstr(&cur);
                } else if (strcmp(ak, "short_caption") == 0) {
                    free(spec->short_caption); spec->short_caption = jstr(&cur);
                } else if (strcmp(ak, "icon_source") == 0) {
                    free(spec->icon_source); spec->icon_source = jstr(&cur);
                } else if (strcmp(ak, "mif_path") == 0) {
                    free(spec->mif_path); spec->mif_path = jstr(&cur);
                } else if (strcmp(ak, "mif_destination") == 0) {
                    free(spec->mif_dst); spec->mif_dst = jstr(&cur);
                } else if (strcmp(ak, "localisable_path") == 0) {
                    free(spec->loc_path); spec->loc_path = jstr(&cur);
                } else if (strcmp(ak, "registration_destination") == 0) {
                    free(spec->reg_dst); spec->reg_dst = jstr(&cur);
                } else {
                    jskip_value(&cur);
                }
                free(ak);
            }
        } else if (strcmp(key, "files") == 0 && *cur.p == '[') {
            cur.p++;
            while (*cur.p) {
                jskip(&cur);
                if (*cur.p == ']') { cur.p++; break; }
                if (*cur.p == ',') { cur.p++; continue; }
                if (*cur.p == '{') {
                    cur.p++;
                    char *src = NULL, *dst = NULL;
                    bool exec = false;
                    uint32_t opts = 0, op = 1;
                    while (*cur.p) {
                        jskip(&cur);
                        if (*cur.p == '}') { cur.p++; break; }
                        if (*cur.p == ',') { cur.p++; continue; }
                        char *fk = jstr(&cur);
                        if (!fk) break;
                        jskip(&cur);
                        if (*cur.p == ':') cur.p++;
                        jskip(&cur);
                        if (strcmp(fk, "src") == 0) { free(src); src = jstr(&cur); }
                        else if (strcmp(fk, "dst") == 0) { free(dst); dst = jstr(&cur); }
                        else if (strcmp(fk, "executable") == 0) { jbool(&cur, &exec); }
                        else if (strcmp(fk, "options") == 0) { jnum(&cur, &opts); }
                        else if (strcmp(fk, "operation") == 0) { jnum(&cur, &op); }
                        else jskip_value(&cur);
                        free(fk);
                    }
                    if (src && dst) {
                        add_pkg_file(spec, src, dst, exec, opts, op);
                    }
                    free(src);
                    free(dst);
                } else {
                    jskip_value(&cur);
                }
            }
        } else {
            jskip_value(&cur);
        }
        free(key);
    }

    free(raw);
    return true;
}

/* -------------------------------------------------------------------------- */
/* SISX Generator                                                             */
/* -------------------------------------------------------------------------- */

static int generate_sisx(pkg_spec_t *spec, const char *out_path) {
    if (spec->num_languages == 0) {
        spec->languages[0] = 1;
        spec->num_languages = 1;
    }

    char out_copy[PATH_MAX];
    snprintf(out_copy, sizeof(out_copy), "%s", out_path);
    const char *out_dir = dirname(out_copy);

    char default_res_dir[PATH_MAX], default_cert_dir[PATH_MAX];
    if (spec->root_dir) {
        snprintf(default_res_dir, sizeof(default_res_dir), "%s/build/res", spec->root_dir);
    } else {
        snprintf(default_res_dir, sizeof(default_res_dir), "%s/res", out_dir);
    }

    const char *env_cert = getenv("SYMBIAN_CERT_DIR");
    const char *xdg_data = getenv("XDG_DATA_HOME");
    const char *home_dir = getenv("HOME");
    if (env_cert && *env_cert) {
        snprintf(default_cert_dir, sizeof(default_cert_dir), "%s", env_cert);
    } else if (xdg_data && *xdg_data) {
        snprintf(default_cert_dir, sizeof(default_cert_dir), "%s/bb5-tools/cert", xdg_data);
    } else if (home_dir && *home_dir) {
        snprintf(default_cert_dir, sizeof(default_cert_dir), "%s/.local/share/bb5-tools/cert", home_dir);
    } else {
        snprintf(default_cert_dir, sizeof(default_cert_dir), "%s/cert", out_dir);
    }
    const char *res_dir = spec->res_dir ? spec->res_dir : default_res_dir;
    const char *cert_dir = spec->cert_dir ? spec->cert_dir : default_cert_dir;

    /* Prepare final file list (prepend generated app resources if requested) */
    pkg_spec_t final_files = {0};

    if (spec->has_app && !spec->app_file) {
        spec->app_file = strdup(spec->name);
    }

    if (spec->has_app && spec->app_file) {
        symbian_mkdir_p(res_dir);
        uint32_t app_uid = spec->app_uid_set ? spec->app_uid : spec->uid;
        const char *res_name = spec->resource_name ? spec->resource_name : spec->app_file;
        const char *caption = spec->caption ? spec->caption : spec->name;
        const char *short_cap = spec->short_caption ? spec->short_caption : caption;
        const char *app_drv = spec->app_drive ? spec->app_drive : "C:";

        char default_mif_remote[256];
        snprintf(default_mif_remote, sizeof(default_mif_remote), "\\resource\\apps\\%s.mif", res_name);
        const char *mif_remote = spec->mif_path ? spec->mif_path : default_mif_remote;
        if (strlen(mif_remote) >= 2 && mif_remote[1] == ':') mif_remote += 2;

        if (spec->icon_source && *spec->icon_source) {
            char *icon_src = resolve_project_path(spec->root_dir, spec->icon_source);
            sbuf_t mif_data, svg_data;
            sbuf_init(&mif_data);
            sbuf_init(&svg_data);
            if (!convert_icon_to_mif(icon_src, &mif_data, &svg_data)) {
                fprintf(stderr, "[!] Failed to convert icon '%s'\n", icon_src);
                free(icon_src);
                return 1;
            }
            free(icon_src);

            if (svg_data.len > 0) {
                char svg_out_path[PATH_MAX + 64];
                snprintf(svg_out_path, sizeof(svg_out_path), "%s/%s.svg", res_dir, res_name);
                symbian_write_file(svg_out_path, svg_data.data, svg_data.len);
            }
            char mif_file[PATH_MAX + 64];
            snprintf(mif_file, sizeof(mif_file), "%s/%s.mif", res_dir, res_name);
            symbian_write_file(mif_file, mif_data.data, mif_data.len);
            sbuf_free(&mif_data);
            sbuf_free(&svg_data);

            char mif_dst[256];
            if (spec->mif_dst) {
                snprintf(mif_dst, sizeof(mif_dst), "%s", spec->mif_dst);
            } else {
                snprintf(mif_dst, sizeof(mif_dst), "%s\\resource\\apps\\%s.mif", app_drv, res_name);
            }
            add_pkg_file(&final_files, mif_file, mif_dst, false, 0, 1);
        } else if (!spec->mif_path) {
            mif_remote = "";
        }

        char default_loc[256];
        snprintf(default_loc, sizeof(default_loc), "\\resource\\apps\\%s_loc", res_name);
        const char *loc_path = spec->loc_path ? spec->loc_path : default_loc;

        sbuf_t app_loc_rsc, reg_rsc;
        sbuf_init(&app_loc_rsc);
        sbuf_init(&reg_rsc);
        build_app_rsc(caption, short_cap, mif_remote, &app_loc_rsc);
        build_reg_rsc(app_uid, spec->app_file, loc_path, &reg_rsc);

        const char *loc_exts[3] = { "rsc", "r01", "r16" };
        for (int e = 0; e < 3; e++) {
            char local_p[PATH_MAX + 64], remote_p[256];
            snprintf(local_p, sizeof(local_p), "%s/%s_loc.%s", res_dir, res_name, loc_exts[e]);
            snprintf(remote_p, sizeof(remote_p), "%s\\resource\\apps\\%s_loc.%s", app_drv, res_name, loc_exts[e]);
            symbian_write_file(local_p, app_loc_rsc.data, app_loc_rsc.len);
            add_pkg_file(&final_files, local_p, remote_p, false, 0, 1);
        }

        char reg_local[PATH_MAX + 64], reg_remote[256];
        snprintf(reg_local, sizeof(reg_local), "%s/%s_reg.rsc", res_dir, res_name);
        if (spec->reg_dst) {
            snprintf(reg_remote, sizeof(reg_remote), "%s", spec->reg_dst);
        } else {
            snprintf(reg_remote, sizeof(reg_remote), "%s\\private\\10003a3f\\import\\apps\\%s_reg.rsc",
                     app_drv, res_name);
        }
        symbian_write_file(reg_local, reg_rsc.data, reg_rsc.len);
        add_pkg_file(&final_files, reg_local, reg_remote, false, 0, 1);

        sbuf_free(&app_loc_rsc);
        sbuf_free(&reg_rsc);
    }

    for (size_t i = 0; i < spec->num_files; i++) {
        char *resolved = resolve_project_path(spec->root_dir, spec->files[i].src);
        add_pkg_file(&final_files, resolved, spec->files[i].dst,
                     spec->files[i].executable, spec->files[i].options,
                     spec->files[i].operation);
        free(resolved);
    }

    if (final_files.num_files == 0) {
        fprintf(stderr, "[!] Error: SISX package must contain at least one file\n");
        return 1;
    }

    /* Info TLV */
    sbuf_t opt_tlv, lang_tlv, prop_tlv, info_tlv, prereq_tlv;
    sbuf_init(&opt_tlv);
    sbuf_init(&lang_tlv);
    sbuf_init(&prop_tlv);
    sbuf_init(&info_tlv);
    sbuf_init(&prereq_tlv);

    {
        sbuf_t empty_arr;
        sbuf_init(&empty_arr);
        append_sis_array(&empty_arr, 0x21, NULL, 0);
        append_tlv_buf(&opt_tlv, 0x10, &empty_arr);
        sbuf_free(&empty_arr);

        sbuf_t l_elems[16];
        for (size_t i = 0; i < spec->num_languages; i++) {
            sbuf_init(&l_elems[i]);
            sbuf_u32(&l_elems[i], spec->languages[i]);
        }
        sbuf_t l_arr;
        sbuf_init(&l_arr);
        append_sis_array(&l_arr, 0x0B, l_elems, spec->num_languages);
        append_tlv_buf(&lang_tlv, 0x0F, &l_arr);
        sbuf_free(&l_arr);
        for (size_t i = 0; i < spec->num_languages; i++) sbuf_free(&l_elems[i]);

        sbuf_t p_arr;
        sbuf_init(&p_arr);
        append_sis_array(&p_arr, 0x14, NULL, 0);
        append_tlv_buf(&prop_tlv, 0x13, &p_arr);
        sbuf_free(&p_arr);
    }

    {
        sbuf_t body;
        sbuf_init(&body);
        uint8_t uid_raw[4];
        uid_raw[0] = (uint8_t)(spec->uid & 0xFF);
        uid_raw[1] = (uint8_t)((spec->uid >> 8) & 0xFF);
        uid_raw[2] = (uint8_t)((spec->uid >> 16) & 0xFF);
        uid_raw[3] = (uint8_t)((spec->uid >> 24) & 0xFF);
        append_tlv(&body, 0x09, uid_raw, 4);
        append_sis_string(&body, spec->vendor);

        sbuf_t names[16], vendors[16];
        for (size_t i = 0; i < spec->num_languages; i++) {
            sbuf_init(&names[i]);
            sbuf_init(&vendors[i]);
            utf8_to_utf16le(spec->name, &names[i], NULL);
            utf8_to_utf16le(spec->vendor, &vendors[i], NULL);
        }
        append_sis_array(&body, 0x01, names, spec->num_languages);
        append_sis_array(&body, 0x01, vendors, spec->num_languages);
        for (size_t i = 0; i < spec->num_languages; i++) {
            sbuf_free(&names[i]);
            sbuf_free(&vendors[i]);
        }

        sbuf_t ver_raw;
        sbuf_init(&ver_raw);
        sbuf_u32(&ver_raw, spec->version[0]);
        sbuf_u32(&ver_raw, spec->version[1]);
        sbuf_u32(&ver_raw, spec->version[2]);
        append_tlv_buf(&body, 0x04, &ver_raw);
        sbuf_free(&ver_raw);

        static const uint8_t kDatetime[24] = {
            0x06,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0xea,0x07,0x07,0x04,
            0x07,0x00,0x00,0x00, 0x03,0x00,0x00,0x00, 0x09,0x06,0x26,0x00
        };
        append_tlv(&body, 0x08, kDatetime, sizeof(kDatetime));
        sbuf_zeros(&body, 2); /* installType + installFlags */

        append_tlv_buf(&info_tlv, 0x0E, &body);
        sbuf_free(&body);
    }

    /* Target device dependency (Series60ProductID) */
    {
        sbuf_t dep, from_ver, ver_range, dep_names[16], tgt_arr, empty_dep;
        sbuf_init(&dep);
        sbuf_init(&from_ver);
        sbuf_init(&ver_range);
        sbuf_init(&tgt_arr);
        sbuf_init(&empty_dep);

        uint8_t tuid[4] = {
            (uint8_t)(spec->target_uid & 0xFF),
            (uint8_t)((spec->target_uid >> 8) & 0xFF),
            (uint8_t)((spec->target_uid >> 16) & 0xFF),
            (uint8_t)((spec->target_uid >> 24) & 0xFF)
        };
        append_tlv(&dep, 0x09, tuid, 4);

        sbuf_t vbody;
        sbuf_init(&vbody);
        sbuf_u32(&vbody, spec->target_ver[0]);
        sbuf_u32(&vbody, spec->target_ver[1]);
        sbuf_u32(&vbody, spec->target_ver[2]);
        append_tlv_buf(&from_ver, 0x04, &vbody);
        sbuf_free(&vbody);
        append_tlv_buf(&ver_range, 0x05, &from_ver);
        sbuf_append(&dep, ver_range.data, ver_range.len);

        for (size_t i = 0; i < spec->num_languages; i++) {
            sbuf_init(&dep_names[i]);
            utf8_to_utf16le("Series60ProductID", &dep_names[i], NULL);
        }
        append_sis_array(&dep, 0x01, dep_names, spec->num_languages);
        for (size_t i = 0; i < spec->num_languages; i++) sbuf_free(&dep_names[i]);

        append_sis_array(&tgt_arr, 0x12, &dep, 1);
        append_sis_array(&empty_dep, 0x12, NULL, 0);

        sbuf_t pbody;
        sbuf_init(&pbody);
        sbuf_append(&pbody, tgt_arr.data, tgt_arr.len);
        sbuf_append(&pbody, empty_dep.data, empty_dep.len);
        append_tlv_buf(&prereq_tlv, 0x11, &pbody);

        sbuf_free(&pbody);
        sbuf_free(&dep);
        sbuf_free(&from_ver);
        sbuf_free(&ver_range);
        sbuf_free(&tgt_arr);
        sbuf_free(&empty_dep);
    }

    /* Process package files */
    sbuf_t *file_descs = calloc(final_files.num_files, sizeof(sbuf_t));
    sbuf_t *file_datas = calloc(final_files.num_files, sizeof(sbuf_t));

    printf("[*] Packaging SISX (%zu files):\n", final_files.num_files);
    for (size_t i = 0; i < final_files.num_files; i++) {
        sbuf_init(&file_descs[i]);
        sbuf_init(&file_datas[i]);

        size_t u_len = 0;
        uint8_t *raw = symbian_read_file(final_files.files[i].src, &u_len);
        if (!raw) {
            fprintf(stderr, "[!] Missing package file: %s\n", final_files.files[i].src);
            return 1;
        }

        uLongf c_bound = compressBound((uLong)u_len);
        uint8_t *comp = malloc(c_bound);
        if (compress2(comp, &c_bound, raw, (uLong)u_len, Z_DEFAULT_COMPRESSION) != Z_OK) {
            fprintf(stderr, "[!] zlib compress failed on %s\n", final_files.files[i].src);
            free(comp);
            free(raw);
            return 1;
        }
        uint64_t c_len = (uint64_t)c_bound;
        printf("  [%02zu/%02zu] %s (%zu B -> %llu B)\n",
               i + 1, final_files.num_files, final_files.files[i].dst,
               u_len, (unsigned long long)c_len);

        append_sis_string(&file_descs[i], final_files.files[i].dst);
        append_tlv(&file_descs[i], 0x01, NULL, 0); /* empty mime */

        /* Auto-detect E32 EPOC header capabilities */
        bool is_epoc = (u_len >= 156 && memcmp(raw + 16, "EPOC", 4) == 0);
        if (final_files.files[i].executable || is_epoc) {
            if (is_epoc) {
                uint64_t caps = 0;
                for (int b = 0; b < 8; b++) caps |= ((uint64_t)raw[0x88 + b]) << (b * 8);
                if (caps != 0) {
                    uint8_t cbytes[8];
                    for (int b = 0; b < 8; b++) cbytes[b] = (uint8_t)((caps >> (b * 8)) & 0xFF);
                    append_tlv(&file_descs[i], 0x29, cbytes, 8);
                }
            }
        }

        uint8_t sha1[20];
        unsigned int sha1_len = 0;
        EVP_Digest(raw, u_len, sha1, &sha1_len, EVP_sha1(), NULL);
        sbuf_t hash_body;
        sbuf_init(&hash_body);
        sbuf_u32(&hash_body, 1); /* SHA-1 */
        append_tlv(&hash_body, 0x25, sha1, 20);
        append_tlv_buf(&file_descs[i], 0x19, &hash_body);
        sbuf_free(&hash_body);

        sbuf_u32(&file_descs[i], final_files.files[i].operation);
        sbuf_u32(&file_descs[i], final_files.files[i].options);
        sbuf_u64(&file_descs[i], c_len);
        sbuf_u64(&file_descs[i], (uint64_t)u_len);
        sbuf_u32(&file_descs[i], (uint32_t)i);

        sbuf_t fd_blob;
        sbuf_init(&fd_blob);
        sbuf_u32(&fd_blob, 1); /* deflate */
        sbuf_u64(&fd_blob, (uint64_t)u_len);
        sbuf_append(&fd_blob, comp, (size_t)c_len);
        append_tlv_buf(&file_datas[i], 0x03, &fd_blob);
        sbuf_free(&fd_blob);

        free(comp);
        free(raw);
    }

    /* Install block & Controller body */
    sbuf_t files_arr, ib_body, install_block, ctrl_body;
    sbuf_init(&files_arr);
    sbuf_init(&ib_body);
    sbuf_init(&install_block);
    sbuf_init(&ctrl_body);

    append_sis_array(&files_arr, 0x18, file_descs, final_files.num_files);
    sbuf_append(&ib_body, files_arr.data, files_arr.len);
    sbuf_u32(&ib_body, 0x02); sbuf_u32(&ib_body, 4); sbuf_u32(&ib_body, 0x0D);
    sbuf_u32(&ib_body, 0x02); sbuf_u32(&ib_body, 4); sbuf_u32(&ib_body, 0x1A);
    append_tlv_buf(&install_block, 0x1C, &ib_body);

    sbuf_append(&ctrl_body, info_tlv.data, info_tlv.len);
    sbuf_append(&ctrl_body, opt_tlv.data, opt_tlv.len);
    sbuf_append(&ctrl_body, lang_tlv.data, lang_tlv.len);
    sbuf_append(&ctrl_body, prereq_tlv.data, prereq_tlv.len);
    sbuf_append(&ctrl_body, prop_tlv.data, prop_tlv.len);
    sbuf_append(&ctrl_body, install_block.data, install_block.len);

    /* Sign controller */
    EVP_PKEY *rsa_key = NULL;
    sbuf_t rsa_der;
    sbuf_init(&rsa_der);
    if (!get_or_create_rsa_cert(cert_dir, spec->vendor, &rsa_key, &rsa_der)) {
        return 1;
    }

    sbuf_t sig_raw;
    sbuf_init(&sig_raw);
    if (!sign_rsa_sha1(rsa_key, ctrl_body.data, ctrl_body.len, &sig_raw)) {
        fprintf(stderr, "[!] RSA signing failed\n");
        EVP_PKEY_free(rsa_key);
        return 1;
    }
    EVP_PKEY_free(rsa_key);

    sbuf_t alg_str, alg_tlv, sig_blob, sig_elem, sig_arr, chain_inner, chain_tlv, sig_block;
    sbuf_init(&alg_str); sbuf_init(&alg_tlv); sbuf_init(&sig_blob);
    sbuf_init(&sig_elem); sbuf_init(&sig_arr); sbuf_init(&chain_inner);
    sbuf_init(&chain_tlv); sbuf_init(&sig_block);

    append_sis_string(&alg_str, "1.2.840.113549.1.1.5");
    append_tlv_buf(&alg_tlv, 0x26, &alg_str);
    append_tlv_buf(&sig_blob, 0x25, &sig_raw);
    sbuf_append(&sig_elem, alg_tlv.data, alg_tlv.len);
    sbuf_append(&sig_elem, sig_blob.data, sig_blob.len);
    append_sis_array(&sig_arr, 0x24, &sig_elem, 1);

    append_tlv_buf(&chain_inner, 0x25, &rsa_der);
    append_tlv_buf(&chain_tlv, 0x16, &chain_inner);

    sbuf_t sb_body;
    sbuf_init(&sb_body);
    sbuf_append(&sb_body, sig_arr.data, sig_arr.len);
    sbuf_append(&sb_body, chain_tlv.data, chain_tlv.len);
    append_tlv_buf(&sig_block, 0x27, &sb_body);
    sbuf_free(&sb_body);

    sbuf_t ctrl_full, ctrl_tlv, comp_ctrl_tlv;
    sbuf_init(&ctrl_full); sbuf_init(&ctrl_tlv); sbuf_init(&comp_ctrl_tlv);
    sbuf_append(&ctrl_full, ctrl_body.data, ctrl_body.len);
    sbuf_append(&ctrl_full, sig_block.data, sig_block.len);
    sbuf_u32(&ctrl_full, 0x28); sbuf_u32(&ctrl_full, 4); sbuf_u32(&ctrl_full, 0);
    append_tlv_buf(&ctrl_tlv, 0x0D, &ctrl_full);

    uLongf cctrl_bound = compressBound((uLong)ctrl_tlv.len);
    uint8_t *cctrl = malloc(cctrl_bound);
    compress2(cctrl, &cctrl_bound, ctrl_tlv.data, (uLong)ctrl_tlv.len, Z_DEFAULT_COMPRESSION);
    sbuf_t cc_blob;
    sbuf_init(&cc_blob);
    sbuf_u32(&cc_blob, 1);
    sbuf_u64(&cc_blob, (uint64_t)ctrl_tlv.len);
    sbuf_append(&cc_blob, cctrl, (size_t)cctrl_bound);
    append_tlv_buf(&comp_ctrl_tlv, 0x03, &cc_blob);
    free(cctrl);
    sbuf_free(&cc_blob);

    sbuf_t file_data_arr, sis_data_inner, sis_data_tlv;
    sbuf_init(&file_data_arr); sbuf_init(&sis_data_inner); sbuf_init(&sis_data_tlv);
    append_sis_array(&file_data_arr, 0x20, file_datas, final_files.num_files);
    append_sis_array(&sis_data_inner, 0x1F, &file_data_arr, 1);
    append_tlv_buf(&sis_data_tlv, 0x1E, &sis_data_inner);

    uint16_t crc_ctrl = symbian_crc16_ccitt(comp_ctrl_tlv.data, comp_ctrl_tlv.len, 0);
    uint16_t crc_data = symbian_crc16_ccitt(sis_data_tlv.data, sis_data_tlv.len, 0);

    sbuf_t chk_ctrl, chk_data, contents_inner, contents_tlv;
    sbuf_init(&chk_ctrl); sbuf_init(&chk_data);
    sbuf_init(&contents_inner); sbuf_init(&contents_tlv);
    append_tlv(&chk_ctrl, 0x22, (const uint8_t[]){ crc_ctrl & 0xFF, crc_ctrl >> 8 }, 2);
    append_tlv(&chk_data, 0x23, (const uint8_t[]){ crc_data & 0xFF, crc_data >> 8 }, 2);

    sbuf_append(&contents_inner, chk_ctrl.data, chk_ctrl.len);
    sbuf_append(&contents_inner, chk_data.data, chk_data.len);
    sbuf_append(&contents_inner, comp_ctrl_tlv.data, comp_ctrl_tlv.len);
    sbuf_append(&contents_inner, sis_data_tlv.data, sis_data_tlv.len);
    append_tlv_buf(&contents_tlv, 0x0C, &contents_inner);

    uint32_t header_crc = symbian_uid_checksum(SISX_MAGIC, 0, spec->uid);
    sbuf_t final_pkg;
    sbuf_init(&final_pkg);
    sbuf_u32(&final_pkg, SISX_MAGIC);
    sbuf_u32(&final_pkg, 0);
    sbuf_u32(&final_pkg, spec->uid);
    sbuf_u32(&final_pkg, header_crc);
    sbuf_append(&final_pkg, contents_tlv.data, contents_tlv.len);

    bool ok = symbian_write_file(out_path, final_pkg.data, final_pkg.len);
    if (ok) {
        printf("[+] Successfully generated SISX: %s (%zu bytes, UID 0x%08X, Target 0x%08X)\n",
               out_path, final_pkg.len, spec->uid, spec->target_uid);
    } else {
        fprintf(stderr, "[!] Failed to write SISX: %s\n", out_path);
    }

    /* Cleanup */
    sbuf_free(&final_pkg);
    sbuf_free(&contents_tlv); sbuf_free(&contents_inner);
    sbuf_free(&chk_data); sbuf_free(&chk_ctrl);
    sbuf_free(&sis_data_tlv); sbuf_free(&sis_data_inner); sbuf_free(&file_data_arr);
    sbuf_free(&comp_ctrl_tlv); sbuf_free(&ctrl_tlv); sbuf_free(&ctrl_full);
    sbuf_free(&sig_block); sbuf_free(&chain_tlv); sbuf_free(&chain_inner);
    sbuf_free(&sig_arr); sbuf_free(&sig_elem); sbuf_free(&sig_blob);
    sbuf_free(&alg_tlv); sbuf_free(&alg_str); sbuf_free(&sig_raw);
    sbuf_free(&rsa_der);
    sbuf_free(&ctrl_body); sbuf_free(&install_block); sbuf_free(&ib_body); sbuf_free(&files_arr);
    for (size_t i = 0; i < final_files.num_files; i++) {
        sbuf_free(&file_descs[i]);
        sbuf_free(&file_datas[i]);
        free(final_files.files[i].src);
        free(final_files.files[i].dst);
    }
    free(final_files.files);
    free(file_descs);
    free(file_datas);
    sbuf_free(&prereq_tlv); sbuf_free(&info_tlv);
    sbuf_free(&prop_tlv); sbuf_free(&lang_tlv); sbuf_free(&opt_tlv);
    return ok ? 0 : 1;
}

/* -------------------------------------------------------------------------- */
/* CLI                                                                        */
/* -------------------------------------------------------------------------- */

static bool parse_version_triplet(const char *s, uint32_t out[3]) {
    unsigned a = 1, b = 0, c = 0;
    int n = sscanf(s, "%u.%u.%u", &a, &b, &c);
    if (n < 1) return false;
    out[0] = a;
    out[1] = (n >= 2) ? b : 0;
    out[2] = (n >= 3) ? c : 0;
    return true;
}

static bool parse_file_arg(const char *arg, pkg_spec_t *spec) {
    /* Format: local_src=symbian_dst[,exec][,op=N][,opts=N] */
    const char *eq = strchr(arg, '=');
    if (!eq || eq == arg) return false;

    char *src = strndup(arg, (size_t)(eq - arg));
    char *rest = strdup(eq + 1);
    char *dst = rest;
    bool exec = false;
    uint32_t op = 1, opts = 0;

    char *comma = strchr(rest, ',');
    if (comma) {
        *comma = '\0';
        char *flags = comma + 1;
        char *saveptr = NULL;
        for (char *tok = strtok_r(flags, ",", &saveptr);
             tok != NULL;
             tok = strtok_r(NULL, ",", &saveptr)) {
            if (strcmp(tok, "exec") == 0 || strcmp(tok, "executable") == 0) {
                exec = true;
            } else if (strncmp(tok, "op=", 3) == 0) {
                symbian_parse_u32(tok + 3, &op);
            } else if (strncmp(tok, "opts=", 5) == 0) {
                symbian_parse_u32(tok + 5, &opts);
            }
        }
    }

    add_pkg_file(spec, src, dst, exec, opts, op);
    free(src);
    free(rest);
    return true;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s --output <out.sisx> [options]\n\n"
        "Package options:\n"
        "  --manifest <package.json>    Optional JSON manifest\n"
        "  --root <dir>                 Base directory for relative paths\n"
        "  --output <path.sisx>         Output SISX file\n"
        "  --name <str>                 Package display name\n"
        "  --vendor <str>               Vendor string (default: BB5 Project)\n"
        "  --uid <val>                  Package UID3 (default: 0xE0000BB5)\n"
        "  --version <maj.min.patch>    App version (default: 1.0.0)\n"
        "  --symbian-version <ver>      9.1 | 9.2 | 9.3 | 9.4 | any\n"
        "  --target-uid <val>           Override Series60ProductID UID (default: 0x101F7961)\n"
        "  --target-ver <maj.min.patch> Min target OS version (default: 0.0.0)\n"
        "  --file <src=dst[,exec][,opts=N][,op=N]>  Add file to package (repeatable)\n\n"
        "S60 Application Registration options:\n"
        "  --app-file <name>            Executable base name (enables _reg/_loc generation)\n"
        "  --app-uid <val>              App UID3 (defaults to --uid)\n"
        "  --resource-name <name>       Resource base name (defaults to --app-file)\n"
        "  --caption <str>              App menu caption (defaults to --name)\n"
        "  --short-caption <str>        App short caption (defaults to --caption)\n"
        "  --icon <png|jpg|svg|mif>     App icon path\n"
        "  --app-drive <C:|E:|!:>       Drive for _reg/_loc/.mif (default: C:)\n"
        "  --res-dir <dir>              Staging dir for generated .rsc/.mif\n"
        "  --cert-dir <dir>             Directory for dev RSA-1024 cert/key\n",
        prog);
}

int main(int argc, char **argv) {
    pkg_spec_t spec = {0};
    spec.name = strdup("SymbianApp");
    spec.vendor = strdup("BB5 Project");
    spec.uid = 0xE0000BB5U;
    spec.version[0] = 1; spec.version[1] = 0; spec.version[2] = 0;
    spec.target_uid = 0x101F7961U; /* Universal S60 3rd/5th */
    spec.target_ver[0] = 0; spec.target_ver[1] = 0; spec.target_ver[2] = 0;

    const char *manifest_path = NULL;
    const char *out_path = NULL;

    /* First pass for --manifest and --root so CLI flags can override manifest */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) manifest_path = argv[++i];
        else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            free(spec.root_dir);
            spec.root_dir = strdup(argv[++i]);
        }
    }

    if (manifest_path) {
        if (!spec.root_dir) {
            char mcopy[PATH_MAX];
            snprintf(mcopy, sizeof(mcopy), "%s", manifest_path);
            spec.root_dir = strdup(dirname(mcopy));
        }
        if (!load_manifest_json(manifest_path, &spec)) {
            fprintf(stderr, "[!] Failed to load manifest '%s'\n", manifest_path);
            return 1;
        }
    }

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if ((strcmp(a, "--manifest") == 0 || strcmp(a, "--root") == 0) && i + 1 < argc) {
            i++;
        } else if (strcmp(a, "--output") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(a, "--name") == 0 && i + 1 < argc) {
            free(spec.name); spec.name = strdup(argv[++i]);
        } else if (strcmp(a, "--vendor") == 0 && i + 1 < argc) {
            free(spec.vendor); spec.vendor = strdup(argv[++i]);
        } else if (strcmp(a, "--uid") == 0 && i + 1 < argc) {
            if (!symbian_parse_u32(argv[++i], &spec.uid)) return 1;
        } else if (strcmp(a, "--version") == 0 && i + 1 < argc) {
            if (!parse_version_triplet(argv[++i], spec.version)) return 1;
        } else if (strcmp(a, "--symbian-version") == 0 && i + 1 < argc) {
            const symbian_os_profile_t *p = symbian_lookup_os_profile(argv[++i]);
            if (!p) { fprintf(stderr, "[!] Unknown Symbian version\n"); return 1; }
            spec.target_uid = p->platform_uid;
        } else if (strcmp(a, "--target-uid") == 0 && i + 1 < argc) {
            if (!symbian_parse_u32(argv[++i], &spec.target_uid)) return 1;
        } else if (strcmp(a, "--target-ver") == 0 && i + 1 < argc) {
            if (!parse_version_triplet(argv[++i], spec.target_ver)) return 1;
        } else if (strcmp(a, "--lang") == 0 && i + 1 < argc) {
            uint32_t l = 1;
            if (symbian_parse_u32(argv[++i], &l) && spec.num_languages < 16) {
                spec.languages[spec.num_languages++] = l;
            }
        } else if (strcmp(a, "--app-file") == 0 && i + 1 < argc) {
            spec.has_app = true;
            free(spec.app_file); spec.app_file = strdup(argv[++i]);
        } else if (strcmp(a, "--app-uid") == 0 && i + 1 < argc) {
            spec.app_uid_set = true;
            if (!symbian_parse_u32(argv[++i], &spec.app_uid)) return 1;
        } else if (strcmp(a, "--resource-name") == 0 && i + 1 < argc) {
            free(spec.resource_name); spec.resource_name = strdup(argv[++i]);
        } else if (strcmp(a, "--caption") == 0 && i + 1 < argc) {
            spec.has_app = true;
            free(spec.caption); spec.caption = strdup(argv[++i]);
        } else if (strcmp(a, "--short-caption") == 0 && i + 1 < argc) {
            free(spec.short_caption); spec.short_caption = strdup(argv[++i]);
        } else if (strcmp(a, "--icon") == 0 && i + 1 < argc) {
            spec.has_app = true;
            free(spec.icon_source); spec.icon_source = strdup(argv[++i]);
        } else if (strcmp(a, "--mif-path") == 0 && i + 1 < argc) {
            free(spec.mif_path); spec.mif_path = strdup(argv[++i]);
        } else if (strcmp(a, "--mif-dst") == 0 && i + 1 < argc) {
            free(spec.mif_dst); spec.mif_dst = strdup(argv[++i]);
        } else if (strcmp(a, "--loc-path") == 0 && i + 1 < argc) {
            free(spec.loc_path); spec.loc_path = strdup(argv[++i]);
        } else if (strcmp(a, "--reg-dst") == 0 && i + 1 < argc) {
            free(spec.reg_dst); spec.reg_dst = strdup(argv[++i]);
        } else if (strcmp(a, "--app-drive") == 0 && i + 1 < argc) {
            free(spec.app_drive); spec.app_drive = strdup(argv[++i]);
        } else if (strcmp(a, "--res-dir") == 0 && i + 1 < argc) {
            free(spec.res_dir); spec.res_dir = strdup(argv[++i]);
        } else if (strcmp(a, "--cert-dir") == 0 && i + 1 < argc) {
            free(spec.cert_dir); spec.cert_dir = strdup(argv[++i]);
        } else if (strcmp(a, "--file") == 0 && i + 1 < argc) {
            if (!parse_file_arg(argv[++i], &spec)) {
                fprintf(stderr, "[!] Invalid --file format (expected src=dst)\n");
                return 1;
            }
        } else {
            fprintf(stderr, "[!] Unknown option: %s\n", a);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!out_path) {
        fprintf(stderr, "[!] --output is required\n");
        print_usage(argv[0]);
        return 1;
    }

    return generate_sisx(&spec, out_path);
}
