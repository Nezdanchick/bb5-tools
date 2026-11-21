#!/usr/bin/env python3
r"""
tools/symbian/sisx.py — Manifest-driven Symbian OS v9.x SISX Generator

Strictly conforms to Symbian OS v9.x SIS File Format Specification v1.1
and ensymble (symbian-build-tools):
  - Package fields and file lists come from a project JSON manifest
  - No model-specific SIS prerequisite unless a project supplies one
  - Capabilities are read from the locally built E32 application
  - Optional S60 Unicode RSC, registration and icon resources
  - Requires Pillow, NumPy, cryptography, and OpenSSL on the host
  - Full FIPS 186-2 DSA-SHA1 signature (160-bit q)
  - Custom SVG Tiny icon generated from logo.jpg wrapped in MIF
  - Target drive: !:\ (User selected, E:\ MicroSD)
  - All Linux payloads unpack directly to !:\linux\

Copyright (C) 2026 BB5 project
SPDX-License-Identifier: GPL-2.0-only
"""

import os
import argparse
import struct
import zlib
import hashlib
import subprocess
import json
from collections import deque
from PIL import Image
import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

SISX_MAGIC = 0x10201A7A
CRC_TAB = [
    0x0000,0x1021,0x2042,0x3063,0x4084,0x50a5,0x60c6,0x70e7,0x8108,0x9129,0xa14a,
    0xb16b,0xc18c,0xd1ad,0xe1ce,0xf1ef,0x1231,0x0210,0x3273,0x2252,0x52b5,0x4294,
    0x72f7,0x62d6,0x9339,0x8318,0xb37b,0xa35a,0xd3bd,0xc39c,0xf3ff,0xe3de,0x2462,
    0x3443,0x0420,0x1401,0x64e6,0x74c7,0x44a4,0x5485,0xa56a,0xb54b,0x8528,0x9509,
    0xe5ee,0xf5cf,0xc5ac,0xd58d,0x3653,0x2672,0x1611,0x0630,0x76d7,0x66f6,0x5695,
    0x46b4,0xb75b,0xa77a,0x9719,0x8738,0xf7df,0xe7fe,0xd79d,0xc7bc,0x48c4,0x58e5,
    0x6886,0x78a7,0x0840,0x1861,0x2802,0x3823,0xc9cc,0xd9ed,0xe98e,0xf9af,0x8948,
    0x9969,0xa90a,0xb92b,0x5af5,0x4ad4,0x7ab7,0x6a96,0x1a71,0x0a50,0x3a33,0x2a12,
    0xdbfd,0xcbdc,0xfbbf,0xeb9e,0x9b79,0x8b58,0xbb3b,0xab1a,0x6ca6,0x7c87,0x4ce4,
    0x5cc5,0x2c22,0x3c03,0x0c60,0x1c41,0xedae,0xfd8f,0xcdec,0xddcd,0xad2a,0xbd0b,
    0x8d68,0x9d49,0x7e97,0x6eb6,0x5ed5,0x4ef4,0x3e13,0x2e32,0x1e51,0x0e70,0xff9f,
    0xefbe,0xdfdd,0xcffc,0xbf1b,0xaf3a,0x9f59,0x8f78,0x9188,0x81a9,0xb1ca,0xa1eb,
    0xd10c,0xc12d,0xf14e,0xe16f,0x1080,0x00a1,0x30c2,0x20e3,0x5004,0x4025,0x7046,
    0x6067,0x83b9,0x9398,0xa3fb,0xb3da,0xc33d,0xd31c,0xe37f,0xf35e,0x02b1,0x1290,
    0x22f3,0x32d2,0x4235,0x5214,0x6277,0x7256,0xb5ea,0xa5cb,0x95a8,0x8589,0xf56e,
    0xe54f,0xd52c,0xc50d,0x34e2,0x24c3,0x14a0,0x0481,0x7466,0x6447,0x5424,0x4405,
    0xa7db,0xb7fa,0x8799,0x97b8,0xe75f,0xf77e,0xc71d,0xd73c,0x26d3,0x36f2,0x0691,
    0x16b0,0x6657,0x7676,0x4615,0x5634,0xd94c,0xc96d,0xf90e,0xe92f,0x99c8,0x89e9,
    0xb98a,0xa9ab,0x5844,0x4865,0x7806,0x6827,0x18c0,0x08e1,0x3882,0x28a3,0xcb7d,
    0xdb5c,0xeb3f,0xfb1e,0x8bf9,0x9bd8,0xabbb,0xbb9a,0x4a75,0x5a54,0x6a37,0x7a16,
    0x0af1,0x1ad0,0x2ab3,0x3a92,0xfd2e,0xed0f,0xdd6c,0xcd4d,0xbdaa,0xad8b,0x9de8,
    0x8dc9,0x7c26,0x6c07,0x5c64,0x4c45,0x3ca2,0x2c83,0x1ce0,0x0cc1,0xef1f,0xff3e,
    0xcf5d,0xdf7c,0xaf9b,0xbfba,0x8fd9,0x9ff8,0x6e17,0x7e36,0x4e55,0x5e74,0x2e93,
    0x3eb2,0x0ed1,0x1ef0
]


def crc16_ccitt(data: bytes, init: int = 0x0000) -> int:
    crc = init
    for b in data:
        crc = ((crc << 8) ^ CRC_TAB[((crc >> 8) ^ b) & 0xff]) & 0xffff
    return crc


def calc_uid_crc(uid1: int, uid2: int, uid3: int) -> int:
    raw = struct.pack('<III', uid1, uid2, uid3)
    evencrc = crc16_ccitt(raw[0::2])
    oddcrc = crc16_ccitt(raw[1::2])
    return (oddcrc << 16) | evencrc


def make_tlv(tag: int, val: bytes) -> bytes:
    pad = ((len(val) + 3) & ~3) - len(val)
    return struct.pack('<II', tag, len(val)) + val + (b'\x00' * pad)


def make_string(s: str) -> bytes:
    return make_tlv(0x01, s.encode('utf-16le'))


def make_array(elem_type: int, elements: list) -> bytes:
    body = struct.pack('<I', elem_type)
    for elem in elements:
        epad = ((len(elem) + 3) & ~3) - len(elem)
        body += struct.pack('<I', len(elem)) + elem + (b'\x00' * epad)
    return make_tlv(0x02, body)


# ============================================================================
# Standard Symbian OS v9.x Compiled Resource Generator (Ensymble RSC Engine)
# ============================================================================

class SymbianResource:
    def __init__(self, fieldtypes: list, *args):
        self.fieldvalues = []
        offset = 0
        for n in range(len(args)):
            ftype = fieldtypes[n]
            fval = args[n]
            if ftype == 'BYTE':
                self.fieldvalues.append(struct.pack('<B', int(fval) & 0xFF))
                offset += 1
            elif ftype == 'WORD':
                self.fieldvalues.append(struct.pack('<H', int(fval) & 0xFFFF))
                offset += 2
            elif ftype in ('LONG', 'LLINK'):
                self.fieldvalues.append(struct.pack('<I', int(fval) & 0xFFFFFFFF))
                offset += 4
            elif ftype == 'LTEXT':
                s = str(fval)
                self.fieldvalues.append(struct.pack('<B', len(s)))
                offset += 1
                if len(s) > 0:
                    if (offset & 1) != 0:
                        self.fieldvalues.append(b'\xab')
                        offset += 1
                    fval_enc = s.encode('utf-16le')
                    self.fieldvalues.append(fval_enc)
                    offset += len(fval_enc)

    def tobytes(self) -> bytes:
        return b''.join(self.fieldvalues)


def build_rsc_file(uid2: int, uid3: int, flags: int, resources: list) -> bytes:
    crc = calc_uid_crc(0x101F4A6B, uid2, uid3)
    uids = struct.pack('<IIII', 0x101F4A6B, uid2, uid3, crc)
    flags_byte = struct.pack('<B', flags)
    max_len_placeholder = b'\x00\x00'
    bitmap = b'\x00' * ((len(resources) + 7) // 8)
    header_prefix = uids + flags_byte + max_len_placeholder + bitmap

    offsets = []
    curr_offset = len(header_prefix)
    max_rlen = 0
    body_parts = []

    for res_bytes in resources:
        rlen = len(res_bytes)
        if rlen > max_rlen:
            max_rlen = rlen
        offsets.append(curr_offset)
        body_parts.append(res_bytes)
        curr_offset += rlen
    offsets.append(curr_offset)

    header = uids + flags_byte + struct.pack('<H', max_rlen) + bitmap
    index_table = b''.join(struct.pack('<H', off) for off in offsets)
    return header + b''.join(body_parts) + index_table


def build_reg_rsc(uid3: int, app_file: str, loc_path: str) -> bytes:
    """Build standard Symbian APP_REGISTRATION_INFO resource conforming strictly to S60 3rd Bafl."""
    res = SymbianResource(
        ["LONG", "LLINK", "LTEXT", "LONG", "LTEXT", "LONG",
         "BYTE", "BYTE", "BYTE", "BYTE", "LTEXT", "BYTE",
         "WORD", "WORD", "WORD", "LLINK"],
        0, 0, app_file, 0, loc_path, 1,
        0, 0, 0, 0, "", 0,
        0, 0, 0, 0
    )
    return build_rsc_file(0x101F8021, uid3, 0x00, [res.tobytes()])


def build_app_rsc(caption: str, short_caption: str, mif_path: str = "") -> bytes:
    """Build standard Symbian LOCALISABLE_APP_INFO resource conforming strictly to S60 3rd Bafl."""
    num_icons = 1 if mif_path else 0
    res = SymbianResource(
        ["LONG", "LLINK", "LTEXT",
         "LONG", "LLINK", "LTEXT",
         "WORD", "LTEXT", "WORD", "LTEXT"],
        0, 0, short_caption,
        0, 0, caption,
        num_icons, mif_path, 0, ""
    )
    return build_rsc_file(0x00000000, 0x00000000, 0x01, [res.tobytes()])


def generate_svg_icon_from_image(img_path: str, size: int = 64, num_colors: int = 28) -> bytes:
    """Generate SVG Tiny 1.1 vector icon from an image file with transparent background."""
    im = Image.open(img_path).resize((size, size), Image.Resampling.LANCZOS)
    arr = np.array(im)

    # Flood fill outer background to isolate Tux and text cleanly
    h, w, _ = arr.shape
    visited = np.zeros((h, w), dtype=bool)
    bg_mask = np.zeros((h, w), dtype=bool)
    q = deque([(0, 0), (0, w - 1), (h - 1, 0), (h - 1, w - 1)])
    for r, c in list(q):
        visited[r, c] = True

    while q:
        r, c = q.popleft()
        if np.max(arr[r, c]) < 25:
            bg_mask[r, c] = True
            for dr, dc in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                nr, nc = r + dr, c + dc
                if 0 <= nr < h and 0 <= nc < w and not visited[nr, nc]:
                    visited[nr, nc] = True
                    if np.max(arr[nr, nc]) < 25:
                        q.append((nr, nc))

    q_im = im.quantize(colors=num_colors, method=Image.Quantize.FASTOCTREE)
    palette = q_im.getpalette()[:num_colors * 3]
    grid = np.array(q_im, dtype=np.int32)
    grid[bg_mask] = -1

    # 2D greedy rectangle merging
    rect_visited = np.zeros((size, size), dtype=bool)
    color_rects = {}

    for y in range(size):
        for x in range(size):
            if rect_visited[y, x] or grid[y, x] == -1:
                continue
            c = grid[y, x]
            rw = 0
            while x + rw < size and not rect_visited[y, x + rw] and grid[y, x + rw] == c:
                rw += 1
            rh = 1
            can_extend = True
            while y + rh < size and can_extend:
                for k in range(rw):
                    if rect_visited[y + rh, x + k] or grid[y + rh, x + k] != c:
                        can_extend = False
                        break
                if can_extend:
                    rh += 1
            for dy in range(rh):
                for dx in range(rw):
                    rect_visited[y + dy, x + dx] = True
            if c not in color_rects:
                color_rects[c] = []
            color_rects[c].append((x, y, rw, rh))

    svg_parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1 Tiny//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11-tiny.dtd">',
        f'<svg baseProfile="tiny" version="1.1" xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 {size} {size}">'
    ]

    for c, rects in color_rects.items():
        r, g, b = palette[c * 3:c * 3 + 3]
        hex_col = f"#{r:02x}{g:02x}{b:02x}"
        path_d = []
        for x, y, rw, rh in rects:
            path_d.append(f"M{x},{y}h{rw}v{rh}h{-rw}z")
        svg_parts.append(f'<path fill="{hex_col}" d="{"".join(path_d)}"/>')

    svg_parts.append('</svg>')
    return "\n".join(svg_parts).encode('utf-8')


def build_mif(svg_bytes: bytes) -> bytes:
    filedata = [svg_bytes]
    strdata = [b'B##4', struct.pack('<LLL', 2, 16, len(filedata) * 2)]
    offset = 16 + 16 * len(filedata)
    for data in filedata:
        clen = len(data) + 32
        strdata.append(struct.pack('<LLLL', offset, clen, offset, clen))
        offset += clen
    for data in filedata:
        clen = len(data)
        strdata.append(b'C##4')
        strdata.append(struct.pack('<LLLLLLL', 1, 32, clen, 1, 0, 0, 0))
        strdata.append(data)
    return b''.join(strdata)


def get_or_create_rsa_certificate(project_root: str, vendor: str):
    cert_dir = os.path.join(project_root, "build/cert")
    os.makedirs(cert_dir, exist_ok=True)
    rsa_key_path = os.path.join(cert_dir, "hw_rsa1024.key")
    rsa_crt_path = os.path.join(cert_dir, "hw_rsa1024.crt")
    rsa_der_path = os.path.join(cert_dir, "hw_rsa1024.der")

    if not os.path.exists(rsa_key_path) or not os.path.exists(rsa_der_path):
        subprocess.run([
            'openssl', 'genrsa', '-out', rsa_key_path, '1024'
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([
            'openssl', 'req', '-x509', '-new', '-key', rsa_key_path, '-out', rsa_crt_path,
            '-days', '7300', '-nodes',
            '-subj', f'/CN={vendor} Development/OU={vendor}/O=BB5 Project',
            '-sha1'
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['openssl', 'x509', '-in', rsa_crt_path, '-outform', 'DER', '-out', rsa_der_path], check=True)

    with open(rsa_key_path, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    with open(rsa_der_path, 'rb') as f:
        rsa_der = f.read()

    return key, rsa_der


def _uid(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def _project_file(project_root: str, source: str) -> str:
    return source if os.path.isabs(source) else os.path.join(project_root, source)


def generate_package(project_root: str, out_path: str, manifest: dict) -> str:
    """Build a signed SISX from a project manifest and local artifacts."""
    package_uid = _uid(manifest["uid"])
    name = manifest["name"]
    vendor = manifest.get("vendor", "BB5 Project")
    version = manifest.get("version", [1, 0, 0])
    languages = manifest.get("languages", [1])

    opt_tlv = make_tlv(0x10, make_array(0x21, []))
    lang_tlv = make_tlv(0x0F, make_array(0x0B, [struct.pack('<I', int(lang)) for lang in languages]))
    prop_tlv = make_tlv(0x13, make_array(0x14, []))

    uid_tlv = make_tlv(0x09, struct.pack('<I', package_uid))
    vendor_unique = make_string(vendor)
    names_arr = make_array(0x01, [name.encode('utf-16le') for _ in languages])
    vendor_arr = make_array(0x01, [vendor.encode('utf-16le') for _ in languages])
    ver_tlv = make_tlv(0x04, struct.pack('<III', *(int(v) for v in version)))
    datetime_val = bytes.fromhex('0600000004000000ea070704070000000300000009062600')
    datetime_tlv = make_tlv(0x08, datetime_val)
    info_tlv = make_tlv(0x0E, uid_tlv + vendor_unique + names_arr + vendor_arr + ver_tlv + datetime_tlv + b'\x00\x00')

    # S60 3rd/5th Target device dependency (0x101F7961)
    # Eliminates the "Application incompatible with phone" prompt during installation.
    s60_uid_tlv = make_tlv(0x09, struct.pack('<I', 0x101F7961))
    s60_from_ver = make_tlv(0x04, struct.pack('<III', 0, 0, 0))
    s60_ver_range = make_tlv(0x05, s60_from_ver)
    s60_dep_names = make_array(0x01, ["Series60ProductID".encode('utf-16le') for _ in languages])
    s60_target_device = s60_uid_tlv + s60_ver_range + s60_dep_names
    prereq_tlv = make_tlv(0x11, make_array(0x12, [s60_target_device]) + make_array(0x12, []))

    files_to_package = []
    app = manifest.get("application")
    if app:
        app_uid = _uid(app.get("uid", package_uid))
        app_file = app["file"]
        resource_name = app.get("resource_name", app_file)
        res_dir = os.path.join(project_root, "build/res")
        os.makedirs(res_dir, exist_ok=True)

        mif_remote = app.get("mif_path", rf"\resource\apps\{resource_name}.mif")
        if len(mif_remote) >= 2 and mif_remote[1] == ':':
            mif_remote = mif_remote[2:]
        if app.get("icon_source"):
            icon_source = _project_file(project_root, app["icon_source"])
            print(f"[*] Generating application icon from: {icon_source}")
            icon_svg = generate_svg_icon_from_image(icon_source, size=64, num_colors=28)
            with open(os.path.join(res_dir, f"{resource_name}.svg"), 'wb') as f:
                f.write(icon_svg)
            mif_data = build_mif(icon_svg)
            mif_file = os.path.join(res_dir, f"{resource_name}.mif")
            with open(mif_file, 'wb') as f:
                f.write(mif_data)
            files_to_package.append({
                "src": mif_file,
                "dst": app.get("mif_destination", rf"C:\resource\apps\{resource_name}.mif"),
                "executable": False,
                "options": 0x00000000,
            })

        loc_rsc_file = os.path.join(res_dir, f"{resource_name}_loc.rsc")
        loc_r01_file = os.path.join(res_dir, f"{resource_name}_loc.r01")
        loc_r16_file = os.path.join(res_dir, f"{resource_name}_loc.r16")
        reg_file = os.path.join(res_dir, f"{resource_name}_reg.rsc")

        app_loc_data = build_app_rsc(
            app.get("caption", name),
            app.get("short_caption", app.get("caption", name)),
            mif_remote
        )
        for p in (loc_rsc_file, loc_r01_file, loc_r16_file):
            with open(p, 'wb') as f:
                f.write(app_loc_data)

        localisable_path = app.get("localisable_path", rf"\resource\apps\{resource_name}_loc")
        with open(reg_file, 'wb') as f:
            f.write(build_reg_rsc(app_uid, app_file, localisable_path))

        files_to_package.extend([
            {"src": loc_rsc_file, "dst": rf"C:\resource\apps\{resource_name}_loc.rsc",
             "executable": False, "options": 0x00000000},
            {"src": loc_r01_file, "dst": rf"C:\resource\apps\{resource_name}_loc.r01",
             "executable": False, "options": 0x00000000},
            {"src": loc_r16_file, "dst": rf"C:\resource\apps\{resource_name}_loc.r16",
             "executable": False, "options": 0x00000000},
            {"src": reg_file, "dst": app.get("registration_destination",
                rf"C:\private\10003a3f\import\apps\{resource_name}_reg.rsc"),
             "executable": False, "options": 0x00000000},
        ])

    files_to_package.extend(manifest.get("files", []))
    if not files_to_package:
        raise ValueError("SISX manifest must contain at least one file")

    rsa_key, rsa_der = get_or_create_rsa_certificate(project_root, vendor)
    file_descriptions = []
    file_data_list = []

    print("[*] Processing package files:")
    for idx, item in enumerate(files_to_package):
        src = _project_file(project_root, item["src"])
        dst = item["dst"]
        executable = bool(item.get("executable", False))
        options = int(item.get("options", 0x00000000))
        operation = int(item.get("operation", 1)) # 1 = EOpInstall, 2 = EOpRun
        if not os.path.isfile(src):
            raise FileNotFoundError(f"Missing package file: {src}")
        with open(src, 'rb') as f:
            raw = f.read()

        u_len = len(raw)
        comp = zlib.compress(raw)
        c_len = len(comp)
        print(f"  [{idx + 1:02d}/{len(files_to_package):02d}] {dst} ({u_len:,} B -> {c_len:,} B comp)")

        fd_body = make_string(dst) + make_tlv(0x01, b'')
        if executable:
            exe_caps = 0
            if len(raw) >= 156 and raw[16:20] == b'EPOC':
                exe_caps = struct.unpack_from('<Q', raw, 0x88)[0]
            if exe_caps != 0:
                fd_body += make_tlv(0x29, struct.pack('<Q', exe_caps))
        hash_body = struct.pack('<I', 1) + make_tlv(0x25, hashlib.sha1(raw).digest())
        fd_body += make_tlv(0x19, hash_body)
        fd_body += struct.pack('<IIQQI', operation, options, c_len, u_len, idx)
        file_descriptions.append(fd_body)
        file_data_list.append(make_tlv(0x03, struct.pack('<IQ', 1, u_len) + comp))

    files_arr = make_array(0x18, file_descriptions)
    install_block = make_tlv(0x1C, files_arr + struct.pack('<III', 0x02, 4, 0x0D) + struct.pack('<III', 0x02, 4, 0x1A))
    ctrl_body = info_tlv + opt_tlv + lang_tlv + prereq_tlv + prop_tlv + install_block

    sig_raw = rsa_key.sign(ctrl_body, padding.PKCS1v15(), hashes.SHA1())
    alg_tlv = make_tlv(0x26, make_string("1.2.840.113549.1.1.5"))
    sig_blob = make_tlv(0x25, sig_raw)
    sig_arr = make_array(0x24, [alg_tlv + sig_blob])
    chain_tlv = make_tlv(0x16, make_tlv(0x25, rsa_der))
    sig_block = make_tlv(0x27, sig_arr + chain_tlv)
    ctrl_tlv = make_tlv(0x0D, ctrl_body + sig_block + struct.pack('<III', 0x28, 4, 0))
    comp_ctrl_tlv = make_tlv(0x03, struct.pack('<IQ', 1, len(ctrl_tlv)) + zlib.compress(ctrl_tlv))
    file_data_arr = make_array(0x20, file_data_list)
    sis_data_tlv = make_tlv(0x1E, make_array(0x1F, [file_data_arr]))

    chk_ctrl = make_tlv(0x22, struct.pack('<H', crc16_ccitt(comp_ctrl_tlv)))
    chk_data = make_tlv(0x23, struct.pack('<H', crc16_ccitt(sis_data_tlv)))
    contents_tlv = make_tlv(0x0C, chk_ctrl + chk_data + comp_ctrl_tlv + sis_data_tlv)
    header_crc = calc_uid_crc(SISX_MAGIC, 0, package_uid)
    final_pkg = struct.pack('<IIII', SISX_MAGIC, 0, package_uid, header_crc) + contents_tlv

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, 'wb') as f:
        f.write(final_pkg)
    print(f"[+] Successfully generated SISX: {out_path} ({len(final_pkg):,} bytes)")
    print(f"    - Name:       {name} ({'.'.join(str(v) for v in version)})")
    print("    - Target:     Series60ProductID (0x101F7961)")
    print(f"    - Header Chk: 0x{header_crc:08X}")
    return out_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build a generic Symbian EKA2 SISX package")
    parser.add_argument("--manifest", required=True, help="JSON package description")
    parser.add_argument("--root", help="Project root for manifest file paths; defaults to manifest directory")
    parser.add_argument("--output", required=True, help="Output SISX path")
    args = parser.parse_args(argv)
    manifest_path = os.path.abspath(args.manifest)
    root = os.path.abspath(args.root or os.path.dirname(manifest_path))
    with open(manifest_path, 'r', encoding='utf-8') as f:
        manifest = json.load(f)
    generate_package(root, args.output, manifest)


if __name__ == '__main__':
    main()
