#!/usr/bin/env python3
"""
tools/symbian/e32.py — ELF/Binary to Symbian E32Image Converter
Builds genuine Symbian OS v9 (EKA2) executables (.exe) and LDD drivers (.ldd).

Target ISA and project-specific UIDs/capabilities are supplied by the caller.
SPDX-License-Identifier: GPL-2.0-only
"""

import sys
import os
import json
import struct
import zlib
import argparse

CRC16_TABLE = [
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef,
    0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
    0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de,
    0x2462, 0x3443, 0x0420, 0x1401, 0x64e6, 0x74c7, 0x44a4, 0x5485,
    0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
    0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4,
    0xb75b, 0xa77a, 0x9719, 0x8738, 0xf7df, 0xe7fe, 0xd79d, 0xc7bc,
    0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
    0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b,
    0x5af5, 0x4ad4, 0x7ab7, 0x6a96, 0x1a71, 0x0a50, 0x3a33, 0x2a12,
    0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
    0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41,
    0xedae, 0xfd8f, 0xcdec, 0xddcd, 0xad2a, 0xbd0b, 0x8d68, 0x9d49,
    0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
    0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78,
    0x9188, 0x81a9, 0xb1ca, 0xa1eb, 0xd10c, 0xc12d, 0xf14e, 0xe16f,
    0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
    0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e,
    0x02b1, 0x1290, 0x22f3, 0x32d2, 0x4235, 0x5214, 0x6277, 0x7256,
    0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
    0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405,
    0xa7db, 0xb7fa, 0x8799, 0x97b8, 0xe75f, 0xf77e, 0xc71d, 0xd73c,
    0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
    0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab,
    0x5844, 0x4865, 0x7806, 0x6827, 0x18c0, 0x08e1, 0x3882, 0x28a3,
    0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
    0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92,
    0xfd2e, 0xed0f, 0xdd6c, 0xcd4d, 0xbdaa, 0xad8b, 0x9de8, 0x8dc9,
    0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
    0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8,
    0x6e17, 0x7e36, 0x4e55, 0x5e74, 0x2e93, 0x3eb2, 0x0ed1, 0x1ef0
]

CRC32_TABLE = [
    0x00000000, 0x77073096, 0xee0e612c, 0x990951ba,
    0x076dc419, 0x706af48f, 0xe963a535, 0x9e6495a3,
    0x0edb8832, 0x79dcb8a4, 0xe0d5e91e, 0x97d2d988,
    0x09b64c2b, 0x7eb17cbd, 0xe7b82d07, 0x90bf1d91,
    0x1db71064, 0x6ab020f2, 0xf3b97148, 0x84be41de,
    0x1adad47d, 0x6ddde4eb, 0xf4d4b551, 0x83d385c7,
    0x136c9856, 0x646ba8c0, 0xfd62f97a, 0x8a65c9ec,
    0x14015c4f, 0x63066cd9, 0xfa0f3d63, 0x8d080df5,
    0x3b6e20c8, 0x4c69105e, 0xd56041e4, 0xa2677172,
    0x3c03e4d1, 0x4b04d447, 0xd20d85fd, 0xa50ab56b,
    0x35b5a8fa, 0x42b2986c, 0xdbbbc9d6, 0xacbcf940,
    0x32d86ce3, 0x45df5c75, 0xdcd60dcf, 0xabd13d59,
    0x26d930ac, 0x51de003a, 0xc8d75180, 0xbfd06116,
    0x21b4f4b5, 0x56b3c423, 0xcfba9599, 0xb8bda50f,
    0x2802b89e, 0x5f058808, 0xc60cd9b2, 0xb10be924,
    0x2f6f7c87, 0x58684c11, 0xc1611dab, 0xb6662d3d,
    0x76dc4190, 0x01db7106, 0x98d220bc, 0xefd5102a,
    0x71b18589, 0x06b6b51f, 0x9fbfe4a5, 0xe8b8d433,
    0x7807c9a2, 0x0f00f934, 0x9609a88e, 0xe10e9818,
    0x7f6a0dbb, 0x086d3d2d, 0x91646c97, 0xe6635c01,
    0x6b6b51f4, 0x1c6c6162, 0x856530d8, 0xf262004e,
    0x6c0695ed, 0x1b01a57b, 0x8208f4c1, 0xf50fc457,
    0x65b0d9c6, 0x12b7e950, 0x8bbeb8ea, 0xfcb9887c,
    0x62dd1ddf, 0x15da2d49, 0x8cd37cf3, 0xfbd44c65,
    0x4db26158, 0x3ab551ce, 0xa3bc0074, 0xd4bb30e2,
    0x4adfa541, 0x3dd895d7, 0xa4d1c46d, 0xd3d6f4fb,
    0x4369e96a, 0x346ed9fc, 0xad678846, 0xda60b8d0,
    0x44042d73, 0x33031de5, 0xaa0a4c5f, 0xdd0d7cc9,
    0x5005713c, 0x270241aa, 0xbe0b1010, 0xc90c2086,
    0x5768b525, 0x206f85b3, 0xb966d409, 0xce61e49f,
    0x5edef90e, 0x29d9c998, 0xb0d09822, 0xc7d7a8b4,
    0x59b33d17, 0x2eb40d81, 0xb7bd5c3b, 0xc0ba6cad,
    0xedb88320, 0x9abfb3b6, 0x03b6e20c, 0x74b1d29a,
    0xead54739, 0x9dd277af, 0x04db2615, 0x73dc1683,
    0xe3630b12, 0x94643b84, 0x0d6d6a3e, 0x7a6a5aa8,
    0xe40ecf0b, 0x9309ff9d, 0x0a00ae27, 0x7d079eb1,
    0xf00f9344, 0x8708a3d2, 0x1e01f268, 0x6906c2fe,
    0xf762575d, 0x806567cb, 0x196c3671, 0x6e6b06e7,
    0xfed41b76, 0x89d32be0, 0x10da7a5a, 0x67dd4acc,
    0xf9b9df6f, 0x8ebeeff9, 0x17b7be43, 0x60b08ed5,
    0xd6d6a3e8, 0xa1d1937e, 0x38d8c2c4, 0x4fdff252,
    0xd1bb67f1, 0xa6bc5767, 0x3fb506dd, 0x48b2364b,
    0xd80d2bda, 0xaf0a1b4c, 0x36034af6, 0x41047a60,
    0xdf60efc3, 0xa867df55, 0x316e8eef, 0x4669be79,
    0xcb61b38c, 0xbc66831a, 0x256fd2a0, 0x5268e236,
    0xcc0c7795, 0xbb0b4703, 0x220216b9, 0x5505262f,
    0xc5ba3bbe, 0xb2bd0b28, 0x2bb45a92, 0x5cb36a04,
    0xc2d7ffa7, 0xb5d0cf31, 0x2cd99e8b, 0x5bdeae1d,
    0x9b64c2b0, 0xec63f226, 0x756aa39c, 0x026d930a,
    0x9c0906a9, 0xeb0e363f, 0x72076785, 0x05005713,
    0x95bf4a82, 0xe2b87a14, 0x7bb12bae, 0x0cb61b38,
    0x92d28e9b, 0xe5d5be0d, 0x7cdcefb7, 0x0bdbdf21,
    0x86d3d2d4, 0xf1d4e242, 0x68ddb3f8, 0x1fda836e,
    0x81be16cd, 0xf6b9265b, 0x6fb077e1, 0x18b74777,
    0x88085ae6, 0xff0f6a70, 0x66063bca, 0x11010b5c,
    0x8f659eff, 0xf862ae69, 0x616bffd3, 0x166ccf45,
    0xa00ae278, 0xd70dd2ee, 0x4e048354, 0x3903b3c2,
    0xa7672661, 0xd06016f7, 0x4969474d, 0x3e6e77db,
    0xaed16a4a, 0xd9d65adc, 0x40df0b66, 0x37d83bf0,
    0xa9bcae53, 0xdebb9ec5, 0x47b2cf7f, 0x30b5ffe9,
    0xbdbdf21c, 0xcabac28a, 0x53b39330, 0x24b4a3a6,
    0xbad03605, 0xcdd70693, 0x54de5729, 0x23d967bf,
    0xb3667a2e, 0xc4614ab8, 0x5d681b02, 0x2a6f2b94,
    0xb40bbe37, 0xc30c8ea1, 0x5a05df1b, 0x2d02ef8d,
]

DEFAULT_EUSER_DLL = "euser{000a0000}[100039e5].dll"

SYMBIAN_IMPORT_ORDINALS = {
    # Default fallbacks
    "_ZN8UserHeap15SetupThreadHeapEiR24SStdEpocThreadCreateInfo": 1360,
    "_ZN4User11InitProcessEv": 585,
    "_ZN4User4ExitEi": 641,
    "_ZN4User17LoadLogicalDeviceERK7TDesC16": 624,
    "_ZN4User17FreeLogicalDeviceERK7TDesC16": 623,
    "_ZN4User9InfoPrintERK7TDesC16": 668,
    "_ZN4User5AfterE27TTimeIntervalMicroSeconds32": 645,
    "_ZN4User11CommandLineER6TDes16": 583,
    "_ZN4User17CommandLineLengthEv": 622,
    "_ZN4User12LeaveIfErrorEi": 593,
    "_ZN4User5PanicERK7TDesC16i": 650,
    "_ZN8RProcess6CreateERK7TDesC16S2_10TOwnerType": 1324,
    "_ZN8RProcess6ResumeEv": 1326,
    "_ZN11RHandleBase5CloseEv": 120,
    "_ZN6RDebug6PrintfEPKcz": 915,
    "_ZN6RDebug8RawPrintERK7TDesC16": 916,
}

SYMBOL_TO_DLL_MAP = {}
for sym, ord_val in SYMBIAN_IMPORT_ORDINALS.items():
    SYMBOL_TO_DLL_MAP[sym] = (DEFAULT_EUSER_DLL, ord_val)

def load_abi_database(prefer_kernel=False):
    global SYMBOL_TO_DLL_MAP, SYMBIAN_IMPORT_ORDINALS
    abi_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "symbian_abi.json")
    if os.path.exists(abi_path):
        try:
            with open(abi_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if prefer_kernel:
                dll_prio = {"ekern": 0, "euser": 1, "efsrv": 2, "iscapi": 3}
            else:
                dll_prio = {"euser": 0, "efsrv": 1, "iscapi": 2, "ekern": 3}
            def get_prio(name):
                for k, v in dll_prio.items():
                    if name.startswith(k):
                        return v
                return 99

            sorted_dlls = sorted(data.keys(), key=get_prio, reverse=True)
            for dll_name in sorted_dlls:
                symbols = data[dll_name]
                for sym, ord_num in symbols.items():
                    SYMBOL_TO_DLL_MAP[sym] = (dll_name, ord_num)
                    if dll_name.startswith("euser"):
                        SYMBIAN_IMPORT_ORDINALS[sym] = ord_num
            print(f"[*] Loaded Symbian ABI database: {len(SYMBOL_TO_DLL_MAP)} symbols across {len(data)} libraries")
        except Exception as e:
            print(f"[!] Warning: Failed to load ABI database '{abi_path}': {e}", file=sys.stderr)

load_abi_database()

def parse_capabilities(val) -> int:
    if isinstance(val, int):
        return val
    val = str(val).strip()
    if val.lower() == "all":
        return 0x000FFFFF
    if val.lower() in ("all-tcb", "trk", "dev", "all_files"):
        # Symbian development capabilities: all capabilities except TCB (0x01) and DRM (0x40).
        # This matches MetroTRK (0x000FFFBE) and allows TRK supervisor and self-signed execution.
        return 0x000FFFBE
    if val.lower() == "none":
        return 0
    try:
        return int(val, 0)
    except ValueError:
        pass
    caps = 0
    CAPS_MAP = {
        "tcb": 1 << 0, "commdd": 1 << 1, "powermgmt": 1 << 2,
        "multimediadd": 1 << 3, "readdevicedata": 1 << 4, "writedevicedata": 1 << 5,
        "drm": 1 << 6, "trustedui": 1 << 7, "protserv": 1 << 8,
        "diskadmin": 1 << 9, "networkcontrol": 1 << 10, "allfiles": 1 << 11,
        "swevent": 1 << 12, "networkservices": 1 << 13, "localservices": 1 << 14,
        "readuserdata": 1 << 15, "writeuserdata": 1 << 16, "location": 1 << 17,
        "surroundingsdd": 1 << 18, "userenvironment": 1 << 19,
    }
    for item in val.replace(",", " ").split():
        item = item.strip().lower()
        if item in CAPS_MAP:
            caps |= CAPS_MAP[item]
        elif item == "all":
            caps |= 0x000FFFFF
    return caps

def symbian_crc16(data: bytes, crc: int = 0) -> int:
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ CRC16_TABLE[((crc >> 8) ^ b) & 0xFF]
    return crc

def compute_uid_checksum(uid1: int, uid2: int, uid3: int) -> int:
    raw = struct.pack("<III", uid1, uid2, uid3)
    even = bytes(raw[0::2])
    odd  = bytes(raw[1::2])
    crc_even = symbian_crc16(even)
    crc_odd  = symbian_crc16(odd)
    return (crc_odd << 16) | crc_even

def compute_header_crc32(header_data: bytes) -> int:
    initial_crc = struct.pack("<I", 0xc90fdaa2)
    hdr_for_crc = header_data[:20] + initial_crc + header_data[24:156]
    crc = 0
    for b in hdr_for_crc:
        crc = (crc >> 8) ^ CRC32_TABLE[(crc ^ b) & 0xFF]
    return crc & 0xFFFFFFFF

def build_e32_image(code_bytes: bytes,
                    data_bytes: bytes = b"",
                    import_bytes: bytes = b"",
                    code_reloc_offsets: list = None,
                    dll_ref_count: int = 0,
                    uid1: int = 0x1000007a,     # KExecutableImageUid
                    uid2: int = 0x100039ce,     # KAppUid
                    uid3: int = 0xE0000BB5,     # Generic development UID
                    secure_id: int = 0xE0000BB5,
                    vendor_id: int = 0x00000000,
                    capabilities: int = 0x00002000, # NetworkServices (User capability)
                    entry_point_offset: int = 0,
                    heap_min: int = 0x1000,     # 4 KB
                    export_point_offset: int = 0,
                    heap_max: int = 0x1000000,  # 16 MB
                    stack_size: int = 0x8000,   # 32 KB
                    is_dll: bool = False) -> bytes:
    """Constructs a standard Symbian OS v9 EKA2 uncompressed E32Image binary."""

    header_size = 156   # sizeof(E32ImageHeaderV)
    code_size = len(code_bytes)
    data_size = len(data_bytes)
    code_offset = header_size

    uid_chk = compute_uid_checksum(uid1, uid2, uid3)

    # Flags:
    # Bit 0: DLL flag (1 = DLL/LDD, 0 = EXE)
    # Bit 1: KImageNoCallEntryPoint (0x02) — always set for EKA2 images
    # Bit 3: ABI = EABI (0x08)
    # Bit 5: Ept = EKA2 (0x20)
    # Bit 24-27: HdrFmt = V (0x02000000)
    # Bit 28: ELF import format (0x10000000)
    flags = 0x0200002A
    if len(import_bytes) > 0:
        flags |= 0x10000000 # KImageImpFmt_ELF

    relocs = list(code_reloc_offsets or [])

    export_table = b""
    export_dir_offset = 0
    export_dir_count = 0
    code_reloc_offset = 0
    code_reloc_bytes = b""

    if is_dll:
        flags |= 0x01   # KImageDll
        export_dir_count = 1
        # Pad code_bytes to 4-byte boundary
        if len(code_bytes) % 4 != 0:
            pad = b"\x00" * (4 - (len(code_bytes) % 4))
            code_bytes += pad
            code_size = len(code_bytes)
        # Symbian export table: [header (num exports), ordinal_1_address]
        export_table = struct.pack("<II", export_dir_count, export_point_offset or entry_point_offset)
        export_dir_offset = code_offset + len(code_bytes) + 4
        code_bytes = code_bytes + export_table
        code_size = len(code_bytes)

        # Build E32 reloc section for Ordinal 1 export address table entry
        ord1_reloc_code_offset = export_dir_offset - code_offset
        relocs.append(ord1_reloc_code_offset)

    data_offset = (code_offset + code_size) if data_size > 0 else 0
    import_offset = (code_offset + code_size + data_size) if len(import_bytes) > 0 else 0

    if relocs:
        unique_relocs = sorted(set(relocs))
        page_blocks = {}
        for off in unique_relocs:
            page = off & 0xFFFFF000
            page_blocks.setdefault(page, []).append(off & 0x0FFF)

        block_bytes = bytearray()
        total_relocs = 0
        for page in sorted(page_blocks.keys()):
            page_entries = sorted(page_blocks[page])
            num_entries = len(page_entries)
            total_relocs += num_entries
            block_size = 8 + 2 * num_entries
            pad = False
            if block_size % 4 != 0:
                block_size += 2
                pad = True
            block_bytes.extend(struct.pack("<II", page, block_size))
            for entry_off in page_entries:
                entry_val = entry_off | 0x3000  # KInferredRelocType
                block_bytes.extend(struct.pack("<H", entry_val))
            if pad:
                block_bytes.extend(struct.pack("<H", 0))

        code_reloc_bytes = struct.pack("<II", len(block_bytes), total_relocs) + bytes(block_bytes)
        imp_len = len(import_bytes)
        if imp_len % 4 != 0:
            import_bytes += b"\x00" * (4 - (imp_len % 4))
        code_reloc_offset = code_offset + code_size + data_size + len(import_bytes)

    header_fmt = (
        "<"
        "I"     # 0x00: iUid1
        "I"     # 0x04: iUid2
        "I"     # 0x08: iUid3
        "I"     # 0x0C: iUidChecksum
        "4s"    # 0x10: iSignature ('EPOC')
        "I"     # 0x14: iHeaderCrc (placeholder)
        "I"     # 0x18: iModuleVersion (0x000A0000 = 10.0 for Symbian 9.x)
        "I"     # 0x1C: iCompressionType (0 = Uncompressed)
        "I"     # 0x20: iToolsVersion (0x01000000)
        "I"     # 0x24: iTimeLo
        "I"     # 0x28: iTimeHi
        "I"     # 0x2C: iFlags
        "i"     # 0x30: iCodeSize
        "i"     # 0x34: iDataSize
        "i"     # 0x38: iHeapSizeMin
        "i"     # 0x3C: iHeapSizeMax
        "i"     # 0x40: iStackSize
        "i"     # 0x44: iBssSize
        "I"     # 0x48: iEntryPoint
        "I"     # 0x4C: iCodeBase
        "I"     # 0x50: iDataBase
        "i"     # 0x54: iDllRefTableCount
        "I"     # 0x58: iExportDirOffset
        "i"     # 0x5C: iExportDirCount
        "i"     # 0x60: iTextSize
        "I"     # 0x64: iCodeOffset
        "I"     # 0x68: iDataOffset
        "I"     # 0x6C: iImportOffset
        "I"     # 0x70: iCodeRelocOffset (0 = no relocs)
        "I"     # 0x74: iDataRelocOffset
        "H"     # 0x78: iProcessPriority (0x0250 = EPriorityForeground)
        "H"     # 0x7A: iCpuIdentifier (0x2000 = ARM)
        # --- E32ImageHeaderComp (J) ---
        "I"     # 0x7C: iUncompressedSize (0 for uncompressed)
        # --- E32ImageHeaderV extensions ---
        "I"     # 0x80: iSecureId
        "I"     # 0x84: iVendorId
        "Q"     # 0x88: iCaps (64-bit capability set)
        "I"     # 0x90: iExceptionDescriptor (0)
        "I"     # 0x94: iSpare2 (0)
        "H"     # 0x98: iExportDescSize (0)
        "B"     # 0x9A: iExportDescType (0 = KImageHdr_ExpD_NoHoles)
        "B"     # 0x9B: iExportDesc[0] (0)
    )

    header_raw = struct.pack(
        header_fmt,
        uid1,
        uid2,
        uid3,
        uid_chk,
        b"EPOC",
        0,                      # iHeaderCrc placeholder
        0x000A0000,             # iModuleVersion 10.0 (Symbian 9.x)
        0,                      # iCompressionType = 0 (Uncompressed)
        0x01000000,             # iToolsVersion
        0,                      # iTimeLo
        0,                      # iTimeHi
        flags,
        code_size,
        data_size,
        heap_min,
        heap_max,
        stack_size,
        0,                      # iBssSize
        entry_point_offset,
        0x8000, # iCodeBase (both EXE and LDD link at 0x8000)
        0x400000 if not is_dll else 0, # iDataBase
        dll_ref_count,          # iDllRefTableCount
        export_dir_offset,      # iExportDirOffset
        export_dir_count,       # iExportDirCount
        code_size,              # iTextSize
        code_offset,            # iCodeOffset
        data_offset,            # iDataOffset
        import_offset,          # iImportOffset
        code_reloc_offset,      # iCodeRelocOffset
        0,                      # iDataRelocOffset
        350,                    # iProcessPriority (EPriorityForeground)
        0x2001,                 # iCpuIdentifier (ARMv6)
        0,                      # 0x7C: iUncompressedSize (0 for uncompressed)
        secure_id,              # 0x80
        vendor_id,              # 0x84
        capabilities,           # 0x88
        0,                      # 0x90: iExceptionDescriptor
        0,                      # 0x94: iSpare2
        0,                      # 0x98: iExportDescSize
        0,                      # 0x9A: iExportDescType
        0                       # 0x9B: iExportDesc[0]
    )

    # Compute CRC-32 over header using Symbian CRC-32
    header_crc = compute_header_crc32(header_raw)
    header_final = header_raw[:20] + struct.pack("<I", header_crc) + header_raw[24:]

    return header_final + code_bytes + data_bytes + import_bytes + code_reloc_bytes


def main():
    parser = argparse.ArgumentParser(description="Standalone ELF/Binary to Symbian E32Image Converter")
    parser.add_argument("input", help="Input binary or ELF file")
    parser.add_argument("output", help="Output .exe or .ldd file")
    parser.add_argument("--uid1", type=lambda x: int(x, 0), default=0x1000007a, help="UID1")
    parser.add_argument("--uid2", type=lambda x: int(x, 0), default=0x100039ce, help="UID2")
    parser.add_argument("--uid3", type=lambda x: int(x, 0), default=0xE0000BB5, help="UID3 / SID")
    parser.add_argument("--entry", type=lambda x: int(x, 0), default=0, help="Entry point offset")
    parser.add_argument("--ldd", action="store_true", help="Build as Logical Device Driver (.ldd)")
    parser.add_argument("--caps", type=parse_capabilities, default=0x00002000, help="Capabilities bitmask or keyword: All, All-TCB, None, etc. (default: 0x00002000)")

    args = parser.parse_args()

    if args.ldd:
        load_abi_database(prefer_kernel=True)

    with open(args.input, "rb") as f:
        input_data = f.read()

    code_data = input_data
    entry_point = args.entry
    import_bytes = b""
    dll_ref_count = 0

    if input_data[:4] == b"\x7fELF":
        # Parse ELF segments
        e_entry = struct.unpack_from("<I", input_data, 24)[0]
        e_phoff = struct.unpack_from("<I", input_data, 28)[0]
        e_phnum = struct.unpack_from("<H", input_data, 44)[0]
        e_phentsize = struct.unpack_from("<H", input_data, 42)[0]

        extracted_code = bytearray()
        first_load_vaddr = None

        for i in range(e_phnum):
            ph_offset = e_phoff + i * e_phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<8I", input_data, ph_offset)
            if p_type == 1: # PT_LOAD
                if first_load_vaddr is None:
                    first_load_vaddr = p_vaddr
                end_vaddr = p_vaddr + p_filesz
                if len(extracted_code) < end_vaddr:
                    extracted_code.extend(b"\x00" * (end_vaddr - len(extracted_code)))
                extracted_code[p_vaddr : end_vaddr] = input_data[p_offset : p_offset + p_filesz]

        if first_load_vaddr is not None:
            entry_point = e_entry - first_load_vaddr
            code_data = extracted_code[first_load_vaddr:]  # drop the 0x8000 link-base gap

        # Check for dynamic relocations (imports)
        e_shoff = struct.unpack_from("<I", input_data, 32)[0]
        e_shentsize = struct.unpack_from("<H", input_data, 46)[0]
        e_shnum = struct.unpack_from("<H", input_data, 48)[0]
        e_shstrndx = struct.unpack_from("<H", input_data, 50)[0]

        shstr_offset = e_shoff + e_shstrndx * e_shentsize
        shstr_off, shstr_sz = struct.unpack_from("<II", input_data, shstr_offset + 16)
        shstrtab = input_data[shstr_off : shstr_off + shstr_sz]

        rel_plt_data = None
        rel_dyn_data = None
        dynsym_data = None
        dynstr_data = None

        for i in range(e_shnum):
            sh = input_data[e_shoff + i*e_shentsize : e_shoff + (i+1)*e_shentsize]
            sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<6I", sh, 0)
            sname = shstrtab[sh_name_idx : shstrtab.find(b"\x00", sh_name_idx)].decode("ascii", errors="ignore")
            if sname == ".rel.plt":
                rel_plt_data = input_data[sh_offset : sh_offset + sh_size]
            elif sname == ".rel.dyn":
                rel_dyn_data = input_data[sh_offset : sh_offset + sh_size]
            elif sname == ".dynsym":
                dynsym_data = input_data[sh_offset : sh_offset + sh_size]
            elif sname == ".dynstr":
                dynstr_data = input_data[sh_offset : sh_offset + sh_size]

        code_reloc_offsets = []

        if rel_dyn_data:
            num_dyn_rels = len(rel_dyn_data) // 8
            for i in range(num_dyn_rels):
                r_offset, r_info = struct.unpack_from("<II", rel_dyn_data, i*8)
                r_type = r_info & 0xFF
                if r_type in (2, 21, 23): # R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_RELATIVE
                    reloc_offset = r_offset - (first_load_vaddr or 0)
                    code_reloc_offsets.append(reloc_offset)
                    print(f"[*] Found code relocation: type {r_type} @ offset 0x{reloc_offset:X}")

        if rel_plt_data and dynsym_data and dynstr_data:
            if entry_point == 0:
                num_syms = len(dynsym_data) // 16
                candidate_entry = None
                for target_sym in ("_E32Startup", "E32Main", "CreateLogicalDevice", "main"):
                    for sidx in range(num_syms):
                        st_name, st_value = struct.unpack_from("<II", dynsym_data, sidx * 16)[:2]
                        sname = dynstr_data[st_name : dynstr_data.find(b"\x00", st_name)].decode("ascii", errors="ignore")
                        if sname == target_sym:
                            candidate_entry = (sname, st_value - (first_load_vaddr or 0))
                            break
                    if candidate_entry:
                        break
                if candidate_entry:
                    entry_point = candidate_entry[1]
                    print(f"[*] Found entry point '{candidate_entry[0]}' at offset 0x{entry_point:X}")

            export_point = 0
            if args.ldd:
                num_syms = len(dynsym_data) // 16
                for sidx in range(num_syms):
                    st_name, st_value = struct.unpack_from("<II", dynsym_data, sidx * 16)[:2]
                    sname = dynstr_data[st_name : dynstr_data.find(b"\x00", st_name)].decode("ascii", errors="ignore")
                    if sname == "_Z19CreateLogicalDevicev" or sname == "CreateLogicalDevice":
                        export_point = st_value - (first_load_vaddr or 0)
                        print(f"[*] Found LDD export '{sname}' at offset 0x{export_point:X}")
                        break

            num_rels = len(rel_plt_data) // 8
            # dll_name -> list of (iat_slot, ordinal, sym_name)
            dll_imports = {}

            for i in range(num_rels):
                r_offset, r_info = struct.unpack_from("<II", rel_plt_data, i*8)
                r_type = r_info & 0xFF
                r_sym = r_info >> 8
                if r_type == 22: # R_ARM_JUMP_SLOT
                    st_name = struct.unpack_from("<I", dynsym_data, r_sym * 16)[0]
                    sym_name = dynstr_data[st_name : dynstr_data.find(b"\x00", st_name)].decode("ascii", errors="ignore")
                    # Remove version suffix e.g. @@...
                    base_name = sym_name.split("@@")[0].split("@")[0]

                    target = SYMBOL_TO_DLL_MAP.get(base_name) or SYMBOL_TO_DLL_MAP.get(sym_name)
                    if target is None:
                        ord_val = SYMBIAN_IMPORT_ORDINALS.get(base_name) or SYMBIAN_IMPORT_ORDINALS.get(sym_name)
                        if ord_val is not None:
                            target = (DEFAULT_EUSER_DLL, ord_val)
                    if target is None:
                        raise ValueError(f"No built-in EKA2 import ordinal for symbol '{base_name}'")

                    dll_name, ordinal = target

                    # Patch IAT slot in code
                    iat_slot = r_offset - (first_load_vaddr or 0)
                    struct.pack_into("<I", code_data, iat_slot, ordinal)

                    if dll_name not in dll_imports:
                        dll_imports[dll_name] = []
                    dll_imports[dll_name].append((iat_slot, ordinal, base_name))
                    print(f"[*] Resolved import: {base_name} -> {dll_name} Ordinal {ordinal} @ IAT 0x{iat_slot:X}")

            if dll_imports:
                dll_ref_count = len(dll_imports)
                import_header_size = 4  # total_import_size (uint32)
                # Each DLL import block header is 8 bytes (iDllRefOffset, iNumberOfImports) + 4 bytes per slot
                dll_blocks_size = sum(8 + 4 * len(slots) for slots in dll_imports.values())

                current_name_offset = import_header_size + dll_blocks_size
                name_offsets = {}
                padded_names = {}

                for dll_name in dll_imports.keys():
                    raw_name = dll_name.encode("ascii") + b"\x00"
                    if len(raw_name) % 4 != 0:
                        raw_name += b"\x00" * (4 - (len(raw_name) % 4))
                    padded_names[dll_name] = raw_name
                    name_offsets[dll_name] = current_name_offset
                    current_name_offset += len(raw_name)

                total_import_size = current_name_offset

                imp_sec = bytearray()
                imp_sec.extend(struct.pack("<I", total_import_size))
                for dll_name, slots in dll_imports.items():
                    imp_sec.extend(struct.pack("<II", name_offsets[dll_name], len(slots)))
                    for slot, ord_num, _ in slots:
                        imp_sec.extend(struct.pack("<I", slot))
                for dll_name in dll_imports.keys():
                    imp_sec.extend(padded_names[dll_name])

                import_bytes = bytes(imp_sec)
                print(f"[*] Generated Symbian E32 Import Section: {len(import_bytes)} bytes across {dll_ref_count} DLL(s)")

    if args.ldd:
        uid1 = 0x10000079   # KDynamicLibraryUidValue (REQUIRED by Symbian for all DLLs and LDDs)
        uid2 = 0x100000AF   # KLogicalDeviceUidValue (LDD subtype)
    else:
        uid1 = args.uid1    # 0x1000007A
        uid2 = args.uid2    # 0x100039CE

    e32_image = build_e32_image(
        code_bytes=bytes(code_data),
        import_bytes=import_bytes,
        code_reloc_offsets=code_reloc_offsets,
        dll_ref_count=dll_ref_count,
        uid1=uid1,
        uid2=uid2,
        uid3=args.uid3,
        secure_id=args.uid3,
        entry_point_offset=entry_point,
        export_point_offset=export_point,
        capabilities=args.caps,
        is_dll=args.ldd
    )

    with open(args.output, "wb") as f:
        f.write(e32_image)

    print(f"[+] Successfully generated E32Image: {args.output} ({len(e32_image)} bytes, UID3: 0x{args.uid3:08X})")

if __name__ == "__main__":
    main()
