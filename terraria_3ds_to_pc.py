#!/usr/bin/env python3
"""
Terraria 3DS -> PC World (.w -> .wld) & Player (.p -> .plr) Converter
======================================================================
Zero external dependencies! Runs on standard Python 3.8+ (Windows/macOS/Linux).

Converts decrypted Nintendo 3DS Terraria ExtData files (dumped via Checkpoint,
JKSV, or GodMode9) into standard PC Terraria v102 (1.2.4.1) .wld and .plr files,
which modern PC Terraria (1.4.x) natively loads and auto-upgrades.

Usage examples:
  # Convert an entire Checkpoint/JKSV ExtData folder:
  python terraria_3ds_to_pc.py --batch ./extdata_backup --out ./pc_converted

  # Convert a single world and player (keeps bed spawn point linked!):
  python terraria_3ds_to_pc.py --world Crimworld.w --player NinjaY54.p --out ./pc_converted

  # Seal floating-island edges around liquids so oceans/lava don't drain:
  python terraria_3ds_to_pc.py --world Crimworld.w --seal-edges

  # Replace 3DS-exclusive items with Sand (item ID 42) instead of removing them:
  python terraria_3ds_to_pc.py --batch ./extdata_backup --replace-invalid 42
"""

import argparse
import os
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Terraria 1.2.4.1 (PC format version 102) Constants
# ---------------------------------------------------------------------------
PC_FORMAT_VERSION = 102
MAX_TILE_SETS = 324       # Tiles 0..323
MAX_WALL_ID = 171         # Walls 0..171
MAX_ITEM_ID = 2748        # Items 1..2748 (plus legacy netIDs -48..-1)
MIN_LEGACY_NET_ID = -48
MAX_PREFIX_ID = 83
SECTION_MARKER_3DS = 5678

# Standard Terraria 1.2.4.1 Main.tileFrameImportant indices
TILE_FRAME_IMPORTANT = frozenset([
    3, 4, 5, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 24, 26, 27, 28, 29,
    31, 33, 34, 35, 36, 42, 50, 55, 61, 71, 72, 73, 74, 77, 78, 79,
    81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
    100, 101, 102, 103, 104, 105, 106, 110, 113, 114, 125, 126, 128, 129,
    132, 133, 134, 135, 136, 137, 138, 139, 141, 142, 143, 144, 149, 165,
    171, 172, 173, 174, 178, 184, 185, 186, 187, 201, 207, 209, 210, 212,
    215, 216, 217, 218, 219, 220, 227, 228, 231, 233, 235, 236, 237, 238, 239,
    240, 241, 242, 243, 244, 245, 246, 247, 254, 269, 270, 271, 275, 276, 277,
    278, 279, 280, 281, 282, 283, 285, 286, 287, 288, 289, 290, 291, 292, 293,
    294, 295, 296, 297, 298, 299, 300, 301, 302, 303, 304, 305, 306, 307, 308,
    309, 310, 314, 316, 317, 318, 319, 320, 323,
])

# 3DS Town NPC Type -> (PC 1.2.4.1 Sprite Name, index in 3DS 19-name table)
NPC_INFO: Dict[int, Tuple[str, int]] = {
    17:  ("Merchant", 0),
    18:  ("Nurse", 1),
    19:  ("Arms Dealer", 2),
    20:  ("Dryad", 3),
    22:  ("Guide", 4),
    54:  ("Clothier", 5),
    38:  ("Demolitionist", 6),
    107: ("Goblin Tinkerer", 7),
    108: ("Wizard", 8),
    124: ("Mechanic", 9),
    160: ("Truffle", 10),
    178: ("Steampunker", 11),
    207: ("Dye Trader", 12),
    208: ("Party Girl", 13),
    209: ("Cyborg", 14),
    227: ("Painter", 15),
    228: ("Witch Doctor", 16),
    229: ("Pirate", 17),
    369: ("Angler", 18),
    142: ("Santa Claus", -1),
    353: ("Stylist", -1),
    368: ("Traveling Merchant", -1),
}

# ---------------------------------------------------------------------------
# Pure-Python AES-128-CBC (FIPS-197) for .plr Encryption (Zero Dependencies!)
# ---------------------------------------------------------------------------
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand_key(key: bytes) -> List[List[int]]:
    rk = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = rk[i - 1][:]
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // 4],
                    _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        rk.append([rk[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(rk[r * 4:(r + 1) * 4], []) for r in range(11)]


def _aes128_encrypt_block(block: bytes, round_keys: List[List[int]]) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        # SubBytes + ShiftRows
        s = [
            _AES_SBOX[s[0]],  _AES_SBOX[s[5]],  _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]],  _AES_SBOX[s[9]],  _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]],  _AES_SBOX[s[13]], _AES_SBOX[s[2]],  _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]],  _AES_SBOX[s[6]],  _AES_SBOX[s[11]],
        ]
        # MixColumns (skipped on final round)
        if rnd < 10:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c]     ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = round_keys[rnd]
        for i in range(16):
            s[i] ^= rk[i]
    return bytes(s)


def aes128_cbc_encrypt_pkcs7(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    round_keys = _aes128_expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), 16):
        blk = bytes(padded[i + j] ^ prev[j] for j in range(16))
        enc = _aes128_encrypt_block(blk, round_keys)
        out.extend(enc)
        prev = enc
    return bytes(out)


# ---------------------------------------------------------------------------
# Binary I/O Helpers
# ---------------------------------------------------------------------------
def read_7bit_int(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


class BinWriter:
    def __init__(self) -> None:
        self.buf = bytearray()

    @property
    def pos(self) -> int:
        return len(self.buf)

    def write_byte(self, v: int) -> None:
        self.buf.append(v & 0xFF)

    def write_bool(self, v: bool) -> None:
        self.buf.append(1 if v else 0)

    def write_int16(self, v: int) -> None:
        self.buf.extend(struct.pack("<h", v))

    def write_uint16(self, v: int) -> None:
        self.buf.extend(struct.pack("<H", v))

    def write_int32(self, v: int) -> None:
        self.buf.extend(struct.pack("<i", v))

    def write_float(self, v: float) -> None:
        self.buf.extend(struct.pack("<f", v))

    def write_double(self, v: float) -> None:
        self.buf.extend(struct.pack("<d", v))

    def write_7bit_int(self, v: int) -> None:
        val = v & 0xFFFFFFFF
        while val >= 0x80:
            self.buf.append((val & 0x7F) | 0x80)
            val >>= 7
        self.buf.append(val)

    def write_string(self, s: str) -> None:
        encoded = s.encode("utf-8")
        self.write_7bit_int(len(encoded))
        self.buf.extend(encoded)


def sanitize_item(
    item_id: int,
    stack: int,
    prefix: int,
    replace_invalid: int,
    removed_log: Dict[int, int],
) -> Tuple[int, int, int]:
    if item_id == 0 or stack <= 0:
        return (0, 0, 0)
    if item_id < MIN_LEGACY_NET_ID or item_id > MAX_ITEM_ID:
        removed_log[item_id] = removed_log.get(item_id, 0) + 1
        if replace_invalid > 0:
            return (replace_invalid, min(stack, 999), 0)
        return (0, 0, 0)
    if prefix < 0 or prefix > MAX_PREFIX_ID:
        prefix = 0
    return (item_id, stack, prefix)


# ---------------------------------------------------------------------------
# World Converter (.w -> .wld)
# ---------------------------------------------------------------------------
def choose_pc_dimensions(src_w: int, src_h: int) -> Tuple[int, int, int, int]:
    """
    Returns (pc_w, pc_h, off_x, off_y).
    - 3DS Normal (1750x900) -> centered floating island in PC Small (4200x1200)
    - 3DS Expanded (4200x1200) -> direct 1:1 PC Small (4200x1200)
    """
    if src_w == 4200 and src_h == 1200:
        return (4200, 1200, 0, 0)
    if src_w <= 4200 and src_h <= 1200:
        pc_w, pc_h = 4200, 1200
    elif src_w <= 6400 and src_h <= 1800:
        pc_w, pc_h = 6400, 1800
    else:
        pc_w, pc_h = max(8400, src_w), max(2400, src_h)

    off_x = (pc_w - src_w) // 2
    # Keep +50 vertical offset when room allows so sky builds near y=0 stay below PC's y=42 top border
    off_y = 50 if (pc_h - src_h) >= 100 else (pc_h - src_h) // 2
    return (pc_w, pc_h, off_x, off_y)


def convert_world(
    input_path: Path,
    output_path: Path,
    replace_invalid: int = 0,
    stone_border: bool = True,
    force_all_bosses: bool = False,
) -> Dict[str, object]:
    src = input_path.read_bytes()
    if len(src) < 600:
        raise ValueError(f"{input_path.name} is too small to be a decrypted Terraria 3DS .w world.")

    src_ver = struct.unpack_from("<i", src, 0)[0]
    if src_ver < 40 or src_ver > 100:
        raise ValueError(
            f"Unexpected 3DS world version {src_ver} in {input_path.name}. "
            "Make sure you dumped decrypted ExtData using Checkpoint/JKSV (not raw encrypted SD files)."
        )

    name_len = struct.unpack_from("<i", src, 8)[0]
    p = 12
    world_name = src[p:p + name_len * 2].decode("utf-16le")
    p += name_len * 2

    # 1-byte world type/flag + int32 stat_count + stat_count * int32 stats
    p += 1
    stat_count = struct.unpack_from("<i", src, p)[0]
    p += 4 + stat_count * 4
    base = p

    world_id = struct.unpack_from("<i", src, base)[0]
    src_h, src_w = struct.unpack_from("<hh", src, base + 0x0E)
    spawn_x, spawn_y = struct.unpack_from("<hh", src, base + 0x12)
    world_surface, rock_layer = struct.unpack_from("<hh", src, base + 0x16)
    temp_time = struct.unpack_from("<f", src, base + 0x1C)[0]
    temp_day_time = src[base + 0x20] != 0
    temp_moon_phase = src[base + 0x21]
    temp_blood_moon = src[base + 0x22] != 0
    dungeon_x, dungeon_y = struct.unpack_from("<hh", src, base + 0x27)

    # Read 3DS progression booleans relative to base
    crimson_flag = src[base + 0x2B] != 0
    temp_eclipse = src[base + 0x2C] != 0
    downed_boss1 = src[base + 0x39] != 0
    downed_boss2 = src[base + 0x3A] != 0
    downed_boss3 = src[base + 0x3B] != 0
    downed_queen_bee = src[base + 0x3C] != 0
    downed_mech1 = src[base + 0x3D] != 0
    downed_mech2 = src[base + 0x3E] != 0
    downed_mech3 = src[base + 0x3F] != 0
    downed_plant = src[base + 0x40] != 0
    downed_golem = src[base + 0x41] != 0
    downed_mech_any = downed_mech1 or downed_mech2 or downed_mech3
    saved_goblin = src[base + 0x44] != 0
    saved_wizard = src[base + 0x45] != 0
    saved_mech = src[base + 0x46] != 0
    downed_goblins = src[base + 0x47] != 0
    downed_clown = src[base + 0x48] != 0
    downed_frost = src[base + 0x49] != 0
    downed_pirates = src[base + 0x4A] != 0
    hard_mode = src[base + 0x4B] != 0
    shadow_orb_smashed = src[base + 0x4C] != 0
    spawn_meteor = src[base + 0x4D] != 0
    shadow_orb_count = src[base + 0x4E]
    altar_count = struct.unpack_from("<i", src, base + 0x4F)[0]

    ore_tier1, ore_tier2, ore_tier3 = struct.unpack_from("<hhh", src, base + 0x53)
    tree_x0 = struct.unpack_from("<h", src, base + 0x6D)[0]
    tree_style = list(src[base + 0x73:base + 0x77])
    cave_back_x0 = struct.unpack_from("<h", src, base + 0x77)[0]
    cave_back_style = list(src[base + 0x7D:base + 0x81])
    saved_angler = src[base + 0x82] != 0

    if force_all_bosses:
        downed_boss1 = downed_boss2 = downed_boss3 = downed_queen_bee = True
        downed_mech1 = downed_mech2 = downed_mech3 = downed_mech_any = True
        downed_plant = downed_golem = hard_mode = True
        downed_goblins = downed_clown = downed_frost = downed_pirates = True

    # Locate the first 5678 marker (normally base + 0x86)
    marker_pos = src.find(struct.pack("<i", SECTION_MARKER_3DS), base, base + 0x200)
    if marker_pos == -1:
        raise ValueError("Could not find 3DS tile section marker (5678).")
    p = marker_pos + 4 + 8  # skip marker + 4 int16 pre-hardmode ore tiers

    # Parse all tiles (continuous RLE across src_w * src_h)
    total_src_tiles = src_w * src_h
    src_tiles: List[tuple] = [None] * total_src_tiles  # type: ignore
    idx = 0
    crimson_blocks = 0
    corrupt_blocks = 0
    invalid_tiles_removed = 0

    while idx < total_src_tiles:
        flags = src[p]
        p += 1
        active = (flags & 1) != 0
        t_type = 0
        fx = 0
        fy = 0
        if active:
            t_type = struct.unpack_from("<H", src, p)[0]
            p += 2
            if t_type in TILE_FRAME_IMPORTANT:
                fx, fy = struct.unpack_from("<hh", src, p)
                p += 4
            if t_type in (199, 203, 234):
                crimson_blocks += 1
            elif t_type in (23, 25):
                corrupt_blocks += 1
            if t_type >= MAX_TILE_SETS:
                active = False
                t_type = 0
                fx = fy = 0
                invalid_tiles_removed += 1

        wall = src[p]
        p += 1
        if wall > MAX_WALL_ID:
            wall = 0
        liquid = src[p]
        p += 1
        liq_type = 0
        if liquid > 0:
            liq_type = src[p]
            p += 1
        f1 = src[p]
        p += 2  # f1 + minimap light f2
        rle, p = read_7bit_int(src, p)

        # Compact immutable tuple for fast equality checks during PC RLE re-encoding
        tile_tuple = (
            active,
            t_type,
            fx,
            fy,
            wall,
            liquid,
            liq_type,
            (flags & 0x02) != 0,        # inActive
            (flags & 0x04) != 0,        # halfBrick
            (flags >> 3) & 0x07,        # slope (0..4)
            (flags & 0x80) != 0,        # actuator
            (f1 & 0x10) != 0,           # wire (red)
            (f1 & 0x20) != 0,           # wire2 (blue)
            (f1 & 0x40) != 0,           # wire3 (green)
        )
        end_idx = idx + rle + 1
        if end_idx > total_src_tiles:
            raise ValueError(f"Tile RLE overflow at idx={idx}, rle={rle}, total={total_src_tiles}")
        src_tiles[idx:end_idx] = [tile_tuple] * (rle + 1)
        idx = end_idx

    # Auto-verify Crimson vs Corruption from actual tiles if clear
    if crimson_blocks > 50 or corrupt_blocks > 50:
        crimson_flag = crimson_blocks >= corrupt_blocks

    # Verify Chests marker (5678)
    if struct.unpack_from("<i", src, p)[0] != SECTION_MARKER_3DS:
        raise ValueError(f"Missing Chests marker at 0x{p:x}")
    p += 4

    # Parse Chests (read until next 5678 marker)
    chests = []
    removed_items: Dict[int, int] = {}
    for _ in range(500):
        if p + 4 <= len(src) and struct.unpack_from("<i", src, p)[0] == SECTION_MARKER_3DS:
            break
        active = src[p]
        p += 1
        if active == 0:
            continue
        cx, cy = struct.unpack_from("<hh", src, p)
        p += 4
        mask_len = src[p]
        p += 1
        mask = src[p:p + mask_len]
        p += mask_len
        items = [(0, 0, 0)] * 40
        for slot in range(mask_len * 8):
            if mask[slot >> 3] & (1 << (slot & 7)):
                stack, item_id = struct.unpack_from("<hh", src, p)
                prefix = src[p + 4]
                p += 5
                if slot < 40:
                    items[slot] = sanitize_item(item_id, stack, prefix, replace_invalid, removed_items)
        chests.append((cx, cy, "", items))

    if struct.unpack_from("<i", src, p)[0] != SECTION_MARKER_3DS:
        raise ValueError(f"Missing Signs marker at 0x{p:x}")
    p += 4

    # Parse Signs (up to 1000 slots)
    signs = []
    for _ in range(1000):
        if p + 4 <= len(src) and struct.unpack_from("<i", src, p)[0] == SECTION_MARKER_3DS:
            break
        active = src[p]
        p += 1
        if active == 0:
            continue
        sx, sy = struct.unpack_from("<hh", src, p)
        p += 4
        has_text = src[p]
        p += 1
        text = ""
        if has_text:
            slen = struct.unpack_from("<i", src, p)[0]
            p += 4
            text = src[p:p + slen * 2].decode("utf-16le", errors="replace")
            p += slen * 2
        signs.append((sx, sy, text))

    if struct.unpack_from("<i", src, p)[0] != SECTION_MARKER_3DS:
        raise ValueError(f"Missing Mannequins marker at 0x{p:x}")
    p += 4

    # Parse Mannequins (100 slots of 12 bytes) and embed armor into tile 128/269 frameX
    mannequins_applied = 0
    for _ in range(100):
        if p + 4 <= len(src) and struct.unpack_from("<i", src, p)[0] == SECTION_MARKER_3DS:
            break
        m_active, mx, my, head, body, legs = struct.unpack_from("<HhhHHH", src, p)
        p += 12
        if not m_active or not (0 <= mx < src_w and 2 <= my < src_h):
            continue
        top_i = mx * src_h + (my - 2)
        mid_i = mx * src_h + (my - 1)
        bot_i = mx * src_h + my
        t_top, t_mid, t_bot = src_tiles[top_i], src_tiles[mid_i], src_tiles[bot_i]
        if (
            t_bot[0] and t_bot[1] in (128, 269)
            and t_mid[1] == t_bot[1] and t_top[1] == t_bot[1]
            and t_top[3] == 0 and t_mid[3] == 18 and t_bot[3] == 36
        ):
            base_fx = t_bot[2] % 100
            h = head if (head != 255 and head <= 165) else 0
            b = body if (body != 255 and body <= 165) else 0
            l = legs if (legs != 255 and legs <= 120) else 0
            src_tiles[top_i] = (t_top[0], t_top[1], base_fx + h * 100) + t_top[3:]
            src_tiles[mid_i] = (t_mid[0], t_mid[1], base_fx + b * 100) + t_mid[3:]
            src_tiles[bot_i] = (t_bot[0], t_bot[1], base_fx + l * 100) + t_bot[3:]
            mannequins_applied += 1

    if struct.unpack_from("<i", src, p)[0] != SECTION_MARKER_3DS:
        raise ValueError(f"Missing NPCs marker at 0x{p:x}")
    p += 4

    # Parse NPCs
    npcs = []
    while p < len(src):
        active = src[p]
        p += 1
        if active == 0:
            break
        n_type = struct.unpack_from("<h", src, p)[0]
        p += 2
        pos_x, pos_y = struct.unpack_from("<ff", src, p)
        p += 8
        homeless = src[p] != 0
        p += 1
        home_x, home_y = struct.unpack_from("<hh", src, p)
        p += 4
        npcs.append((n_type, pos_x, pos_y, homeless, home_x, home_y))

    npc_names: List[str] = []
    if p + 4 <= len(src) and struct.unpack_from("<i", src, p)[0] == SECTION_MARKER_3DS:
        p += 4
        while p + 4 <= len(src):
            slen = struct.unpack_from("<i", src, p)[0]
            p += 4
            npc_names.append(src[p:p + slen * 2].decode("utf-16le", errors="replace"))
            p += slen * 2

    # Choose PC world dimensions & floating-island offsets
    pc_w, pc_h, off_x, off_y = choose_pc_dimensions(src_w, src_h)

    # ---------------- Write PC .wld (Version 102) ----------------
    w = BinWriter()
    w.write_int32(PC_FORMAT_VERSION)
    section_count = 10
    w.write_int16(section_count)
    positions_offset = w.pos
    for _ in range(section_count):
        w.write_int32(0)

    # Tile frame importance bitmask (324 tiles -> 41 bytes)
    w.write_int16(MAX_TILE_SETS)
    imp_byte = 0
    imp_bit = 1
    for i in range(MAX_TILE_SETS):
        if i in TILE_FRAME_IMPORTANT:
            imp_byte |= imp_bit
        if imp_bit == 128:
            w.write_byte(imp_byte)
            imp_byte = 0
            imp_bit = 1
        else:
            imp_bit <<= 1
    if imp_bit != 1:
        w.write_byte(imp_byte)

    positions = [0] * section_count

    # Section 1: World Header
    positions[0] = w.pos
    w.write_string(world_name)
    w.write_int32(world_id)
    w.write_int32(0)
    w.write_int32(pc_w * 16)
    w.write_int32(0)
    w.write_int32(pc_h * 16)
    w.write_int32(pc_h)  # maxTilesY FIRST
    w.write_int32(pc_w)  # maxTilesX SECOND
    w.write_byte(0)      # moonType
    w.write_int32(min(pc_w, max(0, tree_x0 + off_x)))
    w.write_int32(min(pc_w, src_w + off_x))
    w.write_int32(pc_w)
    for st in tree_style:
        w.write_int32(st)
    w.write_int32(min(pc_w, max(0, cave_back_x0 + off_x)))
    w.write_int32(min(pc_w, src_w + off_x))
    w.write_int32(pc_w)
    for st in cave_back_style:
        w.write_int32(st)
    w.write_int32(0)  # iceBackStyle
    w.write_int32(0)  # jungleBackStyle
    w.write_int32(0)  # hellBackStyle
    w.write_int32(spawn_x + off_x)
    w.write_int32(spawn_y + off_y)
    w.write_double(float(world_surface + off_y))
    w.write_double(float(rock_layer + off_y))
    w.write_double(float(temp_time))
    w.write_bool(temp_day_time)
    w.write_int32(temp_moon_phase)
    w.write_bool(temp_blood_moon)
    w.write_bool(temp_eclipse)
    w.write_int32(dungeon_x + off_x)
    w.write_int32(dungeon_y + off_y)
    w.write_bool(crimson_flag)
    w.write_bool(downed_boss1)
    w.write_bool(downed_boss2)
    w.write_bool(downed_boss3)
    w.write_bool(downed_queen_bee)
    w.write_bool(downed_mech1)
    w.write_bool(downed_mech2)
    w.write_bool(downed_mech3)
    w.write_bool(downed_mech_any)
    w.write_bool(downed_plant)
    w.write_bool(downed_golem)
    w.write_bool(saved_goblin)
    w.write_bool(saved_wizard)
    w.write_bool(saved_mech)
    w.write_bool(downed_goblins)
    w.write_bool(downed_clown)
    w.write_bool(downed_frost)
    w.write_bool(downed_pirates)
    w.write_bool(shadow_orb_smashed)
    w.write_bool(spawn_meteor)
    w.write_byte(shadow_orb_count)
    w.write_int32(altar_count)
    w.write_bool(hard_mode)
    w.write_int32(0)      # invasionDelay
    w.write_int32(0)      # invasionSize
    w.write_int32(0)      # invasionType
    w.write_double(0.0)   # invasionX
    w.write_bool(False)   # tempRaining
    w.write_int32(0)      # tempRainTime
    w.write_float(0.0)    # tempMaxRain
    w.write_int32(ore_tier1 if ore_tier1 in (107, 221) else 107)
    w.write_int32(ore_tier2 if ore_tier2 in (108, 222) else 108)
    w.write_int32(ore_tier3 if ore_tier3 in (111, 223) else 111)
    for _ in range(8):
        w.write_byte(0)   # 8 biome BG styles
    w.write_int32(0)      # cloudBGActive
    w.write_int16(10)     # numClouds
    w.write_float(0.0)    # windSpeedSet
    w.write_int32(0)      # anglerWhoFinishedToday count (v >= 95)
    w.write_bool(saved_angler)  # savedAngler (v >= 99)
    w.write_int32(0)      # anglerQuest (v >= 101)

    # Section 2: World Tiles
    positions[1] = w.pos
    empty_tile = (False, 0, 0, 0, 0, 0, 0, False, False, 0, False, False, False, False)
    stone_tile = (True, 1, 0, 0, 0, 0, 0, False, False, 0, False, False, False, False)

    # Compute U-shaped 2-tile-thick Stone border heights for floating-island worlds
    add_u_border = stone_border and (off_x >= 2) and (off_y + src_h + 2 <= pc_h)
    left_wall_top = src_h
    right_wall_top = src_h
    if add_u_border:
        for sy in range(src_h):
            t_l = src_tiles[sy]
            if t_l[0] or t_l[5] > 0:
                left_wall_top = max(0, sy - 2)
                break
        right_base = (src_w - 1) * src_h
        for sy in range(src_h):
            t_r = src_tiles[right_base + sy]
            if t_r[0] or t_r[5] > 0:
                right_wall_top = max(0, sy - 2)
                break

    out_buf = w.buf
    imp_set = TILE_FRAME_IMPORTANT
    pack_h = struct.pack

    def encode_column(col_tiles: List[tuple]) -> None:
        y = 0
        h = pc_h
        while y < h:
            t = col_tiles[y]
            rle = 0
            while y + rle + 1 < h and rle < 32767 and col_tiles[y + rle + 1] == t:
                rle += 1

            active, t_type, fx, fy, wall, liquid, liq_type, inactive, half_brick, slope, actuator, w1, w2, w3 = t
            b1 = 0
            b2 = 0
            b3 = 0
            payload = bytearray()

            if active:
                b1 |= 0x02
                if t_type > 255:
                    b1 |= 0x20
                    payload.append(t_type & 0xFF)
                    payload.append((t_type >> 8) & 0xFF)
                else:
                    payload.append(t_type & 0xFF)
                if t_type in imp_set:
                    payload.extend(pack_h("<hh", fx, fy))

            if wall > 0:
                b1 |= 0x04
                payload.append(wall & 0xFF)

            if liquid > 0:
                if liq_type == 1:
                    b1 |= 0x10
                elif liq_type == 2:
                    b1 |= 0x18
                else:
                    b1 |= 0x08
                payload.append(liquid & 0xFF)

            if w1:
                b2 |= 0x02
            if w2:
                b2 |= 0x04
            if w3:
                b2 |= 0x08
            if active:
                if half_brick:
                    b2 |= 0x10
                elif 0 < slope <= 4:
                    b2 |= (slope + 1) << 4

            if actuator:
                b3 |= 0x02
            if active and inactive:
                b3 |= 0x04

            if b3:
                b2 |= 0x01
                b1 |= 0x01
            elif b2:
                b1 |= 0x01

            if rle > 0:
                if rle > 255:
                    b1 |= 0x80
                    payload.append(rle & 0xFF)
                    payload.append((rle >> 8) & 0xFF)
                else:
                    b1 |= 0x40
                    payload.append(rle & 0xFF)

            out_buf.append(b1)
            if b1 & 0x01:
                out_buf.append(b2)
            if b2 & 0x01:
                out_buf.append(b3)
            out_buf.extend(payload)
            y += rle + 1

    # Fast pre-encoded empty column bytes (1 single RLE run of pc_h empty tiles!)
    empty_col_bytes = bytes([0x80, (pc_h - 1) & 0xFF, ((pc_h - 1) >> 8) & 0xFF])

    for x in range(pc_w):
        sx = x - off_x
        if sx < 0 or sx >= src_w:
            if add_u_border and (sx in (-2, -1) or sx in (src_w, src_w + 1)):
                col = [empty_tile] * pc_h
                wall_top = left_wall_top if sx < 0 else right_wall_top
                for py in range(wall_top + off_y, off_y + src_h + 2):
                    col[py] = stone_tile
                encode_column(col)
            else:
                out_buf.extend(empty_col_bytes)
        else:
            col = [empty_tile] * pc_h
            base_off = sx * src_h
            col[off_y:off_y + src_h] = src_tiles[base_off:base_off + src_h]
            if add_u_border:
                col[off_y + src_h] = stone_tile
                col[off_y + src_h + 1] = stone_tile
            encode_column(col)

    # Section 3: Chests
    positions[2] = w.pos
    w.write_int16(len(chests))
    w.write_int16(40)
    for cx, cy, cname, items in chests:
        w.write_int32(cx + off_x)
        w.write_int32(cy + off_y)
        w.write_string(cname)
        for item_id, stack, prefix in items:
            if item_id != 0 and stack > 0:
                w.write_int16(stack)
                w.write_int32(item_id)
                w.write_byte(prefix)
            else:
                w.write_int16(0)

    # Section 4: Signs
    positions[3] = w.pos
    w.write_int16(len(signs))
    for sx, sy, text in signs:
        w.write_string(text)
        w.write_int32(sx + off_x)
        w.write_int32(sy + off_y)

    # Section 5: NPCs
    positions[4] = w.pos
    written_npcs = 0
    for n_type, pos_x, pos_y, homeless, home_x, home_y in npcs:
        if n_type not in NPC_INFO:
            continue
        sprite, name_idx = NPC_INFO[n_type]
        given_name = npc_names[name_idx] if (0 <= name_idx < len(npc_names)) else sprite
        w.write_bool(True)
        w.write_string(sprite)
        w.write_string(given_name)
        w.write_float(pos_x + off_x * 16.0)
        w.write_float(pos_y + off_y * 16.0)
        w.write_bool(homeless)
        w.write_int32(home_x + off_x)
        w.write_int32(home_y + off_y)
        written_npcs += 1
    w.write_bool(False)

    # Section 6: Footer
    positions[5] = w.pos
    w.write_bool(True)
    w.write_string(world_name)
    w.write_int32(world_id)

    # Backfill section pointers
    for i, pos_val in enumerate(positions):
        struct.pack_into("<i", w.buf, positions_offset + i * 4, pos_val)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(w.buf)

    return {
        "world_name": world_name,
        "world_id": world_id,
        "src_size": (src_w, src_h),
        "pc_size": (pc_w, pc_h),
        "offset": (off_x, off_y),
        "chests": len(chests),
        "signs": len(signs),
        "mannequins": mannequins_applied,
        "npcs": written_npcs,
        "removed_items": sum(removed_items.values()),
        "invalid_tiles_removed": invalid_tiles_removed,
        "bytes": len(w.buf),
    }


# ---------------------------------------------------------------------------
# Player Converter (.p -> .plr)
# ---------------------------------------------------------------------------
def convert_player(
    input_path: Path,
    output_path: Path,
    world_shifts: Optional[Dict[int, Tuple[int, int, str]]] = None,
    replace_invalid: int = 0,
) -> Dict[str, object]:
    src = input_path.read_bytes()
    if len(src) < 900:
        raise ValueError(f"{input_path.name} is too small to be a decrypted Terraria 3DS .p player.")

    src_ver = struct.unpack_from("<H", src, 0)[0]
    name_len = struct.unpack_from("<i", src, 2)[0]
    p = 6
    player_name = src[p:p + name_len * 2].decode("utf-16le")
    p += name_len * 2

    hair = src[p]
    male = src[p + 1] != 0
    p += 2
    stat_life, stat_life_max, stat_mana, stat_mana_max = struct.unpack_from("<hhhh", src, p)
    p += 8

    colors = []
    for _ in range(7):
        colors.append((src[p], src[p + 1], src[p + 2]))
        p += 3

    removed_items: Dict[int, int] = {}

    # 8 equipped armor/accessory slots (3 bytes each: int16 id + byte prefix)
    armor_equip = []
    for _ in range(8):
        item_id = struct.unpack_from("<h", src, p)[0]
        prefix = src[p + 2]
        p += 3
        armor_equip.append(sanitize_item(item_id, 1 if item_id else 0, prefix, replace_invalid, removed_items))

    # 5 vanity slots (3 vanity armor + 2 slots)
    vanity_equip = []
    for _ in range(5):
        item_id = struct.unpack_from("<h", src, p)[0]
        prefix = src[p + 2]
        p += 3
        vanity_equip.append(sanitize_item(item_id, 1 if item_id else 0, prefix, replace_invalid, removed_items))
    while len(vanity_equip) < 8:
        vanity_equip.append((0, 0, 0))
    armor16 = armor_equip + vanity_equip

    # 58 inventory slots (50 main + 4 coins + 4 ammo; 5 bytes each)
    inventory = []
    for _ in range(58):
        item_id, stack = struct.unpack_from("<hh", src, p)
        prefix = src[p + 4]
        p += 5
        inventory.append(sanitize_item(item_id, stack, prefix, replace_invalid, removed_items))

    # ASCII GUID string (int32 len + len bytes)
    guid_len = struct.unpack_from("<i", src, p)[0]
    p += 4 + guid_len

    # 40 Piggy Bank slots
    bank = []
    for _ in range(40):
        item_id, stack = struct.unpack_from("<hh", src, p)
        prefix = src[p + 4]
        p += 5
        bank.append(sanitize_item(item_id, stack, prefix, replace_invalid, removed_items))

    # 40 Safe slots
    bank2 = []
    for _ in range(40):
        item_id, stack = struct.unpack_from("<hh", src, p)
        prefix = src[p + 4]
        p += 5
        bank2.append(sanitize_item(item_id, stack, prefix, replace_invalid, removed_items))

    # Match bed spawn points against any converted worlds
    matched_spawns: List[Tuple[int, int, int, str]] = []
    if world_shifts:
        for wid, (off_x, off_y, wname) in world_shifts.items():
            wid_bytes = struct.pack("<i", wid)
            pos = src.find(wid_bytes, p)
            if pos >= 4:
                sx, sy = struct.unpack_from("<hh", src, pos - 4)
                if 0 < sx < 8400 and 0 < sy < 2400:
                    matched_spawns.append((sx + off_x, sy + off_y, wid, wname))

    # ---------------- Write PC .plr (Version 102) ----------------
    w = BinWriter()
    w.write_int32(PC_FORMAT_VERSION)
    w.write_string(player_name)
    w.write_byte(0)          # difficulty = 0 (Classic / Softcore)
    w.write_int32(hair)
    w.write_byte(0)          # hairDye
    w.write_byte(0)          # hideVisual[0..7]
    w.write_bool(male)       # v < 107 uses bool male
    w.write_int32(stat_life)
    w.write_int32(stat_life_max)
    w.write_int32(stat_mana)
    w.write_int32(stat_mana_max)

    for r, g, b in colors:
        w.write_byte(r)
        w.write_byte(g)
        w.write_byte(b)

    for item_id, _, prefix in armor16:
        w.write_int32(item_id)
        w.write_byte(prefix)

    for _ in range(8):       # 8 dye slots
        w.write_int32(0)
        w.write_byte(0)

    for item_id, stack, prefix in inventory:
        w.write_int32(item_id)
        w.write_int32(stack)
        w.write_byte(prefix)

    for item_id, stack, prefix in bank:
        w.write_int32(item_id)
        w.write_int32(stack)
        w.write_byte(prefix)

    for item_id, stack, prefix in bank2:
        w.write_int32(item_id)
        w.write_int32(stack)
        w.write_byte(prefix)

    for _ in range(22):      # 22 buff slots (clean start)
        w.write_int32(0)
        w.write_int32(0)

    for sx, sy, wid, wname in matched_spawns:
        w.write_int32(sx)
        w.write_int32(sy)
        w.write_int32(wid)
        w.write_string(wname)
    w.write_int32(-1)        # spawn list terminator

    w.write_bool(False)      # hbLocked
    w.write_int32(0)         # anglerQuestsFinished

    key = "h3y_gUyZ".encode("utf-16le")
    encrypted = aes128_cbc_encrypt_pkcs7(bytes(w.buf), key, key)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(encrypted)

    return {
        "player_name": player_name,
        "src_ver": src_ver,
        "life": f"{stat_life}/{stat_life_max}",
        "mana": f"{stat_mana}/{stat_mana_max}",
        "equipped": sum(1 for x in armor16 if x[0] != 0),
        "inventory": sum(1 for x in inventory if x[0] != 0),
        "piggy_bank": sum(1 for x in bank if x[0] != 0),
        "safe": sum(1 for x in bank2 if x[0] != 0),
        "spawns": len(matched_spawns),
        "removed_items": sum(removed_items.values()),
        "bytes": len(encrypted),
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Convert decrypted Nintendo 3DS Terraria worlds (.w) and players (.p) to PC Terraria (.wld / .plr)."
    )
    parser.add_argument("--world", "-w", type=Path, help="Path to a decrypted 3DS .w world file")
    parser.add_argument("--player", "-p", type=Path, help="Path to a decrypted 3DS .p player file")
    parser.add_argument("--batch", "-b", type=Path, help="Folder containing decrypted .w and .p files (e.g. Checkpoint ExtData dump)")
    parser.add_argument("--out", "-o", type=Path, default=Path("./pc_converted"), help="Output directory (default: ./pc_converted)")
    parser.add_argument(
        "--replace-invalid",
        type=int,
        default=0,
        help="PC Item ID to replace 3DS-exclusive items with (0 = remove [default], 42 = Sand, 2 = Dirt)",
    )
    parser.add_argument(
        "--no-border",
        action="store_true",
        help="Disable the default 2-tile-thick U-shaped Stone border around floating-island worlds",
    )
    parser.add_argument(
        "--all-bosses",
        action="store_true",
        help="Force all 1.2.4.1 boss & event flags + Hardmode to defeated/enabled",
    )

    args = parser.parse_args()
    if not args.world and not args.player and not args.batch:
        parser.print_help()
        return 1

    world_files: List[Path] = []
    player_files: List[Path] = []

    if args.batch:
        if not args.batch.is_dir():
            print(f"Error: batch path '{args.batch}' is not a directory.", file=sys.stderr)
            return 1
        world_files.extend(sorted(args.batch.rglob("*.w")))
        player_files.extend(sorted(args.batch.rglob("*.p")))
    if args.world:
        world_files.append(args.world)
    if args.player:
        player_files.append(args.player)

    world_shifts: Dict[int, Tuple[int, int, str]] = {}

    for wf in world_files:
        out_w = args.out / "Worlds" / (wf.stem + ".wld")
        print(f"[World] Converting {wf} -> {out_w} ...")
        info = convert_world(
            wf,
            out_w,
            replace_invalid=args.replace_invalid,
            stone_border=not args.no_border,
            force_all_bosses=args.all_bosses,
        )
        wid = int(info["world_id"])  # type: ignore
        off_x, off_y = info["offset"]  # type: ignore
        world_shifts[wid] = (off_x, off_y, str(info["world_name"]))
        print(
            f"  OK! '{info['world_name']}' {info['src_size'][0]}x{info['src_size'][1]} -> "
            f"{info['pc_size'][0]}x{info['pc_size'][1]} (offset +{off_x},+{off_y}) | "
            f"{info['chests']} chests, {info['signs']} signs, {info['mannequins']} mannequins, "
            f"{info['npcs']} NPCs | {info['removed_items']} 3DS-exclusive item stacks handled | {info['bytes']:,} bytes"
        )

    for pf in player_files:
        out_p = args.out / "Players" / (pf.stem + ".plr")
        print(f"[Player] Converting {pf} -> {out_p} ...")
        info = convert_player(
            pf,
            out_p,
            world_shifts=world_shifts,
            replace_invalid=args.replace_invalid,
        )
        print(
            f"  OK! '{info['player_name']}' HP {info['life']} MP {info['mana']} | "
            f"equip:{info['equipped']} inv:{info['inventory']} piggy:{info['piggy_bank']} safe:{info['safe']} | "
            f"{info['spawns']} bed spawn(s) linked | {info['removed_items']} 3DS-exclusive item stacks handled | {info['bytes']:,} bytes"
        )

    print(f"\nDone! Copy Worlds/*.wld and Players/*.plr into Documents/My Games/Terraria/ (keep backups!).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
