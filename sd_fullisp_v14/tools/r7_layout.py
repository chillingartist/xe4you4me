"""X-E4 v2.01 HYB2 r7 layout, 7-menu relocation, 12x4 GVFF icons, strings, and Cortex-A7 loader stub.

Strictly isolated in sd_fullisp_v7; never modifies root tools/ or earlier milestones.
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "tools"))
import build_xe4_hyb2 as hyb2
import build_xe4_hyb2_lut as sd
import gvff_resources as G
import lut_tools

B1, B5, B6, B7 = hyb2.B1, hyb2.B5, hyb2.B6, hyb2.B7
B3 = 0x00E2_0400  # Slot 3 (PrFILE2 FAT/exFAT FS driver, loaded by Stage-2 0x00000e0c before hyb2_verify_patch)
SLOT3_FLASH_OFF = 0x0016_0000
SLOT3_TEXT_LEN  = 0x0002_40E0
SLOT3_BSS_BASE  = 0x00E4_44E0
SLOT3_BSS_LEN   = 0x0003_E940
SLOT3_FLASH_CAP = 0x0004_0000

# Stock X-E4 v2.01 Slot 3 PrFILE2 exFAT patch sites (pure-RAM via HYB2 regions)
SLOT3_EXFAT_SCAN_SCRATCH_VA = 0x00E3_89D0  # 0x00e38940 count=2 dir scan: ldr r3,[fp,#-0x8c] -> mov r3,#1
SLOT3_EXFAT_ATTR_SCRATCH_VA = 0x00E3_AF48  # 0x00e3acd0 count=2 FINDDATA extract: mov r3,#0 -> mov r3,#1
SLOT3_EXFAT_SHORT_HASH_VA   = 0x00E3_5E2C  # 0x00e35c90 >8-char exFAT stem hash -> 3-char prefix stub
SLOT3_EXFAT_SHORT_RESUME_VA = 0x00E3_5E44  # resume point in 0x00e35c90 after stem hash
SLOT3_MEMCPY_VA             = 0x00E4_0EFC  # Slot 3 memcpy(dst=r0, src=r1, len=r2)
HYB2_STUB_BASE = hyb2.HYB2_STUB_BASE
HYB2_META_BASE = hyb2.HYB2_META_BASE
HYB2_META_MAX = hyb2.HYB2_META_MAX
HYB2_READY_FLAG = hyb2.HYB2_READY_FLAG
HYB2_MAGIC = hyb2.HYB2_MAGIC
HYB2_HDR_SIZE = hyb2.HYB2_HDR_SIZE

# Runtime control block (36 B, zeroed at boot by hyb2_verify_patch)
CTRL_BASE_VA         = 0x00E8_7FC0
ACTIVE_STILL_SLOT_VA = 0x00E8_7FC0  # 0=stock, 1=NN, 2=RA, 3..2+N=SD .cube LUT 0..N-1
ACTIVE_MOVIE_SLOT_VA = 0x00E8_7FC4  # independent active slot for Movie 0x0430
ACTIVE_RAW_SLOT_VA   = 0x00E8_7FC8  # independent active slot for RAW Conv 0x067d
CUSTOM_LUT_COUNT_VA  = 0x00E8_7FCC  # N loaded .cube files (0..10)
SD_LOAD_STATE_VA     = 0x00E8_7FD0  # 0=unscanned, 1=scanning, 2=loaded
SD_CB_DONE_VA        = 0x00E8_7FD4  # FindFirst/FindNext callback done flag
SD_CB_STATUS_VA      = 0x00E8_7FD8  # FindFirst/FindNext callback status r0
LAST_LV_SLOT_VA      = 0x00E8_7FDC  # last applied Live View slot (Still or Movie)
IN_RAW_DEV_VA        = 0x00E8_7FE0  # 1 while inside Playback RAW Conversion (0x9e / 0x067d), 0 otherwise
CTRL_SIZE            = 36

# Free DRAM gap: 0x00e8_8000 .. 0x00f2_0400 (623,616 B)
SLOT_A_BASE          = 0x00E8_8000
SLOT_A_STATIC_CEIL   = 0x00EC_0000  # 224 KiB max static payload + donor ISP data
SLOT_A_MAX           = 0x0008_0000  # 512 KiB sanity limit in hyb2_stage
SD_LUT_POOL_VA       = 0x00EC_0000  # 10 * 0x8000 = 320 KiB (0x00ec0000..0x00f10000)
MAX_SD_LUTS          = 10
MAX_TOTAL_CUSTOM     = 2 + MAX_SD_LUTS  # 12 (NN + RA + up to 10 SD .cube LUTs)
SD_SCRATCH_VA        = 0x00F1_0000  # 60 KiB streaming parser scratch (0x00f10000..0x00f1f000)

SLOT_A_LUT_OFF       = 0x0000_0000  # 2 * 0x8000 = 0x10000 (NN, RA)
SLOT_A_TBL_OFF       = 0x0001_0000  # 0x7000 for 7 menu tables + 2 trans tables + meta
SLOT_A_STR_OFF       = 0x0001_7000  # 24 * 0x40 = 0x600 (0x0cd4..0x0ceb)
SLOT_A_GVFF_DIR_OFF  = 0x0001_7600  # 57 * 12 = 684 B <= 0x300 (0xff000ec5..0xff000efd)
SLOT_A_GVFF_OFF      = 0x0001_7900  # relocated XPan + 48 Film Sim GVFF blobs

# String IDs (all <= 0x0dbc!)
STR_NAME_BASE_RID    = 0x0CD4       # 0x0cd4..0x0cdf (12 names: NN, RA, L1..L10)
STR_DESC_BASE_RID    = 0x0CE0       # 0x0ce0..0x0ceb (12 descs: NN, RA, L1..L10)
STR_COUNT            = 24
STR_RAW_NAME_BASE_RID = 0x0109       # 0x0109..0x0114 (12 right-aligned RAW Conv names: flag=2, max_w=440)

# GVFF IDs: 9 XPan (ec5..ecd) + 12*4 Film Sim (ece..efd) + 6 350x68 banners (efe..f03) = 63 entries
FILM_SIM_GVFF_BASE   = 0xFF00_0ECE
BANNER_GVFF_BASE     = 0xFF00_0EFE
GVFF_MAX_EXT_ID      = 0x0EC5 + 9 + (MAX_TOTAL_CUSTOM * 4) + 6 - 1  # 0x0f03
assert GVFF_MAX_EXT_ID == 0x0F03

# Playback film-simulation display: stock 36x36 film badge GVFF ids 0xff0003a9..0xff0003ba are
# redirected (inside the patched GVFF lookup functions) to our synthesized 36x36 OSD badges
# (FILM_SIM_GVFF_BASE + 3*MAX_TOTAL_CUSTOM + k = 0xff000ef2..0xff000efd) whenever the playback
# photo's decoded film index is one of our custom indices 16..27 (see isp_overlay.py hooks).
PB_CUSTOM_INDEX_BASE = 16          # NN=16, RA=17, L1..L10=18..27
PB_BADGE_STOCK_FIRST = 0x3A9       # 0xff0003a9 (STD) .. 0xff0003ba (Classic Neg.)
PB_BADGE_STOCK_COUNT = 18
PB_OSD_GVFF_BASE     = FILM_SIM_GVFF_BASE + 3 * MAX_TOTAL_CUSTOM  # 0xff000ef2
assert PB_OSD_GVFF_BASE == 0xFF00_0EF2

# Direct Menu 350x68 film-box banner widget templates (stock EB normal, u32[1]==0xff000132) & exit VAs
BANNER_CLUSTER_TEMPLATES = (
    ("cl0", 0x03ED_97B8, 0x03BD_F018),  # LCD Direct Menu (504x98)
    ("cl3", 0x03ED_E870, 0x03BD_8084),  # EVF Direct Menu (350x68)
    ("cl5", 0x03EE_4A38, 0x03BE_9160),  # Alt/Med Direct Menu (406x79)
)
BANNER_WIDGET_SIZE   = 84

# Native IMG7 string helper entry points (all 3 call str_rec_lookup in IMG7 0x03dd8fc0)
GET_MAX_WIDTH_VA     = 0x03DA_61A4
GET_LINE_COUNT_VA    = 0x03DA_5F7C
GET_STR_REC_VA       = 0x03DA_6210
LANG_ID_VA           = 0x01A6_D634  # u8: 5=ZH-CN, 1=EN, 0=JA, 6=ZH-TW (from 0x03da6758 & 0x01188f2c)
LANG_ID_ZH_CN        = 5

# Stock menu descriptors
DESC_STILL_DIRECT    = 0x014D_E9CC  # sid=0x42d, base=12
DESC_STILL_Q         = 0x014F_8BEC  # sid=0x42d, base=18
DESC_STILL_MAIN      = 0x0150_9CAC  # sid=0x42d, base=12
DESC_STILL_CUSTOM    = 0x0150_9CCC  # sid=0x42d, shares Still Main

DESC_MOVIE_DIRECT1   = 0x014D_E8C4  # sid=0x430, base=12
DESC_MOVIE_DIRECT2   = 0x014D_E8E4  # sid=0x430, shares Movie Direct1
DESC_MOVIE_Q         = 0x014F_8BCC  # sid=0x430, base=18
DESC_MOVIE_MAIN      = 0x0150_9C6C  # sid=0x430, base=12
DESC_MOVIE_CUSTOM    = 0x0150_9C8C  # sid=0x430, shares Movie Main

DESC_RAW_FSIM        = 0x014F_1B9C  # sid=0x67d, base=18

# Stock translation tables
SET_TRANS_42D_PTR_VA = 0x0168_7438
SET_TRANS_430_PTR_VA = 0x0168_7444
SET_TRANS_67D_PTR_VA = 0x0168_7D78
STOCK_TRANS_42D_VA   = 0x014B_8300  # 24 rows * 16 B + terminator
STOCK_TRANS_67D_VA   = 0x014C_58F0  # 18 rows * 16 B + terminator

# Additional IMG6/IMG7 hook sites for r7/r8
MODE_FLAG_VA         = 0x01A7_0054  # 0x2d=Movie, else Still (drive mode lives here too; NOT Playback!)
PLAYBACK_STATE_VA    = 0x01AE_EA58  # u16 == 0x02e9 in Playback / RAW Conversion (verified from 0x01dc96f4)
PLAYBACK_MODE_VAL    = 0x02E9
DIRECT_BANNER_SITE_VA = 0x03AC_5D6C # IMG7 Direct Menu film-sim colored banner switch (bne 0x03ac5ec8)
GET_42D_INACT_VA     = 0x01FC_8A90  # str r0, [fp, #-0x28]; b 0x1fc663c
GET_430_INACT_VA     = 0x01FC_8ACC  # str r0, [fp, #-0x28]; b 0x1fc663c
GET_ACT_RET_VA       = 0x01FC_8B04  # shared active-mode 0x42d/0x430: str r0, [fp, #-0x28]; b 0x1fc663c
GET_42F_STILL_RET_VA = 0x01FC_8B28  # str r0, [fp, #-0x28]; b 0x1fc663c
GET_67D_PNS_VA       = 0x01FC_A030  # cmp r3, #6 (returns 5 for PRO Neg. Std)
UI_GET_GENERIC_VA    = 0x01D9_8618  # b 0x1d98704 (for 0x430 & 0x67d)
RAW_DEV_SET_67D_VA   = 0x01F9_AE14  # cmp r5, #0xd
RAW_DEV_SET_PNS_VA   = 0x01F9_AF68  # writes 6 -> [0x1b1394c+9], b 0x1f9ae54
RAW_DEV_ENTER_SITES  = (0x01DF_6AE0, 0x01E0_2E90, 0x01E0_4D98)  # mov r0, #0x9e
RAW_DEV_STATE_VA     = 0x01B1_394C

# IMG7 code cave layout (verified 100% 0-filled in stock IMG7: 0x03dd81f0..0x03dd9004)
#   [0x03dd81f0, 0x03dd8f8c): sd_cube_loader (3,484 B budget)
#   [0x03dd8f8c, 0x03dd8fc0): relocated M1B XPan aspect-ratio hook (52 B; from 0x03aab250)
#   [0x03dd8fc0, 0x03dd9000): playback FilmMode decode hook (52 B of 64 B; str_rec_lookup moved to SLOT_A)
SD_LOADER_CAVE_VA    = 0x03DD_81F0
SD_LOADER_CAVE_END   = 0x03DD_8F8C  # 3,484 B available
XPAN_ASPECT_SITE_VA  = 0x03AA_B250  # stock `bne 0x03aab29c`, M1B `bne 0x03dd8200`
XPAN_HOOK_CAVE_VA    = 0x03DD_8F8C  # 52 B (0x03dd8f8c..0x03dd8fc0)
LANG_FUNC_VA         = sd.LANG_FUNC_VA
LANG_HOOK_CAVE_VA    = 0x03DD_8FC0  # repurposed: str_rec_lookup now lives in SLOT_A; 64 B free for playback hook
PB_FILM_CAVE_VA      = 0x03DD_8FC0  # 52 B playback FilmMode decoder hook (0x03dd8fc0..0x03dd9000, 64 B available)
PB_FILM_SITE_VA      = 0x0417_CCDC  # IMG7 playback FilmMode decoder default branch `mvn r3, #0`
PB_PRED_CAVE_VA      = 0x03DD_8FF4  # last 12 B of the IMG7 cave: veneer -> SLOT_A predicate hook
PB_PRED_SITE_VA      = 0x03A9_03E8  # IMG7 playback film predicate `push {r4, r5, fp, lr}` (reads [base+0x437])

# ASCII literals & keyword table stored in SLOT_A (zero IMG7 space cost)
SD_LITERALS = {
    "dir_luts":    b"A:\\LUTS\0",
    "pat_all":     b"*.*\0",
    "dir_prefix":  b"A:\\LUTS\\\0",
    "desc_prefix": b"SD /LUTS/\0",
    "ext_list":    b"\x05.cube\0\x04.cub\0\x04.ub~\0\x04.c~b\0\x00",
    "kw_title":    b"TITLE\0",
    "kw_desc":     b"DESCRIPTION\0",
    "kw_desc2":    b"DESC\0",
    "kw_size":     b"LUT_3D_SIZE\0",
    "kw_dmin":     b"DOMAIN_MIN\0",
    "kw_dmax":     b"DOMAIN_MAX\0",
    "kw_irange":   b"LUT_3D_INPUT_RANGE\0",
    "kw_1d_sz":    b"LUT_1D_SIZE\0",
    "kw_1d_ir":    b"LUT_1D_INPUT_RANGE\0",
}
SD_KW_TABLE = (
    # (lit_key, hid, forbid_mask, set_bit)
    ("kw_size",   0, 0x11, 0x01),
    ("kw_dmin",   1, 0x1A, 0x02),
    ("kw_dmax",   2, 0x1C, 0x04),
    ("kw_irange", 3, 0x1E, 0x08),
    ("kw_title",  4, 0x00, 0x00),   # TITLE -> SCRATCH_TITLE (menu name)
    ("kw_desc",   6, 0x00, 0x00),   # DESCRIPTION -> SCRATCH_DESC (menu description)
    ("kw_desc2",  6, 0x00, 0x00),   # DESC alias
    ("kw_1d_sz",  7, 0x00, 0x00),   # hid=7 rejected by loader
    ("kw_1d_ir",  7, 0x00, 0x00),
)


def _build_sd_lit_pool() -> tuple[bytes, dict[str, int]]:
    buf = bytearray()
    offs: dict[str, int] = {}
    for k, v in SD_LITERALS.items():
        offs[k] = len(buf)
        buf.extend(v)
    buf.extend(bytes((-len(buf)) % 4))
    return bytes(buf), offs

DEFAULT_SIM_SPECS = [
    ("NOSTALGIC Neg.", "琥珀色高光"),
    ("REALA ACE",      "忠实的色彩再现，"),
] + [
    (f"CUSTOM LUT {i}", f"SD /LUTS/ slot {i}") for i in range(1, MAX_SD_LUTS + 1)
]
# Official X-M5 Simplified Chinese Line-1 continuations for 2-line native string records
EXTRA_DESC_LINE1 = {
    0: "和丰富的阴影色调",
    1: "硬色调适合多种场景",
}
# Official X-M5 English 3-line descriptions (from FWUP0034_XM5.DAT, used for EN and all non-ZH-CN languages)
EN_DESC_LINES = {
    0: ("Amber tinted highlights", "and rich shadow tone", "for printed photo look"),
    1: ("Faithful color reproduction", "with hard tonality suitable", "for various scenes"),
}
assert len(DEFAULT_SIM_SPECS) == MAX_TOTAL_CUSTOM

asm = sd.asm
pad_nop = sd.pad_nop
_split_contours = sd._split_contours
_fit_contours_to_box = sd._fit_contours_to_box
_poly_contour = sd._poly_contour
_encode_gvff_path = sd._encode_gvff_path


def _rect_contour(x0: float, y0: float, x1: float, y1: float):
    return _poly_contour([(x0, y0), (x0, y1), (x1, y1), (x1, y0)])


def _digit_glyphs() -> dict[str, list]:
    """Crisp vector glyphs (y=0 bottom, y=1 top) for N, R, A, L, 1..9, X."""
    glyphs: dict[str, list] = {}
    glyphs["R"] = [
        _poly_contour([
            (0.05, 0.00), (0.05, 1.00), (0.62, 1.00), (0.84, 0.92), (0.94, 0.72),
            (0.94, 0.57), (0.82, 0.41), (0.67, 0.36), (0.96, 0.00), (0.71, 0.00),
            (0.45, 0.35), (0.28, 0.35), (0.28, 0.00),
        ]),
        _poly_contour([
            (0.28, 0.54), (0.58, 0.54), (0.70, 0.61), (0.70, 0.73), (0.58, 0.81), (0.28, 0.81),
        ]),
    ]
    glyphs["A"] = [
        _poly_contour([
            (0.00, 0.00), (0.37, 1.00), (0.63, 1.00), (1.00, 0.00),
            (0.75, 0.00), (0.66, 0.25), (0.34, 0.25), (0.25, 0.00),
        ]),
        _poly_contour([(0.40, 0.44), (0.60, 0.44), (0.50, 0.77)]),
    ]
    glyphs["L"] = [
        _poly_contour([
            (0.10, 0.00), (0.10, 1.00), (0.34, 1.00), (0.34, 0.20), (0.92, 0.20), (0.92, 0.00),
        ]),
    ]
    glyphs["3"] = [
        _poly_contour([
            (0.12, 0.80), (0.12, 1.00), (0.90, 1.00), (0.90, 0.82), (0.56, 0.58),
            (0.92, 0.40), (0.92, 0.14), (0.72, 0.00), (0.14, 0.00), (0.14, 0.20),
            (0.64, 0.20), (0.70, 0.28), (0.62, 0.42), (0.32, 0.42), (0.32, 0.60),
            (0.62, 0.80),
        ]),
    ]
    glyphs["4"] = [
        _poly_contour([
            (0.58, 0.00), (0.58, 0.24), (0.04, 0.24), (0.04, 0.44), (0.56, 1.00),
            (0.80, 1.00), (0.80, 0.44), (0.96, 0.44), (0.96, 0.24), (0.80, 0.24),
            (0.80, 0.00),
        ]),
        _poly_contour([(0.28, 0.44), (0.58, 0.77), (0.58, 0.44)]),
    ]
    glyphs["5"] = [
        _poly_contour([
            (0.10, 0.44), (0.14, 1.00), (0.90, 1.00), (0.90, 0.80), (0.34, 0.80),
            (0.32, 0.60), (0.72, 0.60), (0.94, 0.42), (0.94, 0.14), (0.74, 0.00),
            (0.12, 0.00), (0.12, 0.20), (0.64, 0.20), (0.70, 0.30), (0.62, 0.42),
            (0.30, 0.42),
        ]),
    ]
    glyphs["6"] = [
        _poly_contour([
            (0.28, 1.00), (0.86, 1.00), (0.86, 0.80), (0.38, 0.80), (0.30, 0.58),
            (0.74, 0.58), (0.94, 0.42), (0.94, 0.14), (0.74, 0.00), (0.26, 0.00),
            (0.08, 0.16), (0.08, 0.78),
        ]),
        _poly_contour([(0.30, 0.20), (0.30, 0.38), (0.68, 0.38), (0.68, 0.20)]),
    ]
    glyphs["7"] = [
        _poly_contour([
            (0.08, 1.00), (0.94, 1.00), (0.94, 0.80), (0.50, 0.00), (0.24, 0.00),
            (0.68, 0.80), (0.08, 0.80),
        ]),
    ]
    glyphs["8"] = [
        _poly_contour([
            (0.26, 1.00), (0.74, 1.00), (0.92, 0.84), (0.92, 0.62), (0.76, 0.52),
            (0.94, 0.38), (0.94, 0.14), (0.74, 0.00), (0.26, 0.00), (0.06, 0.14),
            (0.06, 0.38), (0.24, 0.52), (0.08, 0.62), (0.08, 0.84),
        ]),
        _poly_contour([(0.30, 0.62), (0.30, 0.82), (0.70, 0.82), (0.70, 0.62)]),
        _poly_contour([(0.28, 0.18), (0.28, 0.40), (0.72, 0.40), (0.72, 0.18)]),
    ]
    glyphs["9"] = [
        _poly_contour([
            (0.26, 1.00), (0.74, 1.00), (0.92, 0.84), (0.92, 0.20), (0.72, 0.00),
            (0.14, 0.00), (0.14, 0.20), (0.64, 0.20), (0.70, 0.40), (0.26, 0.40),
            (0.08, 0.56), (0.08, 0.84),
        ]),
        _poly_contour([(0.30, 0.60), (0.30, 0.82), (0.70, 0.82), (0.70, 0.60)]),
    ]
    glyphs["X"] = [
        _poly_contour([
            (0.06, 1.00), (0.32, 1.00), (0.50, 0.68), (0.68, 1.00), (0.94, 1.00),
            (0.64, 0.50), (0.96, 0.00), (0.70, 0.00), (0.50, 0.34), (0.30, 0.00),
            (0.04, 0.00), (0.36, 0.50),
        ]),
    ]
    return glyphs


def synth_film_sim_gvff_12(orig1: bytes) -> list[tuple[tuple[int, int], bytes]]:
    """Synthesize 48 GVFF icons: [Main NN..LX, Direct NN..LX, Q NN..LX, OSD NN..LX]."""
    dir1_off = 0x896C

    def _get(rid: int):
        w, h, _, _, va = struct.unpack_from("<4HI", orig1, dir1_off + rid * 12)
        blob = orig1[va - B1 :]
        info = G.parse(blob)
        return (w, h), blob[: info["bytes"]], info

    _, _, ns_main_info = _get(0x9E4)
    glyphs = _digit_glyphs()
    glyphs["N"] = [_split_contours(ns_main_info["paths"][1])[2]]
    glyphs["1"] = _split_contours(_get(0x02)[2]["paths"][1])
    glyphs["2"] = _split_contours(_get(0x03)[2]["paths"][1])

    labels = [("N", "N"), ("R", "A")] + [(("L", str(i)) if i < 10 else ("L", "X")) for i in range(1, 11)]
    assert len(labels) == MAX_TOTAL_CUSTOM

    surfaces = [
        ("main",   0x9E4, (1, 3, 4, 5, 6), (7.0, -34.6, 24.8, -10.1),  (40.4, -40.0, 53.9, -21.0), False),
        ("direct", 0x7FF, (1, 2, 3, 5),    (6.0, -28.0, 18.0, -10.0),  (23.0, -32.0, 33.0, -18.0), False),
        ("q",      0x8AF, (0, 1, 2, 3, 5), (10.9, -38.0, 31.3, -14.0), (52.9, -46.0, 74.0, -28.0), True),
        ("osd",    0x3AE, (0, 1, 2, 4),    (6.0, -28.0, 18.0, -10.0),  (22.5, -32.5, 33.5, -17.5), False),
    ]

    out: list[tuple[tuple[int, int], bytes]] = []
    for _, tmpl_rid, keep_idxs, left_box, right_box, is_q in surfaces:
        dims, blob, info = _get(tmpl_rid)
        hdr = list(struct.unpack_from("<10I4f", blob))
        paints_bytes = b"".join(bytes.fromhex(v) for v in info["paints"])
        p0 = info["paths"][0]
        p0_bytes = _encode_gvff_path(p0["header"], p0["segments"], p0["coordinates"])

        main_path = info["paths"][2 if is_q else 1]
        main_cs = _split_contours(main_path)
        frame_cmds: list[int] = []
        frame_vals: list[float] = []
        for idx in keep_idxs:
            cm, co = main_cs[idx]
            frame_cmds.extend(cm)
            frame_vals.extend(co)

        for lc, rc in labels:
            l_cmds, l_vals = _fit_contours_to_box(glyphs[lc], *left_box)
            r_cmds, r_vals = _fit_contours_to_box(glyphs[rc], *right_box)
            if is_q:
                p1_bytes = _encode_gvff_path(info["paths"][1]["header"], r_cmds, r_vals)
                p2_bytes = _encode_gvff_path(main_path["header"], frame_cmds + l_cmds, frame_vals + l_vals)
                ob = struct.pack("<10I4f", *hdr) + paints_bytes + p0_bytes + p1_bytes + p2_bytes
            else:
                p1_bytes = _encode_gvff_path(main_path["header"], frame_cmds + l_cmds + r_cmds, frame_vals + l_vals + r_vals)
                ob = struct.pack("<10I4f", *hdr) + paints_bytes + p0_bytes + p1_bytes
            parsed = G.parse(ob)
            assert ob[:4] == b"GVFF" and parsed["bytes"] == len(ob), (dims, lc + rc, parsed["bytes"], len(ob))
            out.append((dims, ob))
    assert len(out) == 4 * MAX_TOTAL_CUSTOM
    return out


def assemble_hyb2_r7_stub() -> bytes:
    """Assemble Cortex-A7 (0 NEON, 0 VFP) HYB2 stub zeroing the full 32 B control block."""
    buf = bytearray(sd.assemble_hyb2_lut_stub())
    # Verify exact bytes of r6 clean_slot_a section inside hyb2_verify_patch before patching
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    # Locate `movw r0, #0x7fc0; movt r0, #0xe8; mov r1, #0; str r1, [r0]; add r1, r0, #32; bl 0x20690`
    pat = asm(f"""
        movw r0, #{CTRL_BASE_VA & 0xFFFF}
        movt r0, #{CTRL_BASE_VA >> 16}
        mov  r1, #0
        str  r1, [r0]
        add  r1, r0, #32
        bl   0x20690
    """, 0x20400)
    # Find the exact sequence ignoring bl pc-relative offset (search first 16 bytes)
    pos = buf.find(pat[:16], 0x400, 0x5C0)
    assert pos > 0, "clean_slot_a marker not found in HYB2 stub"
    va_pos = HYB2_STUB_BASE + pos
    orig_seq = asm(f"""
        movw r0, #{CTRL_BASE_VA & 0xFFFF}
        movt r0, #{CTRL_BASE_VA >> 16}
        mov  r1, #0
        str  r1, [r0]
        add  r1, r0, #32
        bl   0x20690
    """, va_pos)
    assert bytes(buf[pos : pos + len(orig_seq)]) == orig_seq, "unexpected clean_slot_a bytes"
    # Note: we must also preserve everything after `bl 0x20690` (shift nothing! Jump to tiny helper in stub padding at 0x6D0)
    helper_off = 0x6D0
    helper_va = HYB2_STUB_BASE + helper_off
    assert buf[helper_off : helper_off + 0x2C] == b"\x00\xf0\x20\xe3" * 11, "stub padding 0x6d0 not NOPs"
    helper_code = pad_nop(asm("""
        mov   r1, #0
        add   ip, r0, #36
      zloop:
        str   r1, [r0], #4
        cmp   r0, ip
        blo   zloop
        mov   r1, ip
        sub   r0, ip, #36
        b     0x20690
    """, helper_va), 0x2C)
    assert len(helper_code) == 0x2C
    buf[helper_off : helper_off + len(helper_code)] = helper_code
    # Replace only `str r1, [r0]; add r1, r0, #32` -> `nop; bl helper_va` (keeping exact length!)
    patch_va = va_pos + 12
    buf[pos + 12 : pos + 20] = asm(f"bl {helper_va:#x}; nop", patch_va)
    # Remove the trailing `bl 0x20690`? Wait: helper ends with `b 0x20690` which returns to lr!
    # So replace `str r1, [r0]` (at +12), `add r1, r0, #32` (at +16), `bl 0x20690` (at +20) with `nop; nop; bl helper_va`!
    buf[pos + 12 : pos + 24] = asm(f"nop; nop; bl {helper_va:#x}", patch_va)
    # Verify 0 NEON/VFP instructions across entire stub
    assert not any(
        i.mnemonic.startswith("v")
        for k in range(0, len(buf), 4)
        for i in cs.disasm(bytes(buf[k : k + 4]), HYB2_STUB_BASE + k)
    )
    return bytes(buf)


def extract_xm5_banners_and_synth_lut(root: Path, orig1: bytes) -> list[tuple[tuple[int, int], bytes]]:
    """Extract verbatim X-M5 NN/RA 350x68 GVFF banners + synthesize Cinema Slate-Teal LUT banner (6 total)."""
    import unpack_xm5 as uxm5

    xm5_path = root / "firmware" / "FWUP0034_XM5.DAT"
    xm5_raw = xm5_path.read_bytes()
    assert hashlib.sha256(xm5_raw).hexdigest() == (
        "0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c"
    )
    data = xm5_raw.translate(uxm5.COMPLEMENT)
    native = 0x2BC
    at = native + 0x640000 + 0x50
    slot3 = None
    for _ in range(32):
        fields = [uxm5.u64(data, at + j * 8) for j in range(8)]
        if fields[0] in (0xFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            break
        if fields[0] == 3:
            rec_start = native + fields[5]
            _, tot, _, chk, mth = struct.unpack_from("<5I", data, rec_start)
            assert chk == 0x4000 and mth == 4
            slot3 = uxm5.decode_lz_fast(data[rec_start : rec_start + tot])
            break
        at += 64
    assert slot3 is not None, "X-M5 slot 3 not found"

    out: list[tuple[tuple[int, int], bytes]] = []
    for off, exp_len, tag in (
        (0x370130, 824, "NN_norm"),
        (0x370468, 952, "NN_night"),
        (0x370D90, 696, "RA_norm"),
        (0x371048, 788, "RA_night"),
    ):
        blob = bytes(slot3[off : off + exp_len])
        info = G.parse(blob)
        assert blob[:4] == b"GVFF" and info["bytes"] == exp_len, (tag, info["bytes"], exp_len)
        out.append(((350, 68), blob))

    # Synthesize LUT_BANNER_NORM from stock 0xff000120 (Classic Chrome 350x68, 4 solid paints, 568 B)
    dir1_off = 0x896C
    w, h, _, _, va = struct.unpack_from("<4HI", orig1, dir1_off + 0x120 * 12)
    assert (w, h) == (350, 68)
    lut_norm = bytearray(orig1[va - B1 : va - B1 + 568])
    ln_info = G.parse(bytes(lut_norm))
    assert ln_info["bytes"] == 568 and len(ln_info["paints"]) == 4 and ln_info["gradient_count"] == 0
    new_rgba = (
        (229, 229, 229, 1.0),  # paint[0]: top-left silver-white accent square
        (0,   152, 188, 1.0),  # paint[1]: crisp cinema cyan-teal top bar
        (24,   52,  96, 1.0),  # paint[2]: deep cinema navy bottom bar
        (216, 222, 228, 1.0),  # paint[3]: cool silver-gray main body
    )
    for pi, (r, g, b, a) in enumerate(new_rgba):
        p_off = 56 + pi * 36
        assert bytes(lut_norm[p_off : p_off + 36]) == bytes.fromhex(ln_info["paints"][pi])
        struct.pack_into("<4f", lut_norm, p_off + 8, r / 255.0, g / 255.0, b / 255.0, a)
    assert G.parse(bytes(lut_norm))["bytes"] == len(lut_norm)
    out.append(((350, 68), bytes(lut_norm)))

    # LUT_BANNER_NIGHT from stock 0xff000121 (night-vision red 350x68, 568 B, exact stock palette)
    w, h, _, _, va = struct.unpack_from("<4HI", orig1, dir1_off + 0x121 * 12)
    assert (w, h) == (350, 68)
    lut_night = bytes(orig1[va - B1 : va - B1 + 568])
    assert lut_night[:4] == b"GVFF" and G.parse(lut_night)["bytes"] == len(lut_night)
    out.append(((350, 68), lut_night))

    assert len(out) == 6
    return out


def build_r7_ram_base(raw_stock: bytes, root: Path) -> tuple[dict[int, bytes], dict[int, bytes], bytearray, dict]:
    """Build M1B base + r7 SLOT_A (NN/RA + 7 dynamic menus + 2 trans tables + 24 strings + 57 GVFF icons)."""
    origs, m1b = hyb2.build_xpan_ram_images(raw_stock)
    stock_view = raw_stock.translate(sd.packer.COMPLEMENT)
    slot3_desc = None
    for d_off in range(0x1402D8, 0x140420, 36):
        fields = struct.unpack_from("<9I", stock_view, d_off)
        if fields[0] == 3:
            slot3_desc = fields
            break
    assert slot3_desc is not None and slot3_desc[:7] == (
        3, B3, SLOT3_TEXT_LEN, SLOT3_BSS_BASE, SLOT3_BSS_LEN, SLOT3_FLASH_OFF, SLOT3_FLASH_CAP,
    ), slot3_desc
    slot3_start = sd.packer.NATIVE + SLOT3_FLASH_OFF
    orig3 = bytes(stock_view[slot3_start : slot3_start + SLOT3_TEXT_LEN])
    origs[3] = orig3
    orig1, orig5 = origs[1], origs[5]
    img1 = bytearray(orig1)  # 100% stock IMG1
    img5 = bytearray(m1b[5])
    img6 = bytearray(m1b[6])
    img7 = bytearray(m1b[7])

    slot_a = bytearray(SLOT_A_GVFF_OFF)  # grows dynamically for GVFF blobs, then donor ISP data

    # 1. Built-in X-M5 NN [0] & RA [1] 32 KiB 3D LUTs (constrained least squares projection via xm5_grid)
    ident_lut = lut_tools.make_identity_lut16()
    stock_lut0 = orig5[sd.STOCK_LUT0_VA - B5 : sd.STOCK_LUT0_VA - B5 + lut_tools.LUT16_BYTES]
    assert ident_lut == stock_lut0
    donor = (root / "unpacked_xm5" / "xm5_slot6.bin").read_bytes()
    donor_sha = hashlib.sha256(donor).hexdigest()
    assert donor_sha == "70086620a48c647ef1dbb55d713e4df37918c5965a85bf367ae9494fa195b788"
    lut_nn = lut_tools.extract_xm5_lut16(donor, sd.XM5_LUT_NN_VA)
    lut_ra = lut_tools.extract_xm5_lut16(donor, sd.XM5_LUT_RA_VA)
    assert lut_nn != lut_ra and ident_lut not in (lut_nn, lut_ra)
    slot_a[0x0000 : 0x8000] = lut_nn
    slot_a[0x8000 : 0x10000] = lut_ra
    lut_sources: dict = {
        "donor_sha256": donor_sha,
        "slot2_nn": f"X-M5 v1.30 [2] @ {sd.XM5_LUT_NN_VA:#010x} 17^3 -> 16^3 trilinear",
        "slot3_ra": f"X-M5 v1.30 [3] @ {sd.XM5_LUT_RA_VA:#010x} 17^3 -> 16^3 trilinear",
        "slot2_sha256": hashlib.sha256(lut_nn).hexdigest(),
        "slot3_sha256": hashlib.sha256(lut_ra).hexdigest(),
        "sd_runtime_pool": f"A:\\LUTS\\*.cube (max {MAX_SD_LUTS} files) -> {SD_LUT_POOL_VA:#x}..{SD_LUT_POOL_VA + MAX_SD_LUTS * 0x8000:#x}",
    }
    import xm5_grid
    xm5_grid.project(root, slot_a, lut_sources)

    # 2. Relocate & pre-allocate all 7 Film Sim menu tables (each has base + 12 rows, initially terminated at base + 2!)
    tbl_cur = SLOT_A_TBL_OFF
    menu_meta: list[tuple[int, int, int]] = []  # (keys_va, base_count, first_custom_key)
    new_ptrs: dict[int, tuple[int, int]] = {}

    def _relocate(desc_va: int, mode: str) -> tuple[int, int]:
        """mode in {'still_direct', 'still_q', 'still_main', 'movie_direct', 'movie_q', 'movie_main', 'raw_dev'}."""
        nonlocal tbl_cur
        words = struct.unpack_from("<8I", orig5, desc_va - B5)
        keys_va, rows_va = words[5], words[6]
        keys_entries: list[tuple[int, int]] = []
        rows_entries: list[bytes] = []
        i = 0
        tmpl_idx = -1
        target_key = 5 if mode == "raw_dev" else 12
        while True:
            k, sub = struct.unpack_from("<2I", orig5, keys_va - B5 + i * 8)
            if k == 0x7FFF_FFFE:
                break
            keys_entries.append((k, sub))
            rows_entries.append(bytes(orig5[rows_va - B5 + i * 48 : rows_va - B5 + (i + 1) * 48]))
            if k == target_key:
                tmpl_idx = i
            i += 1
        assert tmpl_idx >= 0, f"template key {target_key} not found in {hex(desc_va)}"
        base_count = len(keys_entries)
        tmpl_row = rows_entries[tmpl_idx]
        first_key = 18 if mode == "raw_dev" else 25

        for sim_i in range(MAX_TOTAL_CUSTOM):
            name_rid = STR_NAME_BASE_RID + sim_i
            desc_rid = STR_DESC_BASE_RID + sim_i
            # Initial keys: NN & RA enabled (base_count + 2); L1..L10 terminated at runtime until SD scan runs!
            if sim_i < 2:
                keys_entries.append((first_key + sim_i, 0))
            elif sim_i == 2:
                keys_entries.append((0x7FFF_FFFE, 0))
            else:
                keys_entries.append((0, 0))
            nr = bytearray(tmpl_row)
            if mode == "raw_dev":
                struct.pack_into("<I", nr, 1 * 4, FILM_SIM_GVFF_BASE + MAX_TOTAL_CUSTOM + sim_i)
                struct.pack_into("<I", nr, 3 * 4, STR_RAW_NAME_BASE_RID + sim_i)
            elif mode.endswith("_q"):
                struct.pack_into("<I", nr, 4 * 4, FILM_SIM_GVFF_BASE + 2 * MAX_TOTAL_CUSTOM + sim_i)
            else:
                struct.pack_into("<I", nr, 2 * 4, name_rid)
                struct.pack_into("<I", nr, 3 * 4, desc_rid)
                struct.pack_into("<I", nr, 7 * 4, name_rid)
                if mode.endswith("_main"):
                    struct.pack_into("<I", nr, 1 * 4, FILM_SIM_GVFF_BASE + sim_i)
                struct.pack_into("<I", nr, 4 * 4, FILM_SIM_GVFF_BASE + MAX_TOTAL_CUSTOM + sim_i)
                struct.pack_into("<I", nr, 6 * 4, FILM_SIM_GVFF_BASE + 3 * MAX_TOTAL_CUSTOM + sim_i)
            rows_entries.append(bytes(nr))
        keys_entries.append((0x7FFF_FFFE, 0))  # safety final terminator at slot base + 12

        keys_blob = b"".join(struct.pack("<2I", k, s) for k, s in keys_entries)
        rows_blob = b"".join(rows_entries)
        new_keys_va = SLOT_A_BASE + tbl_cur
        slot_a[tbl_cur : tbl_cur + len(keys_blob)] = keys_blob
        tbl_cur = (tbl_cur + len(keys_blob) + 3) & ~3
        new_rows_va = SLOT_A_BASE + tbl_cur
        slot_a[tbl_cur : tbl_cur + len(rows_blob)] = rows_blob
        tbl_cur = (tbl_cur + len(rows_blob) + 3) & ~3
        assert tbl_cur <= SLOT_A_STR_OFF, f"menu tables overflowed: {hex(tbl_cur)}"
        menu_meta.append((new_keys_va, base_count, first_key))
        return new_keys_va, new_rows_va

    new_ptrs[DESC_STILL_DIRECT] = _relocate(DESC_STILL_DIRECT, "still_direct")
    new_ptrs[DESC_STILL_Q]      = _relocate(DESC_STILL_Q,      "still_q")
    s_main                      = _relocate(DESC_STILL_MAIN,   "still_main")
    new_ptrs[DESC_STILL_MAIN]   = s_main
    new_ptrs[DESC_STILL_CUSTOM] = s_main

    m_dir                       = _relocate(DESC_MOVIE_DIRECT1, "movie_direct")
    new_ptrs[DESC_MOVIE_DIRECT1] = m_dir
    new_ptrs[DESC_MOVIE_DIRECT2] = m_dir
    new_ptrs[DESC_MOVIE_Q]      = _relocate(DESC_MOVIE_Q,       "movie_q")
    m_main                      = _relocate(DESC_MOVIE_MAIN,    "movie_main")
    new_ptrs[DESC_MOVIE_MAIN]   = m_main
    new_ptrs[DESC_MOVIE_CUSTOM] = m_main

    new_ptrs[DESC_RAW_FSIM]     = _relocate(DESC_RAW_FSIM,      "raw_dev")
    assert len(menu_meta) == 7

    # 2b. Relocate & extend both setting translation tables (0x042d/0x0430 and 0x067d)
    st42d = orig5[STOCK_TRANS_42D_VA - B5 : STOCK_TRANS_42D_VA - B5 + 24 * 16]
    assert struct.unpack_from("<4I", orig5, STOCK_TRANS_42D_VA - B5 + 24 * 16) == (0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)
    r12 = st42d[12 * 16 : 13 * 16]
    assert struct.unpack("<4I", r12) == (0xD, 0x6, 0xB, 0x5)
    t42d_blob = st42d + (r12 * 13) + struct.pack("<4I", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)  # covers keys 24..36
    trans_42d_va = SLOT_A_BASE + tbl_cur
    slot_a[tbl_cur : tbl_cur + len(t42d_blob)] = t42d_blob
    tbl_cur = (tbl_cur + len(t42d_blob) + 3) & ~3

    st67d = orig5[STOCK_TRANS_67D_VA - B5 : STOCK_TRANS_67D_VA - B5 + 18 * 16]
    assert struct.unpack_from("<4I", orig5, STOCK_TRANS_67D_VA - B5 + 18 * 16) == (0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)
    r5 = st67d[5 * 16 : 6 * 16]
    assert struct.unpack("<4I", r5) == (0x7FFFFFFE, 0x7FFFFFFE, 0x6, 0x7FFFFFFE)
    t67d_blob = st67d + (r5 * MAX_TOTAL_CUSTOM) + struct.pack("<4I", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)  # covers keys 18..29
    trans_67d_va = SLOT_A_BASE + tbl_cur
    slot_a[tbl_cur : tbl_cur + len(t67d_blob)] = t67d_blob
    tbl_cur = (tbl_cur + len(t67d_blob) + 3) & ~3

    # 2c. Write 7-entry MENU_META_TBL ({keys_va, base_count, first_custom_key} * 7)
    menu_meta_va = SLOT_A_BASE + tbl_cur
    meta_blob = b"".join(struct.pack("<3I", kva, bc, fk) for kva, bc, fk in menu_meta)
    slot_a[tbl_cur : tbl_cur + len(meta_blob)] = meta_blob
    tbl_cur = (tbl_cur + len(meta_blob) + 3) & ~3

    # 2d. Write SD loader ASCII literal pool + 7-entry keyword table into SLOT_A
    sd_lit_bytes, sd_lit_offs = _build_sd_lit_pool()
    sd_lit_va = SLOT_A_BASE + tbl_cur
    slot_a[tbl_cur : tbl_cur + len(sd_lit_bytes)] = sd_lit_bytes
    tbl_cur = (tbl_cur + len(sd_lit_bytes) + 3) & ~3

    sd_kw_tbl_va = SLOT_A_BASE + tbl_cur
    kw_blob = b"".join(struct.pack("<HBBBB", sd_lit_offs[k], hid, fm, sb, 0) for k, hid, fm, sb in SD_KW_TABLE)
    slot_a[tbl_cur : tbl_cur + len(kw_blob)] = kw_blob
    tbl_cur = (tbl_cur + len(kw_blob) + 3) & ~3
    assert tbl_cur <= SLOT_A_STR_OFF, f"tables + meta + sd_lit overflowed: {hex(tbl_cur)}"

    # 3. Default UTF-16LE strings (0x0cd4..0x0cdf names, 0x0ce0..0x0ceb descs; 0x40 B stride)
    for idx, (name_txt, desc_txt) in enumerate(DEFAULT_SIM_SPECS):
        nb = (name_txt + "\0").encode("utf-16le")
        db = (desc_txt + "\0").encode("utf-16le")
        assert len(nb) <= 0x40 and len(db) <= 0x40
        n_off = SLOT_A_STR_OFF + idx * 0x40
        d_off = SLOT_A_STR_OFF + (MAX_TOTAL_CUSTOM + idx) * 0x40
        slot_a[n_off : n_off + len(nb)] = nb
        slot_a[d_off : d_off + len(db)] = db

    # 4. 57-entry GVFF directory (9 XPan + 48 Film Sim icons) relocated into SLOT_A
    # Relocate both the 4 IMG1 XPan icons AND the 2 M1B IMG7 XPan icons living inside [0x03dd81f0, 0x03dd9004)!
    gvff_dir = bytearray()
    gvff_relocated = 0
    for i in range(9):
        ent_va = sd.GVFF_DIR_NEW_VA + i * 12
        w, h, f1, f2, ptr = struct.unpack_from("<4HI", img7, ent_va - B7)
        if 0x001E_0000 <= ptr < 0x0080_0000:
            src_slice = m1b[1][ptr - B1 :]
            info = G.parse(src_slice)
            blob = src_slice[: info["bytes"]]
            assert blob[:4] == b"GVFF"
            ptr = SLOT_A_BASE + len(slot_a)
            slot_a.extend(blob)
            slot_a.extend(bytes((-len(slot_a)) % 4))
            gvff_relocated += 1
        elif 0x03DD_81F0 <= ptr < 0x03DD_9004:
            src_slice = m1b[7][ptr - B7 :]
            info = G.parse(src_slice)
            blob = src_slice[: info["bytes"]]
            assert blob[:4] == b"GVFF"
            ptr = SLOT_A_BASE + len(slot_a)
            slot_a.extend(blob)
            slot_a.extend(bytes((-len(slot_a)) % 4))
            gvff_relocated += 1
        gvff_dir += struct.pack("<4HI", w, h, f1, f2, ptr)
    assert gvff_relocated == 6, gvff_relocated

    film_icons = synth_film_sim_gvff_12(orig1)
    for (w, h), blob in film_icons:
        ptr = SLOT_A_BASE + len(slot_a)
        slot_a.extend(blob)
        slot_a.extend(bytes((-len(slot_a)) % 4))
        gvff_dir += struct.pack("<4HI", w, h, 1, 0, ptr)

    banner_gvffs = extract_xm5_banners_and_synth_lut(root, orig1)
    for (w, h), blob in banner_gvffs:
        ptr = SLOT_A_BASE + len(slot_a)
        slot_a.extend(blob)
        slot_a.extend(bytes((-len(slot_a)) % 4))
        gvff_dir += struct.pack("<4HI", w, h, 1, 0, ptr)

    assert len(gvff_dir) == (9 + 4 * MAX_TOTAL_CUSTOM + 6) * 12
    assert len(gvff_dir) <= (SLOT_A_GVFF_OFF - SLOT_A_GVFF_DIR_OFF)
    slot_a[SLOT_A_GVFF_DIR_OFF : SLOT_A_GVFF_DIR_OFF + len(gvff_dir)] = gvff_dir

    # 4b. Allocate 18 Direct Menu 350x68 banner widget structs (3 clusters x 6 widgets x 84 B = 1,512 B)
    slot_a.extend(bytes((-len(slot_a)) % 4))
    banner_widgets: dict[str, int] = {}
    for cl_name, tmpl_va, _ in BANNER_CLUSTER_TEMPLATES:
        tmpl = bytes(origs[7][tmpl_va - B7 : tmpl_va - B7 + BANNER_WIDGET_SIZE])
        assert struct.unpack_from("<I", tmpl, 4)[0] == 0xFF00_0132, (cl_name, hex(tmpl_va))
        cl_base = SLOT_A_BASE + len(slot_a)
        for bi in range(6):
            wbuf = bytearray(tmpl)
            struct.pack_into("<I", wbuf, 4, BANNER_GVFF_BASE + bi)
            slot_a.extend(wbuf)
        banner_widgets[cl_name] = cl_base

    # 4c. Build native 8B string records + 12B line entries (2-line NN/RA descs + L1..L10 + XPan)
    slot_a.extend(bytes((-len(slot_a)) % 4))
    desc_line1_vas: dict[int, int] = {}
    for idx, txt in sorted(EXTRA_DESC_LINE1.items()):
        tb = (txt + "\0").encode("utf-16le")
        desc_line1_vas[idx] = SLOT_A_BASE + len(slot_a)
        slot_a.extend(tb)
        slot_a.extend(bytes((-len(slot_a)) % 4))

    def _emit_line(utf16_va: int, flag: int = 0) -> int:
        va = SLOT_A_BASE + len(slot_a)
        slot_a.extend(struct.pack("<Ihhhh", utf16_va, 100, 100, flag, 0))
        return va

    name_line_vas = [_emit_line(SLOT_A_BASE + SLOT_A_STR_OFF + i * 0x40) for i in range(MAX_TOTAL_CUSTOM)]
    desc_line_vas: list[int] = []
    for i in range(MAX_TOTAL_CUSTOM):
        l0_va = SLOT_A_BASE + SLOT_A_STR_OFF + (MAX_TOTAL_CUSTOM + i) * 0x40
        l_va = _emit_line(l0_va)
        if i in desc_line1_vas:
            _emit_line(desc_line1_vas[i])  # contiguous line[1] entry right after line[0]
        desc_line_vas.append(l_va)
    xpan_line_vas = [_emit_line(sd.XPAN_STR_VA + i * 0x20) for i in range(3)]

    fsim_str_recs_va = SLOT_A_BASE + len(slot_a)
    for i in range(MAX_TOTAL_CUSTOM):
        slot_a.extend(struct.pack("<hBBI", 340, 1, 0, name_line_vas[i]))
    for i in range(MAX_TOTAL_CUSTOM):
        nlines = 2 if i in desc_line1_vas else 1
        slot_a.extend(struct.pack("<hBBI", 400, nlines, 0, desc_line_vas[i]))

    xpan_str_recs_va = SLOT_A_BASE + len(slot_a)
    for i in range(3):
        slot_a.extend(struct.pack("<hBBI", 340, 1, 0, xpan_line_vas[i]))

    # 12 right-aligned RAW Conversion names (0x0109..0x0114: flag=2, max_w=440, sharing dynamic UTF-16LE buffers)
    raw_name_line_vas = [_emit_line(SLOT_A_BASE + SLOT_A_STR_OFF + i * 0x40, flag=2) for i in range(MAX_TOTAL_CUSTOM)]
    raw_name_str_recs_va = SLOT_A_BASE + len(slot_a)
    for i in range(MAX_TOTAL_CUSTOM):
        slot_a.extend(struct.pack("<hBBI", 440, 1, 0, raw_name_line_vas[i]))

    # 4-entry string range tables for language-aware str_rec_lookup (2 x 48 B: +0 ZH-CN, +48 EN/fallback)
    en_desc_line_vas: dict[int, int] = {}
    for idx, lines in sorted(EN_DESC_LINES.items()):
        utf16_vas: list[int] = []
        for txt in lines:
            tb = (txt + "\0").encode("utf-16le")
            utf16_vas.append(SLOT_A_BASE + len(slot_a))
            slot_a.extend(tb)
            slot_a.extend(bytes((-len(slot_a)) % 4))
        first_va = 0
        for li, uva in enumerate(utf16_vas):
            lva = _emit_line(uva)
            if li == 0:
                first_va = lva
        en_desc_line_vas[idx] = first_va

    fsim_str_recs_en_va = SLOT_A_BASE + len(slot_a)
    for i in range(MAX_TOTAL_CUSTOM):
        slot_a.extend(struct.pack("<hBBI", 340, 1, 0, name_line_vas[i]))
    for i in range(MAX_TOTAL_CUSTOM):
        if i in en_desc_line_vas:
            slot_a.extend(struct.pack("<hBBI", 400, len(EN_DESC_LINES[i]), 0, en_desc_line_vas[i]))
        else:
            slot_a.extend(struct.pack("<hBBI", 400, 1, 0, desc_line_vas[i]))

    str_range_tbl_va = SLOT_A_BASE + len(slot_a)
    # +0: ZH-CN
    slot_a.extend(struct.pack("<3I", STR_NAME_BASE_RID, STR_COUNT - 1, fsim_str_recs_va))
    slot_a.extend(struct.pack("<3I", 0x0400, 2, xpan_str_recs_va))
    slot_a.extend(struct.pack("<3I", STR_RAW_NAME_BASE_RID, MAX_TOTAL_CUSTOM - 1, raw_name_str_recs_va))
    slot_a.extend(struct.pack("<3I", 0, 0, 0))
    # +48: EN / all other languages (ASCII, renders cleanly under every Latin/CJK font bank)
    slot_a.extend(struct.pack("<3I", STR_NAME_BASE_RID, STR_COUNT - 1, fsim_str_recs_en_va))
    slot_a.extend(struct.pack("<3I", 0x0400, 2, xpan_str_recs_va))
    slot_a.extend(struct.pack("<3I", STR_RAW_NAME_BASE_RID, MAX_TOTAL_CUSTOM - 1, raw_name_str_recs_va))
    slot_a.extend(struct.pack("<3I", 0, 0, 0))

    # Language-aware str_rec_lookup (was in the IMG7 .text cave at 0x03dd8fc0; moved into SLOT_A so the
    # reclaimed cave space can host the playback FilmMode decode hook, see isp_overlay.py).
    slot_a.extend(bytes((-len(slot_a)) % 4))
    str_rec_lookup_va = SLOT_A_BASE + len(slot_a)
    str_rec_lookup = asm(f"""
        movw    r1, #{LANG_ID_VA & 0xFFFF}
        movt    r1, #{LANG_ID_VA >> 16}
        ldrb    r1, [r1]
        cmp     r1, #{LANG_ID_ZH_CN}
        movw    r3, #{str_range_tbl_va & 0xFFFF}
        movt    r3, #{str_range_tbl_va >> 16}
        addne   r3, r3, #48
      str_loop:
        ldmia   r3!, {{r1, r2, ip}}
        cmp     r1, #0
        moveq   r0, #0
        bxeq    lr
        sub     r1, r0, r1
        cmp     r1, r2
        addls   r0, ip, r1, lsl #3
        bxls    lr
        b       str_loop
    """, str_rec_lookup_va)
    assert len(str_rec_lookup) == 64 and len(str_rec_lookup) <= 0x40, len(str_rec_lookup)
    slot_a.extend(str_rec_lookup)

    # Shared GVFF lookup helper (SLOT_A): resolves a GVFF id to its 16-byte directory entry address
    # (r3, or 0 when out of range).  Same semantics as the stock IMG7 implementations at
    # 0x03da63cc/6428/6484/64e0 plus one playback feature: while the playback film index at
    # [[0x018d3a34]+0x437] is one of our custom indices 16..27, any stock 36x36 film badge id
    # (0xff0003a9..0xff0003ba) resolves to our matching 36x36 OSD badge (0xff000ef2+k).
    dir_adj = (SLOT_A_BASE + SLOT_A_GVFF_DIR_OFF) - 12
    gvff_lookup_va = SLOT_A_BASE + len(slot_a)
    gvff_lookup = asm(f"""
        add     r3, r0, #0x1000000
        movw    r2, #{GVFF_MAX_EXT_ID:#x}
        cmp     r3, r2
        bhi     gl_invalid
        movw    r2, #{PB_BADGE_STOCK_FIRST:#x}
        sub     r2, r3, r2
        cmp     r2, #{PB_BADGE_STOCK_COUNT - 1:#x}
        bhi     gl_dir
        movw    r1, #0x3a34
        movt    r1, #0x18d
        ldr     r1, [r1]
        movw    r2, #0x437
        ldrsb   r2, [r1, r2]
        sub     r2, r2, #{PB_CUSTOM_INDEX_BASE}
        cmp     r2, #{MAX_TOTAL_CUSTOM - 1:#x}
        bhi     gl_dir
        add     r3, r2, #{(PB_OSD_GVFF_BASE & 0xFFFFFF) - 0xEC4:#x}
        b       gl_use_ext
      gl_dir:
        movw    r2, #0xec4
        cmp     r3, r2
        bhi     gl_ext
        beq     gl_special
        movw    r1, #0x896c
        movt    r1, #0x1e
        b       gl_done
      gl_special:
        movw    r1, #0xfec0
        movt    r1, #0x73
        mov     r3, #0
        b       gl_done
      gl_ext:
        sub     r3, r3, r2
      gl_use_ext:
        movw    r1, #{(dir_adj) & 0xFFFF}
        movt    r1, #{(dir_adj) >> 16}
      gl_done:
        movw    r2, #12
        mla     r3, r2, r3, r1
        bx      lr
      gl_invalid:
        mov     r3, #0
        bx      lr
    """, gvff_lookup_va)
    slot_a.extend(gvff_lookup)
    slot_a.extend(bytes((-len(slot_a)) % 4))

    # Align end of static UI/GVFF section to 64 B before donor ISP data
    slot_a.extend(bytes((-len(slot_a)) % 64))
    assert SLOT_A_BASE + len(slot_a) < SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(slot_a))

    # 5. Patch IMG5 menu descriptors + translation table pointers + Slot 6/7 skip
    for desc_va, (k_va, r_va) in new_ptrs.items():
        img5[desc_va + 20 - B5 : desc_va + 28 - B5] = struct.pack("<2I", k_va, r_va)

    assert struct.unpack_from("<I", orig5, SET_TRANS_42D_PTR_VA - B5)[0] == STOCK_TRANS_42D_VA
    assert struct.unpack_from("<I", orig5, SET_TRANS_430_PTR_VA - B5)[0] == STOCK_TRANS_42D_VA
    assert struct.unpack_from("<I", orig5, SET_TRANS_67D_PTR_VA - B5)[0] == STOCK_TRANS_67D_VA
    struct.pack_into("<I", img5, SET_TRANS_42D_PTR_VA - B5, trans_42d_va)
    struct.pack_into("<I", img5, SET_TRANS_430_PTR_VA - B5, trans_42d_va)
    struct.pack_into("<I", img5, SET_TRANS_67D_PTR_VA - B5, trans_67d_va)

    assert bytes(img5[sd.SLOT6_UNPACK_VA - B5 : sd.SLOT6_UNPACK_VA - B5 + 8]) == asm(
        "push {r4, r5, r6, r7, r8, fp, lr}; add fp, sp, #0x18", sd.SLOT6_UNPACK_VA
    )
    code6 = asm("mov r0, #0; bx lr", sd.SLOT6_UNPACK_VA)
    img5[sd.SLOT6_UNPACK_VA - B5 : sd.SLOT6_UNPACK_VA - B5 + len(code6)] = code6

    assert bytes(img5[sd.SLOT7_SKIP_VA - B5 : sd.SLOT7_SKIP_VA - B5 + 8]) == asm(
        "bl 0x0129bab0; cmp r0, #0", sd.SLOT7_SKIP_VA
    )
    code7 = asm(f"mov r4, #0; b {sd.SLOT7_RESUME_VA:#x}", sd.SLOT7_SKIP_VA)
    img5[sd.SLOT7_SKIP_VA - B5 : sd.SLOT7_SKIP_VA - B5 + len(code7)] = code7

    # 6. Patch IMG7 GVFF lookups & guards (0x0ecd -> 0x0efd)
    for entry_va, load_reg, load_ins in [
        (sd.GVFF_GET_W_VA,    "r0", "ldrh r0, [r3]"),
        (sd.GVFF_GET_H_VA,    "r0", "ldrh r0, [r3, #2]"),
        (sd.GVFF_GET_KIND_VA, "r0", "ldrb r0, [r3, #4]"),
        (sd.GVFF_GET_PTR_VA,  "r0", "ldr r0, [r3, #8]"),
    ]:
        mnem, _, ops = load_ins.partition(" ")
        cond_load = mnem + "ne " + ops
        stub = pad_nop(asm(f"""
            push {{lr}}
            movw r12, #{gvff_lookup_va & 0xFFFF}
            movt r12, #{gvff_lookup_va >> 16}
            blx  r12
            pop  {{lr}}
            cmp  r3, #0
            {cond_load}
            moveq r0, #0
            bx lr
        """, entry_va), 92)
        img7[entry_va - B7 : entry_va - B7 + len(stub)] = stub
    for ga in sd.GVFF_GUARD_SITES:
        reg = (struct.unpack_from("<I", img7, ga - B7)[0] >> 12) & 15
        ins = asm(f"movw r{reg}, #{GVFF_MAX_EXT_ID:#x}", ga)
        img7[ga - B7 : ga - B7 + 4] = ins

    # 7. Clear reclaimed M1B IMG7 region [0x03dd81f0, 0x03dd9000) and relocate M1B XPan aspect hook ->
    #    0x03dd8f8c; the old 64 B str_rec_lookup slot [0x03dd8fc0, 0x03dd9000) is left free for the
    #    playback FilmMode decode hook (str_rec_lookup itself now lives in SLOT_A).
    assert origs[7][SD_LOADER_CAVE_VA - B7 : 0x03DD_9000 - B7] == bytes(0x03DD_9000 - SD_LOADER_CAVE_VA)
    assert bytes(m1b[7][XPAN_ASPECT_SITE_VA - B7 : XPAN_ASPECT_SITE_VA - B7 + 4]) == asm("bne 0x03dd8200", XPAN_ASPECT_SITE_VA)
    img7[SD_LOADER_CAVE_VA - B7 : 0x03DD_9000 - B7] = bytes(0x03DD_9000 - SD_LOADER_CAVE_VA)

    xpan_hook = asm("""
        cmp     r2, #0
        movweq  r7, #0x15a0
        movweq  r6, #0x1038
        beq     0x03aab260
        cmp     r2, #5
        movweq  r7, #0x1450
        movweq  r6, #0x1040
        beq     0x03aab260
        cmp     r2, #4
        movweq  r7, #0x1860
        movweq  r6, #0x0900
        beq     0x03aab260
        b       0x03aab29c
    """, XPAN_HOOK_CAVE_VA)
    assert len(xpan_hook) == 52, len(xpan_hook)
    img7[XPAN_HOOK_CAVE_VA - B7 : XPAN_HOOK_CAVE_VA + len(xpan_hook) - B7] = xpan_hook
    img7[XPAN_ASPECT_SITE_VA - B7 : XPAN_ASPECT_SITE_VA + 4 - B7] = asm(f"bne {XPAN_HOOK_CAVE_VA:#x}", XPAN_ASPECT_SITE_VA)

    # Leave LANG_FUNC_VA (0x03da6240) 100% stock so 0x03da6240, 0x03da62c4, and 0x03da6338
    # all dispatch through the hooked 0x03da6210 / 0x03da5f7c / 0x03da61a4 native helpers.
    img7[0x03DA_1688 - B7 : 0x03DA_168C - B7] = origs[7][0x03DA_1688 - B7 : 0x03DA_168C - B7]

    meta = {
        "menu_meta_va": menu_meta_va,
        "menu_meta": menu_meta,
        "sd_lit_va": sd_lit_va,
        "sd_lit_offs": sd_lit_offs,
        "sd_kw_tbl_va": sd_kw_tbl_va,
        "trans_42d_va": trans_42d_va,
        "trans_67d_va": trans_67d_va,
        "lut_sources": lut_sources,
        "gvff_relocated": gvff_relocated,
        "banner_widgets": banner_widgets,
        "fsim_str_recs_va": fsim_str_recs_va,
        "fsim_str_recs_en_va": fsim_str_recs_en_va,
        "xpan_str_recs_va": xpan_str_recs_va,
        "raw_name_str_recs_va": raw_name_str_recs_va,
        "str_range_tbl_va": str_range_tbl_va,
        "str_rec_lookup_va": str_rec_lookup_va,
        "new_ptrs": new_ptrs,
        "slot_a_pre_donor_len": len(slot_a),
    }
    return origs, {1: bytes(img1), 3: orig3, 5: bytes(img5), 6: bytes(img6), 7: bytes(img7)}, slot_a, meta
