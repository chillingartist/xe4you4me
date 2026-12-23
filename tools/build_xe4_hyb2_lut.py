"""Build & Unicorn-verify X-E4 v2.01 HYB2 Zero-Flash Fast SD-Boot (XPan + 4 Independent 3D LUT Film Sim Slots).

Milestone 2 of Plan 1:
  - Zero internal NOR flash writes; unmodified official X-E4 v2.01 remains in internal NOR.
  - Preserves 100% of stock film simulations (including Sepia & Monochrome!).
  - Keeps full Milestone 1B XPan suite (L 4:3, L 5:4, L 65:24, live view, resolution text,
    9 native GVFF vector icons, AF-C tracking bbox fix, RAM-only UTF-16LE labels).
  - Adds 4 independent Film Simulation menu slots backed by X-E4's native 16x16x16 12-bit hardware 3D LUT engine:
      25: NOSTALGIC Neg. candidate (X-M5 v1.30 XM5[2] @ 0x01e0ce88 resampled 17^3 -> 16^3)
      26: REALA ACE candidate (X-M5 v1.30 XM5[3] @ 0x01e184c8 resampled 17^3 -> 16^3)
      27: CUSTOM LUT 1   (luts/custom1.cube if present, else R/B swap)
      28: CUSTOM LUT 2   (luts/custom2.cube if present, else exact identity LUT)
  - Trigger SD boot: hold [Front Command Dial (press) + Top Fn button] while powering on.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
    UC_ARM_REG_FP, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import xe4_packer as packer
import build_xe4_sd_boot as sdb
import build_xe4_hyb2 as hyb2
import gvff_resources as G
import lut_tools

STOCK_DAT = ROOT / "firmware" / "FWUP0026.DAT"
STOCK_SHA = "ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2"
XM5_SLOT6 = ROOT / "unpacked_xm5" / "xm5_slot6.bin"
LUTS_DIR = ROOT / "luts"
OUT_DIR = ROOT / "output" / "XE4_HYB2_XPAN_LUT_XM5_v201"

B1, B5, B6, B7 = hyb2.B1, hyb2.B5, hyb2.B6, hyb2.B7
HYB2_STUB_BASE = hyb2.HYB2_STUB_BASE
HYB2_META_BASE = hyb2.HYB2_META_BASE
HYB2_META_MAX = hyb2.HYB2_META_MAX
HYB2_READY_FLAG = hyb2.HYB2_READY_FLAG
HYB2_MAGIC = hyb2.HYB2_MAGIC
HYB2_HDR_SIZE = hyb2.HYB2_HDR_SIZE

# Free RAM gap between Slot 3 BSS end (0x00e82e20) and Slot 4 start (0x00f20400)
ACTIVE_SLOT_VA = 0x00E8_7FC0
SLOT_A_BASE = 0x00E8_8000
SLOT_A_LUT_OFF = 0x0000_0000   # 4 * 0x8000 = 0x20000
SLOT_A_TBL_OFF = 0x0002_0000   # 0x2000 reserved for relocated 0x042d keys/rows
SLOT_A_STR_OFF = 0x0002_2000      # 0x0400 reserved for UTF-16LE labels
SLOT_A_GVFF_DIR_OFF = 0x0002_2400 # 0x0200 reserved for 25-entry GVFF dir (0xff000ec5..0xff000edd)
SLOT_A_GVFF_OFF = 0x0002_2600     # relocated XPan + 16 Film Sim GVFF blobs
SLOT_A_SIZE = 0x0002_C000         # 180,224 B (4-byte & 32-byte aligned)
SLOT_A_MAX = 0x0008_0000          # 512 KiB sanity limit in hyb2_stage

# Stock X-E4 v2.01 3D LUT & Film Simulation targets
STOCK_LUT0_VA = 0x016A_0F10
HWLUT_GET_PTR_VA = 0x011B_F554     # len 0x44
HWLUT_GET_COUNT_VA = 0x011B_F598   # len 0x20
ISP_LUT_SITE_VA = 0x01FF_2020      # mov r6, r5
ISP_LUT_EN_RET_VA = 0x01FF_25BC    # pop {r4, r5, fp, pc}
LV_LUT_EN_SITE_VA = 0x01FE_70A0    # ldrb r3, [r4, #0x20]
STILL_LUT_EN_SITE_VA = 0x01FE_73F8 # ldrb r2, [r4, #0x42]
ISP_IS_MONO_VA = 0x01FF_1C9C       # returns 0 (color) or 1 (mono/sepia)
UI_GET_42D_RET_VA = 0x01D9_88D8    # b 0x01d98704
UI_GET_42D_EXIT_VA = 0x01D9_8704
SET_GET_WRAP_VA = 0x01D9_8DCC      # getter wrapper (20 B)
SET_SET_INNER_VA = 0x01FC_BAD8     # menu legality-check scanner (push {r4-r8,sb,sl,fp,lr})
SEND_EVENT_VA = 0x0114_491C        # IMG5 central setting-change dispatcher (event 0x31)
SET_GET_INNER_VA = 0x01FC_4748
GET_42D_STILL_RET_VA = 0x01FC_8B04 # str r0, [fp, #-0x28]; b 0x01fc663c
GET_42F_STILL_RET_VA = 0x01FC_8B28 # str r0, [fp, #-0x28]; b 0x01fc663c
GET_INNER_EXIT_VA = 0x01FC_663C
SLOT6_UNPACK_VA = 0x0127_3678      # IMG5 Slot 6 unpacker entry
SLOT7_SKIP_VA = 0x0127_38C8        # IMG5 Slot 7 unpacker check (bl 0x0129bab0; cmp r0, #0)
SLOT7_RESUME_VA = 0x0127_3A08      # IMG5 Slot 7 post-unpack cleanup & return r4
LANG_FUNC_VA = 0x03DA_6240         # first insn: sub r2, r0, #1
LANG_VALID_FN_VA = 0x03DA_15A4     # returns 1 for valid string IDs (<= 0x0dc1)
LANG_RESOLVE_FN_VA = 0x03DA_1628   # checks <= 0x0dc1 then calls 0x03da6240
LANG_HOOK_CAVE_VA = 0x03DD_8EA0    # IMG7 .text cave (already used by Milestone 1B)
XPAN_STR_VA = 0x0439_FC00          # IMG7 L 4:3 / L 5:4 / L 65:24 UTF-16LE strings
GVFF_DIR_NEW_VA = 0x03DD_8240      # 9 synthesized GVFF vector icons (0xff000ec5..0xff000ecd)
GVFF_GET_W_VA = 0x03DA_63CC        # IMG7 GVFF width lookup
GVFF_GET_H_VA = 0x03DA_6428        # IMG7 GVFF height lookup
GVFF_GET_KIND_VA = 0x03DA_6484     # IMG7 GVFF kind lookup
GVFF_GET_PTR_VA = 0x03DA_64E0      # IMG7 GVFF blob pointer lookup
GVFF_GUARD_SITES = (
    0x03A5_2200, 0x03A5_404C, 0x03A5_438C, 0x03A5_45F4, 0x03A5_4D54,
    0x03DA_15D0, 0x03DA_1658, 0x03DA_615C, 0x03DA_6640, 0x03DA_6730,
)
FILM_SIM_GVFF_BASE = 0xFF00_0ECE   # Main: ece..ed1, Direct: ed2..ed5, Q: ed6..ed9, OSD: eda..edd
GVFF_MAX_EXT_ID = 0x0EDD           # 0xff000ec5..0xff000edd (25 entries total)
SET_TRANS_TBL_PTR_VA = 0x0168_7438 # [0x01686384 + 0x042d * 4]
STOCK_TRANS_TBL_VA = 0x014B_8300   # 24 stock rows (16 B each) + terminator
SET_TRANS_FN_VA = 0x0114_2AE4      # inner setting translation function
SET_TRANS_ERR_FLAG_VA = 0x0170_F7CC

# Film Simulation (0x042d) menu descriptors (IMG5)
DESC_DIRECT = 0x014D_E9CC
DESC_Q = 0x014F_8BEC
DESC_MAIN = 0x0150_9CAC
DESC_CUSTOM = 0x0150_9CCC

# X-M5 v1.30 native 17x17x17 (18x18x18 padded) LUTs inside xm5_slot6.bin
XM5_LUT_NN_VA = 0x01E0_CE88  # XM5[2]: NOSTALGIC Neg.
XM5_LUT_RA_VA = 0x01E1_84C8  # XM5[3]: REALA ACE

NEW_SIM_SPECS = [
    # (menu_key, name_rid, desc_rid, name_text, desc_text)
    # Keys 25..28 avoid stock special value 0x18 (24) in 0x01fcbad8.
    # IDs 0x085f..0x0866 are <= 0x0dbc (accepted by IMG7 0x03da15a4 & 0x03da1628) and unused in IMG5 menus.
    (25, 0x085F, 0x0863, "NOSTALGIC Neg.", "X-M5 16x16x16 3D LUT"),
    (26, 0x0860, 0x0864, "REALA ACE",      "X-M5 16x16x16 3D LUT"),
    (27, 0x0861, 0x0865, "CUSTOM LUT 1",   "Custom .cube 3D LUT 1"),
    (28, 0x0862, 0x0866, "CUSTOM LUT 2",   "Custom .cube 3D LUT 2"),
]

# Milestone 2 IMG6 stub cave (inside IMG6 header gap after Milestone 1B's CAVE6 allocations)
M2_CAVE6_START = 0x01D8_5A00
M2_CAVE6_END = 0x01D8_6000

ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)


def asm(code: str, addr: int) -> bytes:
    enc, _ = ks.asm(".cpu cortex-a7;\n" + code, addr)
    return bytes(enc)


def pad_nop(code: bytes, length: int) -> bytes:
    assert len(code) <= length and length % 4 == 0, (len(code), length)
    return code + b"\x00\xf0\x20\xe3" * ((length - len(code)) // 4)


def assemble_hyb2_lut_stub() -> bytes:
    """Assemble Cortex-A7 (0 NEON, 0 VFP) HYB2 stub extended to copy & cache-clean SLOT_A."""
    buf = bytearray(b"\x00\xf0\x20\xe3" * (0x700 // 4))
    struct.pack_into("<I", buf, 0x6FC, 0)

    def place(off: int, code: str, max_len: int):
        va = HYB2_STUB_BASE + off
        enc = asm(code, va)
        assert len(enc) <= max_len, f"section {hex(va)} len {len(enc)} > {max_len}"
        buf[off : off + len(enc)] = enc

    # -------------------------------------------------------------------------
    # 0x20000: hyb2_stage (copies meta -> 0x21000 AND slot_a -> 0x00e88000)
    # Header +0x34 = meta_bytes, +0x38 = slot_a_off, +0x3c = slot_a_size
    # -------------------------------------------------------------------------
    place(0x000, f"""
        mov     fp, lr
        movw    r4, #0x0000
        movt    r4, #0x0004           @ payload at 0x00040000
        ldr     r5, [r4, #0]          @ magic
        movw    r6, #{HYB2_MAGIC & 0xFFFF}
        movt    r6, #{HYB2_MAGIC >> 16}
        cmp     r5, r6
        bne     0x205c0               @ red_led_halt
        ldr     r1, [r4, #4]          @ total_bytes
        cmp     r1, #{HYB2_HDR_SIZE}
        blo     0x205c0
        sub     r1, r1, #12
        add     r0, r4, #12
        bl      0x20640               @ crc32(r0, r1)
        ldr     r5, [r4, #8]          @ expected_crc32
        cmp     r0, r5
        bne     0x205c0
        movw    r5, #{HYB2_READY_FLAG & 0xFFFF}
        movt    r5, #{HYB2_READY_FLAG >> 16}
        mov     r6, #0
        str     r6, [r5]              @ ready = 0
        ldr     r2, [r4, #0x34]       @ meta_bytes
        cmp     r2, #{HYB2_HDR_SIZE}
        blo     0x205c0
        movw    r5, #{HYB2_META_MAX & 0xFFFF}
        movt    r5, #{HYB2_META_MAX >> 16}
        cmp     r2, r5
        bhi     0x205c0
        @ Bounds check optional SLOT_A before overwriting anything
        ldr     r7, [r4, #0x3c]       @ slot_a_size
        cmp     r7, #0
        beq     stage_meta
        movw    r5, #{SLOT_A_MAX & 0xFFFF}
        movt    r5, #{SLOT_A_MAX >> 16}
        cmp     r7, r5
        bhi     0x205c0
        ldr     r6, [r4, #0x38]       @ slot_a_off
        cmp     r6, r2
        blo     0x205c0
        adds    r5, r6, r7
        bcs     0x205c0
        ldr     r3, [r4, #4]          @ total_bytes
        cmp     r5, r3
        bhi     0x205c0
      stage_meta:
        mov     r0, r4                @ src = 0x40000
        movw    r1, #{HYB2_META_BASE & 0xFFFF}
        movt    r1, #{HYB2_META_BASE >> 16}
        bl      0x20600               @ memcpy32(src, dst, meta_bytes)
        cmp     r7, #0
        beq     stage_done
        add     r0, r4, r6            @ src = 0x40000 + slot_a_off
        movw    r1, #{SLOT_A_BASE & 0xFFFF}
        movt    r1, #{SLOT_A_BASE >> 16}
        mov     r2, r7
        bl      0x20600               @ memcpy32(src, SLOT_A_BASE, slot_a_size)
        movw    r0, #{SLOT_A_BASE & 0xFFFF}
        movt    r0, #{SLOT_A_BASE >> 16}
        add     r1, r0, r7
        bl      0x20690               @ dcache_clean_range
      stage_done:
        dsb     sy
        mov     r0, #0
        mov     lr, fp
        movw    ip, #0x115c           @ stock X-E4 Core 0 init
        movt    ip, #0x0000
        bx      ip
    """, 0x100)

    # 0x20100: hyb2_unpack_all — unpack ONLY Slots 5, 6, 7 and leave [0x00e20008] = 0 (stock NOR boot behavior!)
    place(0x100, """
        push    {r4-r11, lr}
        bl      0x0d24                @ stock Slot 5 (IMG5) unpack
        adr     r0, desc_slot6
        bl      unpack_one_lz
        adr     r0, desc_slot7
        bl      unpack_one_lz
        dsb     sy
        mov     r0, #0
        pop     {r4-r11, pc}

      unpack_one_lz:
        push    {r4-r10, lr}
        mov     r9, r0
        mov     r8, #1
        ldr     r1, [r9, #8]
        cmp     r1, #0
        beq     no_bss
        ldr     r0, [r9, #4]
        mov     r2, #0
        bl      0x22d4
        mov     r8, r0
      no_bss:
        movw    r3, #0xadb4
        movt    r3, #0
        ldr     r5, [r3]
        ldr     r7, [r9, #12]
        ldr     r4, [r9, #16]
        ldr     r0, [r9, #0]
        mov     r1, r5
        bl      0x2328
        mov     r6, #0x20000
      lz_chunk:
        cmp     r4, r6
        blo     lz_finish
        mov     r0, r7
        bl      0x8144
        mov     r1, r0
        mov     r0, r5
        mov     r2, #0x20000
        mov     r3, #0
        bl      0x6e00
        add     r5, r5, #0x20000
        add     r7, r7, #0x20000
        mov     r0, r6
        bl      0x2410
        add     r6, r6, #0x20000
        b       lz_chunk
      lz_finish:
        bl      0x2430
        cmp     r8, #0
        bne     lz_done
      wait_bss:
        bl      0x22f4
        cmp     r0, #0
        beq     wait_bss
      lz_done:
        pop     {r4-r10, pc}

      .align 2
      desc_slot6:
        .word 0x01d85000, 0x02648000, 0x0140a000, 0x005a0000, 0x00500000
      desc_slot7:
        .word 0x03a52000, 0x00000000, 0x00000000, 0x00aa0000, 0x00460000
    """, 0x200)

    # 0x20300: hyb2_core3_lz_loop (3 LZ slots: 5, 6, 7)
    place(0x300, """
        push    {r4, r5, lr}
        mov     r4, #3
        movw    r5, #0xbe3c
        movt    r5, #0
      c3_next:
        bl      0x2484
        dsb     sy
        subs    r4, r4, #1
        beq     c3_done
      c3_wait:
        ldr     r0, [r5]
        cmp     r0, #2
        beq     c3_wait
        b       c3_next
      c3_done:
        pop     {r4, r5, pc}
    """, 0x100)

    # 0x20400: hyb2_verify_patch (+ zero ACTIVE_SLOT_VA & clean D-cache for SLOT_A)
    place(0x400, f"""
        mov     r8, r0
        mov     r9, r1
        mov     r10, r3
        mrc     p15, 0, r0, c0, c0, 5
        tst     r0, #3
        bne     secondary_wait

        movw    r4, #{HYB2_META_BASE & 0xFFFF}
        movt    r4, #{HYB2_META_BASE >> 16}
        ldr     r5, [r4, #0]
        movw    r6, #{HYB2_MAGIC & 0xFFFF}
        movt    r6, #{HYB2_MAGIC >> 16}
        cmp     r5, r6
        bne     0x205c0

        ldr     r0, [r4, #0x10]
        ldr     r2, [r4, #0x14]
        ldr     r1, [r4, #0x18]
        add     r1, r4, r1
        bl      0x20618
        cmp     r0, #0
        bne     0x205c0

        ldr     r0, [r4, #0x1c]
        ldr     r2, [r4, #0x20]
        ldr     r1, [r4, #0x24]
        add     r1, r4, r1
        bl      0x20618
        cmp     r0, #0
        bne     0x205c0

        ldr     r7, [r4, #0x2c]
        ldr     r11, [r4, #0x30]
        add     r11, r4, r11
      zero_loop:
        cmp     r7, #0
        beq     apply_regions
        ldr     r0, [r11, #0]
        ldr     r2, [r11, #4]
        mov     r1, #0
      z_word:
        cmp     r2, #0
        beq     z_next
        str     r1, [r0], #4
        sub     r2, r2, #4
        b       z_word
      z_next:
        ldr     r0, [r11, #0]
        ldr     r1, [r11, #4]
        add     r1, r0, r1
        bl      0x20690
        add     r11, r11, #8
        sub     r7, r7, #1
        b       zero_loop

      apply_regions:
        ldr     r7, [r4, #0x0c]
        ldr     r11, [r4, #0x28]
        add     r11, r4, r11
      reg_loop:
        cmp     r7, #0
        beq     clean_slot_a
        ldr     r1, [r11, #0]
        ldr     r2, [r11, #4]
        ldr     r0, [r11, #8]
        add     r0, r4, r0
        bl      0x20600
        ldr     r0, [r11, #0]
        ldr     r1, [r11, #4]
        add     r1, r0, r1
        bl      0x20690
        add     r11, r11, #12
        sub     r7, r7, #1
        b       reg_loop

      clean_slot_a:
        movw    r0, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r0, #{ACTIVE_SLOT_VA >> 16}
        mov     r1, #0
        str     r1, [r0]
        add     r1, r0, #32
        bl      0x20690
        ldr     r2, [r4, #0x3c]       @ slot_a_size
        cmp     r2, #0
        beq     flush_and_go
        movw    r0, #{SLOT_A_BASE & 0xFFFF}
        movt    r0, #{SLOT_A_BASE >> 16}
        add     r1, r0, r2
        bl      0x20690

      flush_and_go:
        mov     r0, #0
        dsb     sy
        mcr     p15, 0, r0, c7, c5, 0 @ ICIALLU
        dsb     sy
        isb     sy
        movw    r5, #{HYB2_READY_FLAG & 0xFFFF}
        movt    r5, #{HYB2_READY_FLAG >> 16}
        mov     r6, #1
        str     r6, [r5]
        dsb     sy
        sev
        b       enter_os

      secondary_wait:
        movw    r5, #{HYB2_READY_FLAG & 0xFFFF}
        movt    r5, #{HYB2_READY_FLAG >> 16}
      sw_loop:
        ldr     r6, [r5]
        cmp     r6, #1
        wfene
        bne     sw_loop
        mov     r0, #0
        dsb     sy
        mcr     p15, 0, r0, c7, c5, 0
        dsb     sy
        isb     sy

      enter_os:
        mov     r0, r8
        mov     r1, r9
        mov     r3, r10
        bx      r3
    """, 0x1C0)

    # 0x205C0: red_led_halt
    place(0x5C0, """
        movw    r0, #0x1384
        movt    r0, #0xfff4
        movw    r1, #0x000c
        movt    r1, #0x000c
        str     r1, [r0]
        movw    r0, #0x1380
        movt    r0, #0xfff4
        movw    r1, #0x0004
        movt    r1, #0x000c
        str     r1, [r0]
        dsb     sy
      halt:
        wfe
        b       halt
    """, 0x40)

    # 0x20600: memcpy32
    place(0x600, """
        cmp     r2, #0
        bxeq    lr
        ldr     r3, [r0], #4
        str     r3, [r1], #4
        sub     r2, r2, #4
        b       0x20600
    """, 0x18)

    # 0x20618: memcmp32
    place(0x618, """
        cmp     r2, #0
        moveq   r0, #0
        bxeq    lr
        ldr     r3, [r0], #4
        ldr     ip, [r1], #4
        cmp     r3, ip
        movne   r0, #1
        bxne    lr
        sub     r2, r2, #4
        b       0x20618
    """, 0x28)

    # 0x20640: bitwise IEEE CRC-32
    place(0x640, """
        push    {r4, r5, lr}
        mvn     r2, #0
        movw    r4, #0x8320
        movt    r4, #0xedb8
      crc_byte:
        cmp     r1, #0
        beq     crc_done
        ldrb    r3, [r0], #1
        eor     r2, r2, r3
        mov     r5, #8
      crc_bit:
        tst     r2, #1
        lsr     r2, r2, #1
        eorne   r2, r2, r4
        subs    r5, r5, #1
        bne     crc_bit
        sub     r1, r1, #1
        b       crc_byte
      crc_done:
        mvn     r0, r2
        pop     {r4, r5, pc}
    """, 0x50)

    # 0x20690: dcache_clean_range
    place(0x690, """
        bic     r0, r0, #31
      dc_loop:
        cmp     r0, r1
        bhs     dc_done
        mcr     p15, 0, r0, c7, c10, 1
        add     r0, r0, #32
        b       dc_loop
      dc_done:
        dsb     sy
        bx      lr
    """, 0x40)

    return bytes(buf)


def build_slot_a(orig5: bytes) -> tuple[bytearray, dict[int, tuple[int, int]], int, dict[str, str]]:
    """Build SLOT_A (0x00e88000): 4x 16^3 3D LUTs + relocated 0x042d menu & trans tables + UTF-16LE labels."""
    slot_a = bytearray(SLOT_A_SIZE)

    # 1. Verify exact identity helper matches stock IMG5 LUT[0]
    ident_lut = lut_tools.make_identity_lut16()
    stock_lut0 = orig5[STOCK_LUT0_VA - B5 : STOCK_LUT0_VA - B5 + lut_tools.LUT16_BYTES]
    assert ident_lut == stock_lut0, "make_identity_lut16() does not match stock IMG5 0x016a0f10!"

    # Use only the pinned donor. Slot names follow the project mapping,
    # which has not been verified against the X-M5 film simulation selector.
    donor = XM5_SLOT6.read_bytes()
    digest = hashlib.sha256(donor).hexdigest()
    if digest != "70086620a48c647ef1dbb55d713e4df37918c5965a85bf367ae9494fa195b788":
        raise ValueError("Unexpected X-M5 slot 6 image")
    lut_nn = lut_tools.extract_xm5_lut16(donor, XM5_LUT_NN_VA)
    lut_ra = lut_tools.extract_xm5_lut16(donor, XM5_LUT_RA_VA)
    if lut_nn == lut_ra or ident_lut in (lut_nn, lut_ra):
        raise ValueError("Duplicate or identity X-M5 LUT")
    sources: dict[str, str] = {
        "donor_sha256": digest,
        "mapping": "Project candidates only. X-M5 selector mapping unverified.",
        "slot2_nn": f"X-M5 v1.30 [2] @ {XM5_LUT_NN_VA:#010x} 17^3 -> 16^3 trilinear",
        "slot3_ra": f"X-M5 v1.30 [3] @ {XM5_LUT_RA_VA:#010x} 17^3 -> 16^3 trilinear",
        "slot2_sha256": hashlib.sha256(lut_nn).hexdigest(),
        "slot3_sha256": hashlib.sha256(lut_ra).hexdigest(),
    }

    c1_path = LUTS_DIR / "custom1.cube"
    if c1_path.is_file():
        lut_c1 = lut_tools.load_cube_lut16(c1_path)
        sources["slot4_custom1"] = str(c1_path)
    else:
        lut_c1 = lut_tools.make_rb_swap_test_lut16()
        sources["slot4_custom1"] = "diagnostic R<->B channel-swap LUT (luts/custom1.cube not found)"

    c2_path = LUTS_DIR / "custom2.cube"
    if c2_path.is_file():
        lut_c2 = lut_tools.load_cube_lut16(c2_path)
        sources["slot5_custom2"] = str(c2_path)
    else:
        lut_c2 = ident_lut
        sources["slot5_custom2"] = "identity (luts/custom2.cube not found)"

    for idx, blob in enumerate((lut_nn, lut_ra, lut_c1, lut_c2)):
        assert len(blob) == lut_tools.LUT16_BYTES
        # Validate every RGB component is in 0..4095 and pad == 0
        for off in range(0, len(blob), 8):
            r, g, b, pad = struct.unpack_from("<4H", blob, off)
            assert r <= 4095 and g <= 4095 and b <= 4095 and pad == 0, (idx, off, r, g, b, pad)
        slot_a[SLOT_A_LUT_OFF + idx * 0x8000 : SLOT_A_LUT_OFF + (idx + 1) * 0x8000] = blob

    # 3. Relocate & extend 0x042d keys (<2I) and rows (48 B) for Direct, Q, and Main/Custom (shared)
    tbl_cur = SLOT_A_TBL_OFF
    new_ptrs: dict[int, tuple[int, int]] = {}

    def _relocate_table(desc_va: int, is_q_menu: bool) -> tuple[int, int]:
        nonlocal tbl_cur
        words = struct.unpack_from("<8I", orig5, desc_va - B5)
        keys_va, rows_va = words[5], words[6]

        keys_entries: list[tuple[int, int]] = []
        rows_entries: list[bytes] = []
        i = 0
        idx_pns = -1
        while True:
            k, sub = struct.unpack_from("<2I", orig5, keys_va - B5 + i * 8)
            if k == 0x7FFF_FFFE:
                break
            keys_entries.append((k, sub))
            row = bytes(orig5[rows_va - B5 + i * 48 : rows_va - B5 + (i + 1) * 48])
            rows_entries.append(row)
            if k == 12:
                idx_pns = i
            i += 1
        assert idx_pns >= 0, f"PRO Neg. Std (key 12) not found in {hex(desc_va)}"
        tmpl_row = rows_entries[idx_pns]

        for menu_key, name_rid, desc_rid, _, _ in NEW_SIM_SPECS:
            keys_entries.append((menu_key, 0))
            nr = bytearray(tmpl_row)
            if not is_q_menu:
                struct.pack_into("<I", nr, 2 * 4, name_rid)
                struct.pack_into("<I", nr, 3 * 4, desc_rid)
                struct.pack_into("<I", nr, 7 * 4, name_rid)
            rows_entries.append(bytes(nr))
        # Assign dedicated NN/RA/L1/L2 GVFF icon handles (Main/Direct/Q/OSD)
        base_new = len(rows_entries) - len(NEW_SIM_SPECS)
        for sim_i in range(len(NEW_SIM_SPECS)):
            nr = bytearray(rows_entries[base_new + sim_i])
            if is_q_menu:
                struct.pack_into("<I", nr, 4 * 4, FILM_SIM_GVFF_BASE + 8 + sim_i)   # 0xff000ed6..ed9
            else:
                if desc_va in (DESC_MAIN, DESC_CUSTOM):
                    struct.pack_into("<I", nr, 1 * 4, FILM_SIM_GVFF_BASE + sim_i)   # 0xff000ece..ed1
                struct.pack_into("<I", nr, 4 * 4, FILM_SIM_GVFF_BASE + 4 + sim_i)   # 0xff000ed2..ed5
                struct.pack_into("<I", nr, 6 * 4, FILM_SIM_GVFF_BASE + 12 + sim_i)  # 0xff000eda..edd
            rows_entries[base_new + sim_i] = bytes(nr)
        keys_entries.append((0x7FFF_FFFE, 0))

        keys_blob = b"".join(struct.pack("<2I", k, s) for k, s in keys_entries)
        rows_blob = b"".join(rows_entries)

        new_keys_va = SLOT_A_BASE + tbl_cur
        slot_a[tbl_cur : tbl_cur + len(keys_blob)] = keys_blob
        tbl_cur = (tbl_cur + len(keys_blob) + 3) & ~3

        new_rows_va = SLOT_A_BASE + tbl_cur
        slot_a[tbl_cur : tbl_cur + len(rows_blob)] = rows_blob
        tbl_cur = (tbl_cur + len(rows_blob) + 3) & ~3

        assert tbl_cur <= SLOT_A_STR_OFF, f"0x042d tables overflowed: {hex(tbl_cur)}"
        return new_keys_va, new_rows_va

    new_ptrs[DESC_DIRECT] = _relocate_table(DESC_DIRECT, is_q_menu=False)
    new_ptrs[DESC_Q] = _relocate_table(DESC_Q, is_q_menu=True)
    main_pair = _relocate_table(DESC_MAIN, is_q_menu=False)
    new_ptrs[DESC_MAIN] = main_pair
    new_ptrs[DESC_CUSTOM] = main_pair

    # 3b. Relocate & extend 0x042d setting translation table (IMG5 0x014b8300: 24 stock rows + 5 cloned rows 24..28 + terminator)
    stock_trans_rows = orig5[STOCK_TRANS_TBL_VA - B5 : STOCK_TRANS_TBL_VA - B5 + 24 * 16]
    stock_term = struct.unpack_from("<4I", orig5, STOCK_TRANS_TBL_VA - B5 + 24 * 16)
    assert stock_term == (0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF), stock_term
    row12 = stock_trans_rows[12 * 16 : 13 * 16]
    assert struct.unpack("<4I", row12) == (0xD, 0x6, 0xB, 0x5), struct.unpack("<4I", row12)
    trans_blob = stock_trans_rows + (row12 * 5) + struct.pack("<4I", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)
    trans_tbl_va = SLOT_A_BASE + tbl_cur
    slot_a[tbl_cur : tbl_cur + len(trans_blob)] = trans_blob
    tbl_cur = (tbl_cur + len(trans_blob) + 3) & ~3
    assert tbl_cur <= SLOT_A_STR_OFF, f"0x042d trans table overflowed: {hex(tbl_cur)}"

    # 4. Write UTF-16LE strings (0x085f..0x0862 names, 0x0863..0x0866 descriptions; 0x40 B stride)
    for idx, (_, _, _, name_txt, desc_txt) in enumerate(NEW_SIM_SPECS):
        nb = (name_txt + "\0").encode("utf-16le")
        db = (desc_txt + "\0").encode("utf-16le")
        assert len(nb) <= 0x40 and len(db) <= 0x40
        n_off = SLOT_A_STR_OFF + idx * 0x40
        d_off = SLOT_A_STR_OFF + (4 + idx) * 0x40
        slot_a[n_off : n_off + len(nb)] = nb
        slot_a[d_off : d_off + len(db)] = db

    return slot_a, new_ptrs, trans_tbl_va, sources


def _split_contours(path: dict) -> list[tuple[list[int], list[float]]]:
    res, cmds, coords, at = [], [], [], 0
    for c in path["segments"]:
        if c == 2 and cmds:
            res.append((cmds, coords))
            cmds, coords = [], []
        n = G.COORDS[c]
        cmds.append(c)
        coords.extend(path["coordinates"][at : at + n])
        at += n
    if cmds:
        res.append((cmds, coords))
    return res


def _fit_contours_to_box(
    contours: list[tuple[list[int], list[float]]],
    x0: float, y0: float, x1: float, y1: float,
) -> tuple[list[int], list[float]]:
    all_x = [v for _, co in contours for v in co[0::2]]
    all_y = [v for _, co in contours for v in co[1::2]]
    sxmin, sxmax = min(all_x), max(all_x)
    symin, symax = min(all_y), max(all_y)
    sw = max(sxmax - sxmin, 1e-6)
    sh = max(symax - symin, 1e-6)
    sx = (x1 - x0) / sw
    sy = (y1 - y0) / sh
    cmds, vals = [], []
    for cm, co in contours:
        cmds.extend(cm)
        for i in range(0, len(co), 2):
            vals.append(x0 + (co[i] - sxmin) * sx)
            vals.append(y0 + (co[i + 1] - symin) * sy)
    return cmds, vals


def _poly_contour(pts: list[tuple[float, float]]) -> tuple[list[int], list[float]]:
    cmds = [2] + [4] * (len(pts) - 1) + [0]
    coords: list[float] = []
    for x, y in pts:
        coords.extend([x, y])
    return cmds, coords


def _encode_gvff_path(hdr_tmpl: list[int], cmds: list[int], vals: list[float]) -> bytes:
    ph = hdr_tmpl[:]
    ph[11] = len(cmds)
    ph[12] = len(vals) * 4
    pad = (4 - (len(cmds) % 4)) % 4
    if len(cmds) % 4 == 0:
        pad = 4
    return struct.pack("<13I", *ph) + bytes(cmds) + bytes(pad) + struct.pack("<" + "f" * len(vals), *vals)


def synth_film_sim_gvff(orig1: bytes) -> list[tuple[tuple[int, int], bytes]]:
    """Synthesize 16 native GVFF vector icons: [Main NN..L2, Direct NN..L2, Q NN..L2, OSD NN..L2]."""
    dir1_off = 0x896C

    def _get(rid: int):
        w, h, _, _, va = struct.unpack_from("<4HI", orig1, dir1_off + rid * 12)
        blob = orig1[va - B1 :]
        info = G.parse(blob)
        return (w, h), blob[: info["bytes"]], info

    # Extract crisp N, 1, 2 directly from X-E4 IMG1; define bold normalized R, A, L polygons (y=0 bottom, y=1 top)
    _, _, ns_main_info = _get(0x9E4)
    n_glyph = [_split_contours(ns_main_info["paths"][1])[2]]
    one_glyph = _split_contours(_get(0x02)[2]["paths"][1])
    two_glyph = _split_contours(_get(0x03)[2]["paths"][1])

    r_glyph = [
        _poly_contour([  # outer R (clockwise in y-up)
            (0.05, 0.00), (0.05, 1.00), (0.62, 1.00), (0.84, 0.92), (0.94, 0.72),
            (0.94, 0.57), (0.82, 0.41), (0.67, 0.36), (0.96, 0.00), (0.71, 0.00),
            (0.45, 0.35), (0.28, 0.35), (0.28, 0.00),
        ]),
        _poly_contour([  # inner counter hole (counter-clockwise)
            (0.28, 0.54), (0.58, 0.54), (0.70, 0.61), (0.70, 0.73), (0.58, 0.81), (0.28, 0.81),
        ]),
    ]
    a_glyph = [
        _poly_contour([  # outer A (clockwise in y-up)
            (0.00, 0.00), (0.37, 1.00), (0.63, 1.00), (1.00, 0.00),
            (0.75, 0.00), (0.66, 0.25), (0.34, 0.25), (0.25, 0.00),
        ]),
        _poly_contour([  # inner counter triangle (counter-clockwise)
            (0.40, 0.44), (0.60, 0.44), (0.50, 0.77),
        ]),
    ]
    l_glyph = [
        _poly_contour([
            (0.10, 0.00), (0.10, 1.00), (0.34, 1.00), (0.34, 0.20), (0.92, 0.20), (0.92, 0.00),
        ]),
    ]

    glyphs = {"N": n_glyph, "R": r_glyph, "A": a_glyph, "L": l_glyph, "1": one_glyph, "2": two_glyph}
    labels = [("N", "N"), ("R", "A"), ("L", "1"), ("L", "2")]

    # Surface templates cloned directly from X-E4's own NS icons (y0 < y1: y0 is bottom, y1 is top)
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
        # Preserve path[0] (background viewbox rect) verbatim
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
    assert len(out) == 16
    return out


def build_xpan_lut_ram_images(
    raw_stock: bytes,
    new_ptrs: dict[int, tuple[int, int]],
    trans_tbl_va: int,
    slot_a: bytearray,
) -> tuple[dict[int, bytes], dict[int, bytes], dict[str, int], int]:
    """Reuse Milestone 1B XPan RAM images, relocate/synthesize GVFF icons into SLOT_A, and layer Milestone 2 hooks."""
    origs, patched_m1b = hyb2.build_xpan_ram_images(raw_stock)
    img1 = bytearray(origs[1])  # Leave IMG1 100% stock so OS reloading IMG1 from NOR never breaks GVFF icons!
    img5 = bytearray(patched_m1b[5])
    img6 = bytearray(patched_m1b[6])
    img7 = bytearray(patched_m1b[7])

    c6 = M2_CAVE6_START

    def p5(va: int, data: bytes):
        img5[va - B5 : va - B5 + len(data)] = data

    def p6(va: int, data: bytes):
        img6[va - B6 : va - B6 + len(data)] = data

    def p7(va: int, data: bytes):
        img7[va - B7 : va - B7 + len(data)] = data

    # 0. Build 25-entry combined GVFF directory in SLOT_A: 9 XPan (ec5..ecd) + 16 Film Sim (ece..edd)
    gvff_dir = bytearray()
    gvff_cur = SLOT_A_GVFF_OFF
    gvff_relocated = 0
    for i in range(9):
        ent_va = GVFF_DIR_NEW_VA + i * 12
        w, h, f1, f2, ptr = struct.unpack_from("<4HI", img7, ent_va - B7)
        if 0x001E_0000 <= ptr < 0x0080_0000:
            src_slice = patched_m1b[1][ptr - B1 :]
            info = G.parse(src_slice)
            blob = src_slice[: info["bytes"]]
            assert blob[:4] == b"GVFF", (hex(ptr), blob[:4])
            assert gvff_cur + len(blob) <= SLOT_A_SIZE, f"SLOT_A GVFF overflow: {hex(gvff_cur + len(blob))}"
            slot_a[gvff_cur : gvff_cur + len(blob)] = blob
            ptr = SLOT_A_BASE + gvff_cur
            gvff_cur = (gvff_cur + len(blob) + 3) & ~3
            gvff_relocated += 1
        gvff_dir += struct.pack("<4HI", w, h, f1, f2, ptr)
    assert gvff_relocated == 4, f"Expected 4 IMG1 GVFF icons relocated, got {gvff_relocated}"

    film_icons = synth_film_sim_gvff(origs[1])
    for (w, h), blob in film_icons:
        assert gvff_cur + len(blob) <= SLOT_A_SIZE, f"SLOT_A GVFF overflow: {hex(gvff_cur + len(blob))}"
        slot_a[gvff_cur : gvff_cur + len(blob)] = blob
        gvff_dir += struct.pack("<4HI", w, h, 1, 0, SLOT_A_BASE + gvff_cur)
        gvff_cur = (gvff_cur + len(blob) + 3) & ~3

    assert len(gvff_dir) == 25 * 12 and len(gvff_dir) <= (SLOT_A_GVFF_OFF - SLOT_A_GVFF_DIR_OFF)
    slot_a[SLOT_A_GVFF_DIR_OFF : SLOT_A_GVFF_DIR_OFF + len(gvff_dir)] = gvff_dir

    # Repoint all 4 IMG7 GVFF lookup functions & 10 upper-bound guards from 0xecd -> 0xedd
    dir_adj = (SLOT_A_BASE + SLOT_A_GVFF_DIR_OFF) - 12
    for entry_va, load_ins in [
        (GVFF_GET_W_VA,    "ldrh r0, [r3]"),
        (GVFF_GET_H_VA,    "ldrh r0, [r3, #2]"),
        (GVFF_GET_KIND_VA, "ldrb r0, [r3, #4]"),
        (GVFF_GET_PTR_VA,  "ldr r0, [r3, #8]"),
    ]:
        p7(entry_va, pad_nop(asm(f"""
            add r3, r0, #0x1000000; movw r2, #{GVFF_MAX_EXT_ID:#x}; cmp r3, r2; movhi r0, #0; bxhi lr
            movw r2, #0xec4; cmp r3, r2; subhi r3, r3, r2
            movwhi r1, #{dir_adj & 0xFFFF}; movthi r1, #{dir_adj >> 16}
            movweq r1, #0xfec0; movteq r1, #0x73; moveq r3, #0
            movwlo r1, #0x896c; movtlo r1, #0x1e
            mov r2, #12; mla r3, r2, r3, r1; {load_ins}; bx lr
        """, entry_va), 92))
    for ga in GVFF_GUARD_SITES:
        reg = (struct.unpack_from("<I", img7, ga - B7)[0] >> 12) & 15
        p7(ga, asm(f"movw r{reg}, #{GVFF_MAX_EXT_ID:#x}", ga))

    def alloc6(code_str: str) -> int:
        nonlocal c6
        va = c6
        code = asm(code_str, va)
        assert va + len(code) <= M2_CAVE6_END, f"M2_CAVE6 full at {hex(va)}"
        assert img6[va - B6 : va - B6 + len(code)] == bytes(len(code)), f"IMG6 cave {hex(va)} not empty!"
        p6(va, code)
        c6 = (va + len(code) + 3) & ~3
        return va

    # 1. IMG5 hwlut_get_count() -> 6 (0x011bf598, 0x20 B)
    get_count_code = pad_nop(asm("mov r0, #6; bx lr", HWLUT_GET_COUNT_VA), 0x20)
    p5(HWLUT_GET_COUNT_VA, get_count_code)

    # 2. IMG5 hwlut_get_ptr(r0=out_ptr, r1=lut_id) (0x011bf554, 0x44 B)
    get_ptr_code = pad_nop(asm(f"""
        cmp     r0, #0
        beq     ret0
        cmp     r1, #6
        bhs     ret0
        cmp     r1, #2
        movwlo  r3, #{STOCK_LUT0_VA & 0xFFFF}
        movtlo  r3, #{STOCK_LUT0_VA >> 16}
        subhs   r1, r1, #2
        movwhs  r3, #{SLOT_A_BASE & 0xFFFF}
        movths  r3, #{SLOT_A_BASE >> 16}
        add     r3, r3, r1, lsl #15
        str     r3, [r0]
        mov     r0, #1
        bx      lr
      ret0:
        mov     r0, #0
        bx      lr
    """, HWLUT_GET_PTR_VA), 0x44)
    p5(HWLUT_GET_PTR_VA, get_ptr_code)

    # 3. IMG6 ISP LUT routing hook (0x01ff2020: stock `mov r6, r5` -> `bl lut_route_stub`)
    assert bytes(img6[ISP_LUT_SITE_VA - B6 : ISP_LUT_SITE_VA - B6 + 4]) == asm("mov r6, r5", ISP_LUT_SITE_VA)
    lut_route_va = alloc6(f"""
        cmp     r0, #0
        bne     done
        movw    r3, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r3, #{ACTIVE_SLOT_VA >> 16}
        ldr     r3, [r3]
        sub     r3, r3, #1
        cmp     r3, #3
        addls   r5, r3, #2
      done:
        mov     r6, r5
        bx      lr
    """)
    p6(ISP_LUT_SITE_VA, asm(f"bl {lut_route_va:#x}", ISP_LUT_SITE_VA))

    # 3b. IMG6 hardware 3D LUT enable hook (0x01ff25bc: stock `pop {r4, r5, fp, pc}` -> `b lut_enable_stub`)
    assert bytes(img6[ISP_LUT_EN_RET_VA - B6 : ISP_LUT_EN_RET_VA - B6 + 4]) == asm(
        "pop {r4, r5, fp, pc}", ISP_LUT_EN_RET_VA
    )
    lut_enable_va = alloc6(f"""
        cmp     r0, #0
        bne     ret_orig
        cmp     r3, #7
        beq     ret_orig
        movw    r2, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r2, #{ACTIVE_SLOT_VA >> 16}
        ldr     r2, [r2]
        sub     r2, r2, #1
        cmp     r2, #3
        bhi     ret_orig
        mov     r0, r4
        bl      {ISP_IS_MONO_VA:#x}
        cmp     r0, #0
        moveq   r0, #1
        movne   r0, #0
      ret_orig:
        pop     {{r4, r5, fp, pc}}
    """)
    p6(ISP_LUT_EN_RET_VA, asm(f"b {lut_enable_va:#x}", ISP_LUT_EN_RET_VA))

    # 3b-2. Force-enable hardware 3D LUT gate flags in live-view (0x01fe70a0) & still-capture (0x01fe73f8)
    assert bytes(img6[LV_LUT_EN_SITE_VA - B6 : LV_LUT_EN_SITE_VA - B6 + 4]) == asm(
        "ldrb r3, [r4, #0x20]", LV_LUT_EN_SITE_VA
    )
    force_lv_va = alloc6(f"""
        push    {{r0, r1, lr}}
        ldrb    r3, [r4, #0x20]
        cmp     r3, #0
        bne     lv_done
        movw    r0, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r0, #{ACTIVE_SLOT_VA >> 16}
        ldr     r0, [r0]
        sub     r0, r0, #1
        cmp     r0, #3
        bhi     lv_done
        mov     r0, r4
        bl      {ISP_IS_MONO_VA:#x}
        cmp     r0, #0
        moveq   r3, #1
        movne   r3, #0
        strbeq  r3, [r4, #0x20]
      lv_done:
        pop     {{r0, r1, pc}}
    """)
    p6(LV_LUT_EN_SITE_VA, asm(f"bl {force_lv_va:#x}", LV_LUT_EN_SITE_VA))

    assert bytes(img6[STILL_LUT_EN_SITE_VA - B6 : STILL_LUT_EN_SITE_VA - B6 + 4]) == asm(
        "ldrb r2, [r4, #0x42]", STILL_LUT_EN_SITE_VA
    )
    force_still_va = alloc6(f"""
        push    {{r0, r1, r3, lr}}
        ldrb    r2, [r4, #0x42]
        cmp     r2, #0
        bne     st_done
        movw    r0, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r0, #{ACTIVE_SLOT_VA >> 16}
        ldr     r0, [r0]
        sub     r0, r0, #1
        cmp     r0, #3
        bhi     st_done
        mov     r0, r4
        bl      {ISP_IS_MONO_VA:#x}
        cmp     r0, #0
        moveq   r2, #1
        movne   r2, #0
        strbeq  r2, [r4, #0x42]
      st_done:
        pop     {{r0, r1, r3, pc}}
    """)
    p6(STILL_LUT_EN_SITE_VA, asm(f"bl {force_still_va:#x}", STILL_LUT_EN_SITE_VA))

    # 3c. IMG6 UI 0x042d selection return hook (0x01d988d8: stock `b 0x01d98704` -> `b ui_get_42d_stub`)
    assert bytes(img6[UI_GET_42D_RET_VA - B6 : UI_GET_42D_RET_VA - B6 + 4]) == asm(
        f"b {UI_GET_42D_EXIT_VA:#x}", UI_GET_42D_RET_VA
    )
    ui_get_42d_va = alloc6(f"""
        cmp     r0, #12
        bne     exit_ui
        movw    r3, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r3, #{ACTIVE_SLOT_VA >> 16}
        ldr     r3, [r3]
        sub     r2, r3, #1
        cmp     r2, #3
        addls   r0, r3, #24
      exit_ui:
        b       {UI_GET_42D_EXIT_VA:#x}
    """)
    p6(UI_GET_42D_RET_VA, asm(f"b {ui_get_42d_va:#x}", UI_GET_42D_RET_VA))

    # 4. IMG6 menu legality-check hook (0x01fcbad8): map 25..28 -> 12 ONLY; NEVER touch ACTIVE_SLOT_VA!
    assert bytes(img6[SET_SET_INNER_VA - B6 : SET_SET_INNER_VA - B6 + 4]) == asm(
        "push {r4, r5, r6, r7, r8, sb, sl, fp, lr}", SET_SET_INNER_VA
    )
    legality_core_va = alloc6(f"""
        push    {{r4, r5, r6, r7, r8, sb, sl, fp, lr}}
        movw    r2, #0x042d
        cmp     r0, r2
        bne     cont
        sub     r2, r1, #25
        cmp     r2, #3
        movls   r1, #12
      cont:
        b       {SET_SET_INNER_VA + 4:#x}
    """)
    p6(SET_SET_INNER_VA, asm(f"b {legality_core_va:#x}", SET_SET_INNER_VA))

    # 4b. IMG5 central setting-change dispatcher hook (0x0114491c, event 0x31 for 0x042d / 0x042f)
    assert bytes(img5[SEND_EVENT_VA - B5 : SEND_EVENT_VA - B5 + 4]) == asm(
        "push {r4, r5, r6, r7, fp, lr}", SEND_EVENT_VA
    )
    set_event_va = alloc6(f"""
        push    {{r4, r5, r6, r7, fp, lr}}
        cmp     r0, #0x31
        bne     ev_cont
        movw    ip, #0x042d
        cmp     r1, ip
        movwne  ip, #0x042f
        cmpne   r1, ip
        bne     ev_cont
        movw    lr, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    lr, #{ACTIVE_SLOT_VA >> 16}
        sub     ip, r2, #25
        cmp     ip, #3
        addls   ip, ip, #1
        movhi   ip, #0
        str     ip, [lr]
        movls   r2, #12
      ev_cont:
        b       {SEND_EVENT_VA + 4:#x}
    """)
    p5(SEND_EVENT_VA, asm(f"b {set_event_va:#x}", SEND_EVENT_VA))

    # 5. IMG6 setting getter wrapper hook (0x01d98dcc)
    assert bytes(img6[SET_GET_WRAP_VA - B6 : SET_GET_WRAP_VA - B6 + 8]) == asm(
        "push {fp, lr}; add fp, sp, #4", SET_GET_WRAP_VA
    )
    getter_hook_va = alloc6(f"""
        push    {{r4, fp, lr}}
        add     fp, sp, #8
        mov     r4, r0
        bl      {SET_GET_INNER_VA:#x}
        movw    r3, #0x042d
        cmp     r4, r3
        cmpeq   r0, #12
        bne     ret_orig
        movw    r3, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r3, #{ACTIVE_SLOT_VA >> 16}
        ldr     r3, [r3]
        sub     r2, r3, #1
        cmp     r2, #3
        addls   r0, r3, #24
      ret_orig:
        mov     r1, #0
        pop     {{r4, fp, pc}}
    """)
    p6(SET_GET_WRAP_VA, asm(f"b {getter_hook_va:#x}", SET_GET_WRAP_VA))

    # 5a. IMG6 0x01fc4748 still-mode return hooks for 0x042d (0x01fc8b04) and 0x042f (0x01fc8b28)
    assert bytes(img6[GET_42D_STILL_RET_VA - B6 : GET_42D_STILL_RET_VA - B6 + 8]) == asm(
        f"str r0, [fp, #-0x28]; b {GET_INNER_EXIT_VA:#x}", GET_42D_STILL_RET_VA
    )
    assert bytes(img6[GET_42F_STILL_RET_VA - B6 : GET_42F_STILL_RET_VA - B6 + 8]) == asm(
        f"str r0, [fp, #-0x28]; b {GET_INNER_EXIT_VA:#x}", GET_42F_STILL_RET_VA
    )
    get_42d_still_va = alloc6(f"""
        movw    r3, #0x042d
        cmp     r4, r3
        cmpeq   r0, #12
        bne     store_ret
        movw    r3, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r3, #{ACTIVE_SLOT_VA >> 16}
        ldr     r3, [r3]
        sub     r2, r3, #1
        cmp     r2, #3
        addls   r0, r3, #24
      store_ret:
        str     r0, [fp, #-0x28]
        b       {GET_INNER_EXIT_VA:#x}
    """)
    get_42f_still_va = alloc6(f"""
        cmp     r0, #12
        bne     store_ret
        movw    r3, #{ACTIVE_SLOT_VA & 0xFFFF}
        movt    r3, #{ACTIVE_SLOT_VA >> 16}
        ldr     r3, [r3]
        sub     r2, r3, #1
        cmp     r2, #3
        addls   r0, r3, #24
      store_ret:
        str     r0, [fp, #-0x28]
        b       {GET_INNER_EXIT_VA:#x}
    """)
    p6(GET_42D_STILL_RET_VA, asm(f"b {get_42d_still_va:#x}", GET_42D_STILL_RET_VA))
    p6(GET_42F_STILL_RET_VA, asm(f"b {get_42f_still_va:#x}", GET_42F_STILL_RET_VA))

    # 5b. Skip OS NOR re-unpack of Slot 6 & Slot 7 in IMG5 (since [0x00e20008] stays 0!)
    assert bytes(img5[SLOT6_UNPACK_VA - B5 : SLOT6_UNPACK_VA - B5 + 8]) == asm(
        "push {r4, r5, r6, r7, r8, fp, lr}; add fp, sp, #0x18", SLOT6_UNPACK_VA
    )
    p5(SLOT6_UNPACK_VA, asm("mov r0, #0; bx lr", SLOT6_UNPACK_VA))

    assert bytes(img5[SLOT7_SKIP_VA - B5 : SLOT7_SKIP_VA - B5 + 8]) == asm(
        "bl 0x0129bab0; cmp r0, #0", SLOT7_SKIP_VA
    )
    p5(SLOT7_SKIP_VA, asm(f"mov r4, #0; b {SLOT7_RESUME_VA:#x}", SLOT7_SKIP_VA))

    # 6. Update +20 (keys_ptr) and +24 (rows_ptr) on all 4 0x042d descriptors
    for desc_va, (k_va, r_va) in new_ptrs.items():
        p5(desc_va + 20, struct.pack("<2I", k_va, r_va))

    # 6b. Point 0x042d setting translation table pointer (0x01687438) to extended table in SLOT_A
    assert struct.unpack_from("<I", origs[5], SET_TRANS_TBL_PTR_VA - B5)[0] == STOCK_TRANS_TBL_VA
    p5(SET_TRANS_TBL_PTR_VA, struct.pack("<I", trans_tbl_va))

    # 7. Move IMG7 language hook from 0x03da1688 -> 0x03da6240 so ALL callers get 0x400..0x402 & 0x085f..0x0866
    p7(0x03DA_1688, origs[7][0x03DA_1688 - B7 : 0x03DA_168C - B7])  # revert to stock `bl 0x03da6240`
    assert bytes(img7[LANG_FUNC_VA - B7 : LANG_FUNC_VA - B7 + 4]) == asm("sub r2, r0, #1", LANG_FUNC_VA)

    str_lut_va = SLOT_A_BASE + SLOT_A_STR_OFF
    unified_lang = asm(f"""
        cmp     r1, #0
        bne     orig
        movw    r3, #0x400
        sub     r2, r0, r3
        cmp     r2, #2
        bhi     chk_lut
        movw    r0, #{XPAN_STR_VA & 0xFFFF}
        movt    r0, #{XPAN_STR_VA >> 16}
        add     r0, r0, r2, lsl #5
        bx      lr
      chk_lut:
        movw    r3, #0x085f
        sub     r2, r0, r3
        cmp     r2, #7
        bhi     orig
        movw    r0, #{str_lut_va & 0xFFFF}
        movt    r0, #{str_lut_va >> 16}
        add     r0, r0, r2, lsl #6
        bx      lr
      orig:
        sub     r2, r0, #1
        b       {LANG_FUNC_VA + 4:#x}
    """, LANG_HOOK_CAVE_VA)
    # Clear old M1B stub bytes in cave first, ensure surrounding bytes are zero
    old_end = LANG_HOOK_CAVE_VA + 0x80
    assert origs[7][LANG_HOOK_CAVE_VA - B7 : old_end - B7] == bytes(0x80)
    assert len(unified_lang) <= 0x80, len(unified_lang)
    p7(LANG_HOOK_CAVE_VA, bytes(0x80))
    p7(LANG_HOOK_CAVE_VA, unified_lang)
    p7(LANG_FUNC_VA, asm(f"b {LANG_HOOK_CAVE_VA:#x}", LANG_FUNC_VA))

    syms = {
        "hwlut_get_count": HWLUT_GET_COUNT_VA,
        "hwlut_get_ptr": HWLUT_GET_PTR_VA,
        "lut_route_stub": lut_route_va,
        "lut_enable_stub": lut_enable_va,
        "force_lv_lut_en": force_lv_va,
        "force_still_lut_en": force_still_va,
        "ui_get_42d_stub": ui_get_42d_va,
        "legality_core_hook": legality_core_va,
        "set_event_hook": set_event_va,
        "getter_hook": getter_hook_va,
        "get_42d_still_stub": get_42d_still_va,
        "get_42f_still_stub": get_42f_still_va,
        "lang_hook": LANG_HOOK_CAVE_VA,
        "trans_tbl": trans_tbl_va,
    }
    return origs, {1: bytes(img1), 5: bytes(img5), 6: bytes(img6), 7: bytes(img7)}, syms, gvff_relocated


def verify_all_unicorn(
    stub: bytes,
    payload: bytes,
    meta_len: int,
    slot_a: bytes,
    origs: dict[int, bytes],
    expected_patched: dict[int, bytes],
    syms: dict[str, int],
) -> None:
    """Run all 6 Unicorn ARM32 verification tests for Milestone 2."""
    # Test 1: LUT format & range sanity (already checked in build_slot_a; double-check identity match & distinct NN/RA)
    ident = lut_tools.make_identity_lut16()
    assert ident == origs[5][STOCK_LUT0_VA - B5 : STOCK_LUT0_VA - B5 + lut_tools.LUT16_BYTES]
    lut_nn = slot_a[0 : 0x8000]
    lut_ra = slot_a[0x8000 : 0x10000]
    assert lut_nn != ident and lut_ra != ident and lut_nn != lut_ra
    print("  [PASS] Test 1: identity == IMG5 0x016a0f10; NN & RA distinct valid 4096-entry 12-bit LUTs")

    # Map RAM regions in Unicorn
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(0x0000_0000, 0x0010_0000)  # loader + stub + meta + 0x40000 payload staging
    uc.mem_map(0x00E8_0000, 0x0004_0000)  # ACTIVE_SLOT_VA (0xe87fc0) + SLOT_A (0xe88000..0xeaa400)
    uc.mem_map(B1, (len(origs[1]) + 4095) & ~4095); uc.mem_write(B1, origs[1])
    uc.mem_map(B5, (len(origs[5]) + 4095) & ~4095); uc.mem_write(B5, origs[5])
    uc.mem_map(B6, (len(origs[6]) + 4095) & ~4095); uc.mem_write(B6, origs[6])
    uc.mem_map(B7, (len(origs[7]) + 4095) & ~4095); uc.mem_write(B7, origs[7])
    uc.mem_map(0x0800_0000, 0x0001_0000)  # scratch stack / return sentinel / output ptr
    RET = 0x0800_0000
    SP = 0x0800_F000
    OUT_PTR = 0x0800_1000

    # Poison ACTIVE_SLOT_VA to prove hyb2_verify_patch zeros it!
    uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", 0xDEAD_BEEF))
    uc.mem_write(HYB2_STUB_BASE, stub)
    uc.mem_write(0x0004_0000, payload)

    # Test 2: hyb2_stage + hyb2_verify_patch
    uc.reg_write(UC_ARM_REG_SP, 0x0001_F000)
    uc.reg_write(UC_ARM_REG_LR, 0x0000_0158)
    uc.emu_start(HYB2_STUB_BASE, 0x0000_115C, count=10_000_000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x0000_115C, hex(uc.reg_read(UC_ARM_REG_PC))
    assert uc.reg_read(UC_ARM_REG_LR) == 0x0000_0158
    assert bytes(uc.mem_read(HYB2_META_BASE, meta_len)) == payload[:meta_len]
    assert bytes(uc.mem_read(SLOT_A_BASE, len(slot_a))) == slot_a

    # Overwrite 0x40000 to simulate IMG0 unpacking
    uc.mem_write(0x0004_0000, b"\xAA" * len(payload))

    OS_ENTRY = 0x0005_78C0
    uc.reg_write(UC_ARM_REG_R0, 0x0129_BBE0)
    uc.reg_write(UC_ARM_REG_R1, 0x0001_006C)
    uc.reg_write(UC_ARM_REG_R3, OS_ENTRY)
    uc.emu_start(HYB2_STUB_BASE + 0x400, OS_ENTRY, count=10_000_000)
    assert uc.reg_read(UC_ARM_REG_PC) == OS_ENTRY, hex(uc.reg_read(UC_ARM_REG_PC))
    assert uc.reg_read(UC_ARM_REG_R0) == 0x0129_BBE0 and uc.reg_read(UC_ARM_REG_R1) == 0x0001_006C
    assert struct.unpack("<I", uc.mem_read(HYB2_READY_FLAG, 4))[0] == 1
    assert struct.unpack("<I", uc.mem_read(ACTIVE_SLOT_VA, 4))[0] == 0
    for slot, base in [(1, B1), (5, B5), (6, B6), (7, B7)]:
        got = bytes(uc.mem_read(base, len(expected_patched[slot])))
        assert got == expected_patched[slot], f"RAM mismatch on slot {slot}"
    print("  [PASS] Test 2: hyb2_stage + hyb2_verify_patch copied meta & SLOT_A, zeroed ACTIVE_SLOT_VA, patched IMG1/5/6/7 byte-exact")

    # Test 3: hwlut_get_count() == 6; hwlut_get_ptr(&out, 0..5) exact; lut_id=6 returns 0
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(HWLUT_GET_COUNT_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 6
    expected_ptrs = {
        0: STOCK_LUT0_VA,
        1: STOCK_LUT0_VA + 0x8000,
        2: SLOT_A_BASE + 0x0000,
        3: SLOT_A_BASE + 0x8000,
        4: SLOT_A_BASE + 0x10000,
        5: SLOT_A_BASE + 0x18000,
    }
    for lut_id, exp_ptr in expected_ptrs.items():
        uc.mem_write(OUT_PTR, b"\x00" * 4)
        uc.reg_write(UC_ARM_REG_R0, OUT_PTR)
        uc.reg_write(UC_ARM_REG_R1, lut_id)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(HWLUT_GET_PTR_VA, RET, count=1000)
        assert uc.reg_read(UC_ARM_REG_R0) == 1
        assert struct.unpack("<I", uc.mem_read(OUT_PTR, 4))[0] == exp_ptr
    uc.reg_write(UC_ARM_REG_R0, OUT_PTR); uc.reg_write(UC_ARM_REG_R1, 6)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(HWLUT_GET_PTR_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 0
    print("  [PASS] Test 3: hwlut_get_count() == 6; hwlut_get_ptr(0..5) exact; lut_id=6 returns 0")

    # Test 4: ISP routing site 0x01ff2020 (routes active_slot=1..4 -> r5=r6=2..5 when r0==0 regardless of stock r5=0/1)
    route_va = syms["lut_route_stub"]
    for active in (0, 1, 2, 3, 4):
        uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", active))
        # Color + stock r5=0 and r5=1
        for r5_in in (0, 1):
            uc.reg_write(UC_ARM_REG_R0, 0); uc.reg_write(UC_ARM_REG_R5, r5_in); uc.reg_write(UC_ARM_REG_R6, 99)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(route_va, RET, count=1000)
            want = active + 1 if active > 0 else r5_in
            assert uc.reg_read(UC_ARM_REG_R5) == want and uc.reg_read(UC_ARM_REG_R6) == want
        # Mono/Sepia (r0 == 1) -> must stay 0
        uc.reg_write(UC_ARM_REG_R0, 1); uc.reg_write(UC_ARM_REG_R5, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(route_va, RET, count=1000)
        assert uc.reg_read(UC_ARM_REG_R5) == 0 and uc.reg_read(UC_ARM_REG_R6) == 0
    print("  [PASS] Test 4: ISP route 0x01ff2020 maps active_slot 1..4 -> LUT 2..5 (r5=0/1); preserves Mono/Sepia & stock slot 0")

    # Test 5: Real setting-change event hook (0x0114491c), pure legality hook (0x01fcbad8), & getter (0x01d98dcc) roundtrip
    uc.mem_write(SET_GET_INNER_VA, asm("movw r3, #0x2000; movt r3, #0x0800; ldr r0, [r3]; bx lr", SET_GET_INNER_VA))
    for sid in (0x042D, 0x042F):
        for test_key in (25, 26, 27, 28, 12, 5, 0):
            uc.reg_write(UC_ARM_REG_R0, 0x31)
            uc.reg_write(UC_ARM_REG_R1, sid)
            uc.reg_write(UC_ARM_REG_R2, test_key)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(SEND_EVENT_VA, SEND_EVENT_VA + 4, count=1000)
            assert uc.reg_read(UC_ARM_REG_PC) == SEND_EVENT_VA + 4
            r2_out = uc.reg_read(UC_ARM_REG_R2)
            active_now = struct.unpack("<I", uc.mem_read(ACTIVE_SLOT_VA, 4))[0]
            if 25 <= test_key <= 28:
                assert r2_out == 12 and active_now == test_key - 24
            else:
                assert r2_out == test_key and active_now == 0
            if sid == 0x042D:
                uc.mem_write(0x0800_2000, struct.pack("<I", r2_out))
                uc.reg_write(UC_ARM_REG_R0, 0x042D); uc.reg_write(UC_ARM_REG_R4, 0x1234_5678)
                uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
                uc.emu_start(SET_GET_WRAP_VA, RET, count=1000)
                assert uc.reg_read(UC_ARM_REG_R0) == test_key
                assert uc.reg_read(UC_ARM_REG_R1) == 0
                assert uc.reg_read(UC_ARM_REG_R4) == 0x1234_5678

    # Non-0x31 events must leave ACTIVE_SLOT_VA untouched
    uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", 2))
    uc.reg_write(UC_ARM_REG_R0, 0x30); uc.reg_write(UC_ARM_REG_R1, 0x042D); uc.reg_write(UC_ARM_REG_R2, 28)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(SEND_EVENT_VA, SEND_EVENT_VA + 4, count=1000)
    assert struct.unpack("<I", uc.mem_read(ACTIVE_SLOT_VA, 4))[0] == 2
    assert uc.reg_read(UC_ARM_REG_R2) == 28

    # Legality scanner 0x01fcbad8 must map 25..28 -> 12 while NEVER touching ACTIVE_SLOT_VA!
    uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", 2))
    for scan_key in (25, 26, 27, 28, 0x18, 12, 5, 0):
        uc.reg_write(UC_ARM_REG_R0, 0x042D); uc.reg_write(UC_ARM_REG_R1, scan_key)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(SET_SET_INNER_VA, SET_SET_INNER_VA + 4, count=1000)
        assert uc.reg_read(UC_ARM_REG_PC) == SET_SET_INNER_VA + 4
        want_r1 = 12 if 25 <= scan_key <= 28 else scan_key
        assert uc.reg_read(UC_ARM_REG_R1) == want_r1, (scan_key, uc.reg_read(UC_ARM_REG_R1), want_r1)
        assert struct.unpack("<I", uc.mem_read(ACTIVE_SLOT_VA, 4))[0] == 2
    print("  [PASS] Test 5: 0x0114491c sets/clears slot on ev 0x31 (0x42d/0x42f); 0x01fcbad8 is pure legality; 0x01d98dcc roundtrip exact")

    # Test 6: IMG7 0x03da15a4(rid)==1 AND 0x03da1628(rid, 0) exact UTF-16LE for 0x400..0x402 & 0x085f..0x0866
    expected_strs = [
        (0x0400, "\uf056  4:3"),
        (0x0401, "\uf056  5:4"),
        (0x0402, "\uf056  65:24"),
        (0x085F, "NOSTALGIC Neg."),
        (0x0860, "REALA ACE"),
        (0x0861, "CUSTOM LUT 1"),
        (0x0862, "CUSTOM LUT 2"),
        (0x0863, "X-M5 16x16x16 3D LUT"),
        (0x0864, "X-M5 16x16x16 3D LUT"),
        (0x0865, "Custom .cube 3D LUT 1"),
        (0x0866, "Custom .cube 3D LUT 2"),
    ]
    for rid, want in expected_strs:
        uc.reg_write(UC_ARM_REG_R0, rid)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(LANG_VALID_FN_VA, RET, count=1000)
        assert uc.reg_read(UC_ARM_REG_R0) == 1, f"0x03da15a4({hex(rid)}) returned {uc.reg_read(UC_ARM_REG_R0)}"

        uc.reg_write(UC_ARM_REG_R0, rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(LANG_RESOLVE_FN_VA, RET, count=1000)
        ptr = uc.reg_read(UC_ARM_REG_R0)
        assert ptr != 0, f"0x03da1628({hex(rid)}, 0) returned NULL"
        raw_u16 = bytes(uc.mem_read(ptr, 64))
        s = raw_u16.split(b"\x00\x00", 1)[0]
        if len(s) % 2:
            s += b"\x00"
        assert s.decode("utf-16le") == want, (hex(rid), s.decode("utf-16le"), want)
    # Also confirm out-of-range rid falls through cleanly to stock 0x03da62ac -> returns 0
    uc.reg_write(UC_ARM_REG_R0, 0x2000); uc.reg_write(UC_ARM_REG_R1, 0)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(LANG_FUNC_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 0
    print("  [PASS] Test 6: 0x03da15a4==1 & 0x03da1628 exact UTF-16LE for 0x400..0x402 & 0x085f..0x0866 + clean fallthrough")

    # Test 7: 0x01142ae4(0x042d, 25..28, 0, 1..4) matches PRO Neg. Std (row 12) and keeps [0x0170f7cc] == 0
    uc.mem_map(0x0170_0000, 0x0001_0000)  # map error flag page containing 0x0170f7cc
    uc.mem_write(SET_TRANS_ERR_FLAG_VA, b"\x00")
    want_cols = (0xD, 0x6, 0xB, 0x5)
    for key in (25, 26, 27, 28):
        for dst_col, want_val in enumerate(want_cols, start=1):
            uc.mem_write(SET_TRANS_ERR_FLAG_VA, b"\xAA")  # poison to confirm 0x01142ae4 clears it
            uc.reg_write(UC_ARM_REG_R0, 0x042D)
            uc.reg_write(UC_ARM_REG_R1, key)
            uc.reg_write(UC_ARM_REG_R2, 0)
            uc.reg_write(UC_ARM_REG_R3, dst_col)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(SET_TRANS_FN_VA, RET, count=2000)
            got = uc.reg_read(UC_ARM_REG_R0)
            err = uc.mem_read(SET_TRANS_ERR_FLAG_VA, 1)[0]
            assert got == want_val, (key, dst_col, hex(got), hex(want_val))
            assert err == 0, f"0x0170f7cc not zero for key={key}, dst_col={dst_col}: {err}"
    print("  [PASS] Test 7: 0x01142ae4(0x042d, 25..28, 0, 1..4) == PRO Neg. Std (0xd,0x6,0xb,0x5), [0x0170f7cc] == 0")

    # Test 8: Verify ALL 25 extended GVFF IDs (0xff000ec5..0xff000edd) across ptr/width/height/kind lookups
    expected_dims = (
        [(150, 42)] * 3 + [(80, 48)] * 3 + [(72, 36)] * 3
        + [(150, 42)] * 4 + [(36, 36)] * 4 + [(80, 48)] * 4 + [(36, 36)] * 4
    )
    for idx, (gid, (ew, eh)) in enumerate(zip(range(0xFF00_0EC5, 0xFF00_0EDE), expected_dims)):
        uc.reg_write(UC_ARM_REG_R0, gid)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(GVFF_GET_PTR_VA, RET, count=1000)
        ptr = uc.reg_read(UC_ARM_REG_R0)
        in_img7 = B7 <= ptr < B7 + len(origs[7])
        in_slot_a = SLOT_A_BASE <= ptr < SLOT_A_BASE + SLOT_A_SIZE
        assert (in_img7 or in_slot_a), f"GVFF {hex(gid)} ptr {hex(ptr)} not in IMG7 or SLOT_A!"
        hdr = bytes(uc.mem_read(ptr, 4))
        assert hdr == b"GVFF", f"GVFF {hex(gid)} @ {hex(ptr)} bad magic {hdr!r}"

        uc.reg_write(UC_ARM_REG_R0, gid)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(GVFF_GET_W_VA, RET, count=1000)
        gw = uc.reg_read(UC_ARM_REG_R0)

        uc.reg_write(UC_ARM_REG_R0, gid)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(GVFF_GET_H_VA, RET, count=1000)
        gh = uc.reg_read(UC_ARM_REG_R0)

        uc.reg_write(UC_ARM_REG_R0, gid)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(GVFF_GET_KIND_VA, RET, count=1000)
        gk = uc.reg_read(UC_ARM_REG_R0)

        assert (gw, gh, gk) == (ew, eh, 1), (hex(gid), (gw, gh, gk), (ew, eh, 1))
    print("  [PASS] Test 8: all 25 GVFF IDs (9 XPan + 16 NN/RA/L1/L2) exact dims/kind=1 in IMG7/SLOT_A (0 in IMG1!)")

    # Test 9: IMG6 0x01ff25ac..0x01ff25bc hardware 3D LUT enable hook
    ISP_CTX = 0x0800_3000
    FRAME_SP = SP - 16
    def _run_lut_en(active: int, ctx_144: int, ctx_5a: int, r5_val: int) -> int:
        uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", active))
        uc.mem_write(ISP_CTX, bytes(0x200))
        uc.mem_write(ISP_CTX + 0x144, bytes([ctx_144]))
        uc.mem_write(ISP_CTX + 0x5A, bytes([ctx_5a]))
        uc.mem_write(FRAME_SP, struct.pack("<4I", 0x1111_1111, 0x2222_2222, 0x3333_3333, RET))
        uc.reg_write(UC_ARM_REG_R4, ISP_CTX)
        uc.reg_write(UC_ARM_REG_R5, r5_val)
        uc.reg_write(UC_ARM_REG_SP, FRAME_SP)
        uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x01FF_25AC, RET, count=1000)
        return uc.reg_read(UC_ARM_REG_R0)

    assert _run_lut_en(0, 0, 4, 0) == 0
    for slot in (1, 2, 3, 4):
        assert _run_lut_en(slot, 0, 4, 0) == 1, f"active={slot} color should enable LUT"
    assert _run_lut_en(1, 0, 2, 0) == 0  # mono/sepia must stay disabled
    assert _run_lut_en(1, 7, 4, 0) == 0  # bypass ([r4+0x144]==7) must stay disabled
    print("  [PASS] Test 9: 0x01ff25bc enables 3D LUT for active_slot=1..4 (color), disables for 0/mono/bypass")

    # Test 10: IMG6 0x01d988d8 UI selection return hook (stops jumping back to NS)
    for active, r0_in, r0_want in [
        (1, 12, 25), (2, 12, 26), (3, 12, 27), (4, 12, 28),
        (0, 12, 12), (1, 5, 5),
    ]:
        uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", active))
        uc.reg_write(UC_ARM_REG_R0, r0_in)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(UI_GET_42D_RET_VA, UI_GET_42D_EXIT_VA, count=1000)
        assert uc.reg_read(UC_ARM_REG_PC) == UI_GET_42D_EXIT_VA
        assert uc.reg_read(UC_ARM_REG_R0) == r0_want, (active, r0_in, uc.reg_read(UC_ARM_REG_R0), r0_want)
    print("  [PASS] Test 10: 0x01d988d8 maps 12 + active_slot=1..4 -> 25..28; preserves 12 (slot 0) and Sepia(5)")

    # Test 11: IMG5 Slot 6 & Slot 7 NOR re-unpack skips (with [0x00e20008] left 0!)
    uc.reg_write(UC_ARM_REG_R0, 99)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(SLOT6_UNPACK_VA, RET, count=100)
    assert uc.reg_read(UC_ARM_REG_R0) == 0

    uc.reg_write(UC_ARM_REG_R4, 99)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(SLOT7_SKIP_VA, SLOT7_RESUME_VA, count=100)
    assert uc.reg_read(UC_ARM_REG_PC) == SLOT7_RESUME_VA
    assert uc.reg_read(UC_ARM_REG_R4) == 0
    print("  [PASS] Test 11: IMG5 0x01273678 returns 0; 0x012738c8 sets r4=0 and jumps to 0x01273a08")

    # Test 12: Verify IMG5 0x012ac220..0x012ac248 is intact & 0x012ac1c8/0x012ac290 return exact dims
    assert bytes(uc.mem_read(0x012A_C220, 0x28)) == origs[5][0x012A_C220 - B5 : 0x012A_C248 - B5]
    for (sz, asp), (want_w, want_h) in [
        ((0, 1), (6240, 4160)),
        ((0, 0), (5536, 4152)),
        ((0, 5), (5200, 4160)),
        ((0, 4), (6240, 2304)),
    ]:
        uc.reg_write(UC_ARM_REG_R0, sz); uc.reg_write(UC_ARM_REG_R1, asp)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x012A_C1C8, RET, count=100)
        got_w = uc.reg_read(UC_ARM_REG_R0)
        uc.reg_write(UC_ARM_REG_R0, sz); uc.reg_write(UC_ARM_REG_R1, asp)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x012A_C290, RET, count=100)
        got_h = uc.reg_read(UC_ARM_REG_R0)
        assert (got_w, got_h) == (want_w, want_h), ((sz, asp), (got_w, got_h), (want_w, want_h))
    print("  [PASS] Test 12: IMG5 0x012ac220..0x012ac248 preserved; 0x012ac1c8/0x012ac290 exact for 3:2/4:3/5:4/65:24")

    # Test 13: IMG6 0x01fc8b04 (0x042d) and 0x01fc8b28 (0x042f) still-mode getter hooks
    FP_TEST = SP - 0x40
    for site_va in (GET_42D_STILL_RET_VA, GET_42F_STILL_RET_VA):
        for active, r0_in, want in [
            (1, 12, 25), (2, 12, 26), (3, 12, 27), (4, 12, 28),
            (0, 12, 12), (1, 5, 5),
        ]:
            uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", active))
            uc.mem_write(FP_TEST - 0x28, struct.pack("<I", 0xDEAD_BEEF))
            uc.reg_write(UC_ARM_REG_FP, FP_TEST)
            uc.reg_write(UC_ARM_REG_R4, 0x042D)
            uc.reg_write(UC_ARM_REG_R0, r0_in)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(site_va, GET_INNER_EXIT_VA, count=1000)
            assert uc.reg_read(UC_ARM_REG_PC) == GET_INNER_EXIT_VA
            got = struct.unpack("<I", uc.mem_read(FP_TEST - 0x28, 4))[0]
            assert got == want, (hex(site_va), active, r0_in, got, want)
    print("  [PASS] Test 13: 0x01fc8b04 (0x042d) & 0x01fc8b28 (0x042f) store 25..28 for active_slot=1..4; preserve 12/Sepia(5)")

    # Test 14: Live-view (0x01fe70a0) & still-capture (0x01fe73f8) 3D LUT gate force-enable hooks
    for fn_va, off_byte, out_reg in [
        (syms["force_lv_lut_en"], 0x20, UC_ARM_REG_R3),
        (syms["force_still_lut_en"], 0x42, UC_ARM_REG_R2),
    ]:
        for active, ctx_5a, want in [
            (1, 4, 1), (2, 4, 1), (3, 4, 1), (4, 4, 1),
            (0, 4, 0), (1, 2, 0),
        ]:
            uc.mem_write(ACTIVE_SLOT_VA, struct.pack("<I", active))
            uc.mem_write(ISP_CTX, bytes(0x200))
            uc.mem_write(ISP_CTX + 0x5A, bytes([ctx_5a]))
            uc.reg_write(UC_ARM_REG_R4, ISP_CTX)
            uc.reg_write(UC_ARM_REG_R0, 0xAAAA_AAAA)
            uc.reg_write(UC_ARM_REG_R1, 0xBBBB_BBBB)
            uc.reg_write(UC_ARM_REG_R2, 0x55)
            uc.reg_write(UC_ARM_REG_R3, 0x66)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(fn_va, RET, count=1000)
            assert uc.reg_read(out_reg) == want, (hex(fn_va), active, ctx_5a, uc.reg_read(out_reg), want)
            assert uc.mem_read(ISP_CTX + off_byte, 1)[0] == want
            assert uc.reg_read(UC_ARM_REG_R0) == 0xAAAA_AAAA
            assert uc.reg_read(UC_ARM_REG_R1) == 0xBBBB_BBBB
    print("  [PASS] Test 14: force_lv_lut_en (0x01fe70a0) & force_still_lut_en (0x01fe73f8) force 1 for color slots 1..4, keep 0 for slot 0/mono")


def main():
    raw_stock = STOCK_DAT.read_bytes()
    assert sdb.sha256_hex(raw_stock) == STOCK_SHA
    cdat = raw_stock.translate(packer.COMPLEMENT)
    _, orig5_raw, _ = packer.extract_record(raw_stock, 5)
    orig5 = orig5_raw + bytes(hyb2.IMG5_DECLARED - len(orig5_raw))

    slot_a_buf, new_ptrs, trans_tbl_va, lut_sources = build_slot_a(orig5)
    origs, patched, syms, gvff_relocated = build_xpan_lut_ram_images(raw_stock, new_ptrs, trans_tbl_va, slot_a_buf)
    slot_a = bytes(slot_a_buf)
    print(f"Built SLOT_A @ {hex(SLOT_A_BASE)}: {len(slot_a)} bytes (relocated {gvff_relocated} IMG1 GVFF icons -> SLOT_A)")
    for k, v in lut_sources.items():
        print(f"  {k}: {v}")

    regions: list[tuple[int, bytes]] = []
    for slot, base in [(1, B1), (5, B5), (6, B6), (7, B7)]:
        slot_regs = hyb2.diff_regions(origs[slot], patched[slot], base)
        if slot == 1:
            assert len(slot_regs) == 0, f"Expected 0 IMG1 diff regions, got {len(slot_regs)}"
        regions.extend(slot_regs)
    total_reg_bytes = sum(len(d) for _, d in regions)
    print(f"Diffed {len(regions)} RAM overlay regions totaling {total_reg_bytes} bytes (0 in IMG1)")

    # Build HYB2 payload: [meta (copied to 0x21000)] + [slot_a (copied to 0x00e88000)]
    id1 = origs[5][hyb2.ID1_ADDR - B5 : hyb2.ID1_ADDR - B5 + hyb2.ID1_SIZE]
    id2 = origs[6][hyb2.ID2_ADDR - B6 : hyb2.ID2_ADDR - B6 + hyb2.ID2_SIZE]
    zeros = [(0x016B_D1D0, 0x016B_E000 - 0x016B_D1D0)]

    meta = bytearray(HYB2_HDR_SIZE)
    id1_off = len(meta); meta += id1
    id2_off = len(meta); meta += id2
    zeros_off = len(meta)
    for za, zs in zeros:
        meta += struct.pack("<2I", za, zs)
    reg_off = len(meta)
    meta += bytes(len(regions) * 12)
    for i, (va, data) in enumerate(regions):
        doff = len(meta)
        meta += data
        struct.pack_into("<3I", meta, reg_off + i * 12, va, len(data), doff)
    # 4-byte align meta end before appending slot_a
    if len(meta) % 4:
        meta += bytes(4 - (len(meta) % 4))
    meta_len = len(meta)
    assert meta_len <= HYB2_META_MAX, f"HYB2 meta {meta_len} > {HYB2_META_MAX}"

    slot_a_off = meta_len
    slot_a_size = len(slot_a)
    payload_buf = bytearray(meta) + slot_a
    total_bytes = len(payload_buf)

    struct.pack_into(
        "<16I", payload_buf, 0,
        HYB2_MAGIC, total_bytes, 0, len(regions),
        hyb2.ID1_ADDR, hyb2.ID1_SIZE, id1_off,
        hyb2.ID2_ADDR, hyb2.ID2_SIZE, id2_off,
        reg_off, len(zeros), zeros_off,
        meta_len, slot_a_off, slot_a_size,
    )
    struct.pack_into("<I", payload_buf, 8, sdb.crc32_u32(memoryview(payload_buf)[12:]))
    payload = bytes(payload_buf)

    stub = assemble_hyb2_lut_stub()
    print("Running all 14 Unicorn ARM32 verification tests for Milestone 2 (HYB2 XPan + 3D LUT)...")
    verify_all_unicorn(stub, payload, meta_len, slot_a, origs, patched, syms)

    # Patch X-E4 stage-2 loader (256 KiB) with 4 HYB2 hooks + green LED latch + stub + payload
    loader = bytearray(cdat[0x20274 : 0x60274])
    assert sdb._u32(loader, 0xADB0) == 1
    led_writes, green_pin = sdb.verified_xe4_green_led_writes(origs[5], loader)
    sdb._put_u32(loader, sdb.XE4_GPIO_PORT14_OFF + 20, sdb._u32(loader, sdb.XE4_GPIO_PORT14_OFF + 20) | (1 << green_pin))

    def arm_b(pc, tgt, cond=0xE, link=False):
        d = tgt - (pc + 8)
        assert (d & 3) == 0 and -(1 << 25) <= d < (1 << 25)
        return ((cond & 0xF) << 28) | (0x0B000000 if link else 0x0A000000) | ((d >> 2) & 0xFFFFFF)

    hooks = [
        (0x0154, 0x0B00_0400, arm_b(0x0154, HYB2_STUB_BASE + 0x000, cond=0x0, link=True), "bleq hyb2_stage"),
        (0x0640, 0xEB00_01B7, arm_b(0x0640, HYB2_STUB_BASE + 0x100, cond=0xE, link=True), "bl   hyb2_unpack_all"),
        (0x0C70, 0xEB00_0603, arm_b(0x0C70, HYB2_STUB_BASE + 0x300, cond=0xE, link=True), "bl   hyb2_core3_lz_loop"),
        (0x0180, 0xE1A0_F003, arm_b(0x0180, HYB2_STUB_BASE + 0x400, cond=0xE, link=False), "b    hyb2_verify_patch"),
    ]
    for addr, exp_old, new_w, tag in hooks:
        got = sdb._u32(loader, addr)
        assert got == exp_old, f"hook {tag} @ {hex(addr)}: got {hex(got)}, exp {hex(exp_old)}"
        sdb._put_u32(loader, addr, new_w)

    loader[HYB2_STUB_BASE : HYB2_STUB_BASE + len(stub)] = stub
    ffboot = bytes(loader) + payload
    ffinit = sdb.build_xe4_ffinit(cdat, ffboot, led_writes, fast_read=False)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "ffinit.bin").write_bytes(ffinit)
    (OUT_DIR / "ffboot.bin").write_bytes(ffboot)

    report = {
        "milestone": "2 (X-E4 v2.01 HYB2 Zero-Flash: XPan 65:24/4:3/5:4 + 4 Independent 16^3 3D LUT Slots, Stock Film Sims Intact)",
        "flash_writes": 0,
        "fast_read": False,
        "preloader_flag_e20008": 0,
        "film_sim_keys": "25..28",
        "hardware_verified": False,
        "unicorn_tests_passed": "14/14",
        "img1_diff_regions": 0,
        "gvff_relocated_to_slot_a": gvff_relocated,
        "film_sim_gvff_icons": "16 (NN/RA/L1/L2 x Main/Direct/Q/OSD, 0xff000ece..0xff000edd)",
        "string_ids": "0x085f..0x0866 (Film Sim), 0x0400..0x0402 (XPan)",
        "regions_count": len(regions),
        "overlay_bytes": total_reg_bytes,
        "hyb2_meta_bytes": meta_len,
        "slot_a_base": hex(SLOT_A_BASE),
        "slot_a_bytes": slot_a_size,
        "active_slot_va": hex(ACTIVE_SLOT_VA),
        "lut_sources": lut_sources,
        "symbols": {k: hex(v) for k, v in syms.items()},
        "ffinit": {"bytes": len(ffinit), "crc32": hex(sdb.crc32_u32(ffinit)), "sha256": sdb.sha256_hex(ffinit)},
        "ffboot": {"bytes": len(ffboot), "crc32": hex(sdb.crc32_u32(ffboot)), "sha256": sdb.sha256_hex(ffboot)},
    }
    (OUT_DIR / "build_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
