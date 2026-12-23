"""Build & Unicorn-verify X-E4 v2.01 HYB2 Hybrid Internal-NOR Fast SD-Boot (ffinit.bin + ffboot.bin).

Milestone 1B of Plan 1:
  - Boots unmodified stock official FWUP0026.DAT from internal NOR into RAM (~3-5 s cold boot)
  - Applies our complete XPan 65:24 + 4:3 + 5:4 + live-view + resolution text + 9 native GVFF icons
    + AF-C bbox fix + RAM-only L 4:3/5:4/65:24 menu labels purely in RAM!
  - Preserves 100% of stock film simulations (including Sepia & Monochrome!)
  - Zero internal NOR flash writes; normal power-on (or removing SD card) boots 100% stock.
  - Trigger SD boot: hold [Front Command Dial (press) + Top Fn button] while powering on.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_FPEXC,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import xe4_packer as packer
import gvff_resources as G
import build_xe4_sd_boot as sdb

STOCK_DAT = ROOT / "firmware" / "FWUP0026.DAT"
STOCK_SHA = "ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2"
OUT_DIR = ROOT / "output" / "XE4_HYB2_XPAN_v201"

B1 = 0x001E_0000
B5 = 0x0102_1000
B6 = 0x01D8_5000
B7 = 0x03A5_2000
IMG5_DECLARED = 0x69D000

# Verified executable caves (on stock X-E4 v2.01 — no Stage 1 stubs present, full IMG6 gap free!)
CAVE5_START = 0x013D_9E5C
CAVE5_END = 0x013D_A000
CAVE6_START = 0x01D8_5040
CAVE6_END = 0x01D8_6000
FDI_NEW_VA = 0x016B_D800

# HYB2 layout inside X-E4 stage-2 loader's free 128 KiB gap (0x00020000..0x0003FFFF)
HYB2_STUB_BASE = 0x0002_0000
HYB2_META_BASE = 0x0002_1000
HYB2_META_MAX = 0x0001_F000   # 124 KiB
HYB2_READY_FLAG = 0x0002_06FC
HYB2_MAGIC = 0x3242_5948      # "HYB2"
HYB2_HDR_SIZE = 0x40

# Identity check windows in stock IMG5 & IMG6 (verified before patching RAM)
ID1_ADDR, ID1_SIZE = 0x0102_1000, 0x100
ID2_ADDR, ID2_SIZE = 0x01D8_5000, 0x100

SPECS = [
    (3, 8, 0, 5536, 4152, "4:3"),
    (4, 9, 5, 5200, 4160, "5:4"),
    (5, 10, 4, 6240, 2304, "65:24"),
]
DIMS = {0: (5536, 4152), 4: (6240, 2304), 5: (5200, 4160)}

ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)


def asm(code: str, addr: int) -> bytes:
    enc, _ = ks.asm(".cpu cortex-a7;\n" + code, addr)
    return bytes(enc)


def pad_nop(code: bytes, length: int) -> bytes:
    assert len(code) <= length and length % 4 == 0, (len(code), length)
    return code + b"\x00\xf0\x20\xe3" * ((length - len(code)) // 4)


def assemble_hyb2_stub() -> bytes:
    """Assemble audited ARMv7-A (Cortex-A7, 0 NEON, 0 VFP) HYB2 stub for X-E4 v2.01 at 0x00020000.

    Layout:
      0x20000: hyb2_stage         (hooked from loader 0x0154 bleq 0x115c)
      0x20100: hyb2_unpack_all    (hooked from loader 0x0640 bl   0x0d24)
      0x20300: hyb2_core3_lz_loop (hooked from loader 0x0c70 bl   0x2484)
      0x20400: hyb2_verify_patch  (hooked from loader 0x0180 mov  pc, r3)
      0x205C0: helpers (red_led_halt, memcpy32, memcmp32, crc32, dcache_clean_range)
    """
    buf = bytearray(b"\x00\xf0\x20\xe3" * (0x700 // 4))  # 1,792 bytes NOP-filled (ready flag at 0x206fc = 0)
    struct.pack_into("<I", buf, 0x6FC, 0)

    def place(off: int, code: str, max_len: int):
        va = HYB2_STUB_BASE + off
        enc = asm(code, va)
        assert len(enc) <= max_len, f"section {hex(va)} len {len(enc)} > {max_len}"
        buf[off : off + len(enc)] = enc

    # -------------------------------------------------------------------------
    # 0x20000: hyb2_stage (Core 0, before IMG0 overwrites 0x40000)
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
        ldr     r2, [r4, #4]          @ total_bytes
        movw    r5, #{HYB2_META_MAX & 0xFFFF}
        movt    r5, #{HYB2_META_MAX >> 16}
        cmp     r2, r5
        bhi     0x205c0
        mov     r0, r4                @ src = 0x40000
        movw    r1, #{HYB2_META_BASE & 0xFFFF}
        movt    r1, #{HYB2_META_BASE >> 16}
        bl      0x20600               @ memcpy32(src=r0, dst=r1, len=r2)
        dsb     sy
        mov     r0, #0
        mov     lr, fp
        movw    ip, #0x115c           @ stock X-E4 Core 0 init
        movt    ip, #0x0000
        bx      ip
    """, 0x100)

    # -------------------------------------------------------------------------
    # 0x20100: hyb2_unpack_all (Core 0, replaces `bl 0x0d24` at loader 0x0640)
    # -------------------------------------------------------------------------
    # Calls stock 0x0d24 (Slot 5 IMG5), then unpacks Slot 6 (IMG6), Slot 7 (IMG7),
    # Slot 1 (IMG1) via X-E4's own NOR + Core 3 LZ helpers, copies Slot 2 (RES2),
    # and sets [0x00e20008] = 1 so the OS skips re-unpacking from NOR.
    place(0x100, """
        push    {r4-r11, lr}
        bl      0x0d24                @ stock Slot 5 (IMG5) unpack
        adr     r0, desc_slot6
        bl      unpack_one_lz
        adr     r0, desc_slot7
        bl      unpack_one_lz
        adr     r0, desc_slot1
        bl      unpack_one_lz
        @ Copy Slot 2 (RES2): NOR 0x01da0000 -> RAM 0x008e0000, size 0x000c0000
        movw    r5, #0x0000
        movt    r5, #0x008e
        movw    r7, #0x0000
        movt    r7, #0x01da
        movw    r4, #0x0000
        movt    r4, #0x000c
      res2_loop:
        cmp     r4, #0
        beq     res2_done
        mov     r6, #0x20000
        cmp     r4, r6
        movlo   r6, r4
        mov     r0, r7
        bl      0x8144                @ NOR translate
        mov     r1, r0
        mov     r0, r5
        mov     r2, r6
        mov     r3, #0
        bl      0x6e00                @ NOR read
        add     r5, r5, r6
        add     r7, r7, r6
        sub     r4, r4, r6
        b       res2_loop
      res2_done:
        movw    r3, #0x0008
        movt    r3, #0x00e2
        mov     r2, #1
        str     r2, [r3]              @ mark all slots preloaded in RAM
        dsb     sy
        mov     r0, #0
        pop     {r4-r11, pc}

      unpack_one_lz:
        push    {r4-r10, lr}
        mov     r9, r0
        mov     r8, #1
        ldr     r1, [r9, #8]          @ bss_sz
        cmp     r1, #0
        beq     no_bss
        ldr     r0, [r9, #4]          @ bss_addr
        mov     r2, #0
        bl      0x22d4                @ DMA BSS zero start
        mov     r8, r0
      no_bss:
        movw    r3, #0xadb4           @ LZ staging buf ptr
        movt    r3, #0
        ldr     r5, [r3]
        ldr     r7, [r9, #12]         @ flash_off
        ldr     r4, [r9, #16]         @ flash_sz
        ldr     r0, [r9, #0]          @ dst_va
        mov     r1, r5
        bl      0x2328                @ LZ init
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
        bl      0x2410                @ LZ feed
        add     r6, r6, #0x20000
        b       lz_chunk
      lz_finish:
        bl      0x2430                @ LZ finish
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
      desc_slot1:
        .word 0x001e0000, 0x00000000, 0x00000000, 0x01a00000, 0x00320000
    """, 0x200)

    # -------------------------------------------------------------------------
    # 0x20300: hyb2_core3_lz_loop (Core 3, replaces `bl 0x2484` at loader 0x0c70)
    # -------------------------------------------------------------------------
    place(0x300, """
        push    {r4, r5, lr}
        mov     r4, #4                @ 4 LZ slots: 5, 6, 7, 1
        movw    r5, #0xbe3c           @ Core 3 LZ status word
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

    # -------------------------------------------------------------------------
    # 0x20400: hyb2_verify_patch (All 4 cores, replaces `mov pc, r3` at loader 0x0180)
    # -------------------------------------------------------------------------
    # Header at 0x21000 (0x40 bytes = 16 uint32s):
    #   +0x00 magic      +0x04 total_bytes +0x08 crc32      +0x0c num_regions
    #   +0x10 id1_addr   +0x14 id1_size    +0x18 id1_off    +0x1c id2_addr
    #   +0x20 id2_size   +0x24 id2_off     +0x28 reg_off    +0x2c num_zeros
    #   +0x30 zeros_off  +0x34 reserved0   +0x38 reserved1  +0x3c reserved2
    # Each region entry (12 B): (dst_va, byte_len, data_off_from_meta)
    # Each zero entry   ( 8 B): (dst_va, byte_len)
    place(0x400, f"""
        mov     r8, r0                @ preserve OS arg0
        mov     r9, r1                @ preserve OS arg1
        mov     r10, r3               @ preserve OS entry PC
        mrc     p15, 0, r0, c0, c0, 5 @ MPIDR
        tst     r0, #3
        bne     secondary_wait

        movw    r4, #{HYB2_META_BASE & 0xFFFF}
        movt    r4, #{HYB2_META_BASE >> 16}
        ldr     r5, [r4, #0]
        movw    r6, #{HYB2_MAGIC & 0xFFFF}
        movt    r6, #{HYB2_MAGIC >> 16}
        cmp     r5, r6
        bne     0x205c0

        @ Verify identity window 1 & 2 against stock RAM
        ldr     r0, [r4, #0x10]
        ldr     r2, [r4, #0x14]
        ldr     r1, [r4, #0x18]
        add     r1, r4, r1
        bl      0x20618               @ memcmp32(r0, r1, r2) -> 0 on match
        cmp     r0, #0
        bne     0x205c0

        ldr     r0, [r4, #0x1c]
        ldr     r2, [r4, #0x20]
        ldr     r1, [r4, #0x24]
        add     r1, r4, r1
        bl      0x20618
        cmp     r0, #0
        bne     0x205c0

        @ Zero any declared tail/slack regions first (e.g. IMG5 declared slack 0x16bd1d0..0x16be000)
        ldr     r7, [r4, #0x2c]       @ num_zeros
        ldr     r11, [r4, #0x30]      @ zeros_off
        add     r11, r4, r11
      zero_loop:
        cmp     r7, #0
        beq     apply_regions
        ldr     r0, [r11, #0]         @ dst
        ldr     r2, [r11, #4]         @ len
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
        bl      0x20690               @ dcache_clean_range(start=r0, end=r1)
        add     r11, r11, #8
        sub     r7, r7, #1
        b       zero_loop

      apply_regions:
        ldr     r7, [r4, #0x0c]       @ num_regions
        ldr     r11, [r4, #0x28]      @ reg_off
        add     r11, r4, r11
      reg_loop:
        cmp     r7, #0
        beq     flush_and_go
        ldr     r1, [r11, #0]         @ dst_va
        ldr     r2, [r11, #4]         @ byte_len (4-byte aligned)
        ldr     r0, [r11, #8]         @ data_off
        add     r0, r4, r0            @ src
        bl      0x20600               @ memcpy32(src=r0, dst=r1, len=r2)
        ldr     r0, [r11, #0]
        ldr     r1, [r11, #4]
        add     r1, r0, r1
        bl      0x20690               @ dcache_clean_range(start=r0, end=r1)
        add     r11, r11, #12
        sub     r7, r7, #1
        b       reg_loop

      flush_and_go:
        mov     r0, #0
        dsb     sy
        mcr     p15, 0, r0, c7, c5, 0 @ ICIALLU (invalidate I-cache)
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
        mcr     p15, 0, r0, c7, c5, 0 @ ICIALLU
        dsb     sy
        isb     sy

      enter_os:
        mov     r0, r8
        mov     r1, r9
        mov     r3, r10
        bx      r3
    """, 0x1C0)

    # -------------------------------------------------------------------------
    # 0x205C0: red_led_halt (solid red LED P14.2 on error; green P14.3 off)
    # -------------------------------------------------------------------------
    place(0x5C0, """
        movw    r0, #0x1384           @ Port 14 direction = 0xFFF41384
        movt    r0, #0xfff4
        movw    r1, #0x000c           @ bits 2,3 output
        movt    r1, #0x000c
        str     r1, [r0]
        movw    r0, #0x1380           @ Port 14 data = 0xFFF41380
        movt    r0, #0xfff4
        movw    r1, #0x0004           @ bit 2 (red) HIGH, bit 3 (green) LOW
        movt    r1, #0x000c
        str     r1, [r0]
        dsb     sy
      halt:
        wfe
        b       halt
    """, 0x40)

    # 0x20600: memcpy32(r0=src, r1=dst, r2=len_bytes)
    place(0x600, """
        cmp     r2, #0
        bxeq    lr
        ldr     r3, [r0], #4
        str     r3, [r1], #4
        sub     r2, r2, #4
        b       0x20600
    """, 0x18)

    # 0x20618: memcmp32(r0=a, r1=b, r2=len_bytes) -> r0=0 if equal else 1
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

    # 0x20640: bitwise IEEE CRC-32(r0=ptr, r1=len) -> r0=crc32
    place(0x640, """
        push    {r4, r5, lr}
        mvn     r2, #0                @ crc = 0xFFFFFFFF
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

    # 0x20690: dcache_clean_range(r0=start, r1=end) (32-byte cache line DCCMVAC)
    place(0x690, """
        bic     r0, r0, #31
      dc_loop:
        cmp     r0, r1
        bhs     dc_done
        mcr     p15, 0, r0, c7, c10, 1 @ DCCMVAC
        add     r0, r0, #32
        b       dc_loop
      dc_done:
        dsb     sy
        bx      lr
    """, 0x40)

    return bytes(buf)


def diff_regions(orig: bytes, patched: bytes, base_va: int, merge_gap: int = 16) -> list[tuple[int, bytes]]:
    """Extract 4-byte-aligned minimal diff regions between orig and patched."""
    assert len(orig) == len(patched) and len(orig) % 4 == 0
    spans: list[list[int]] = []
    for off in range(0, len(orig), 4):
        if orig[off : off + 4] != patched[off : off + 4]:
            if spans and off <= spans[-1][1] + merge_gap:
                spans[-1][1] = off + 4
            else:
                spans.append([off, off + 4])
    return [(base_va + s, bytes(patched[s:e])) for s, e in spans]


def build_xpan_ram_images(raw_stock: bytes) -> tuple[dict[int, bytes], dict[int, bytes]]:
    """Apply our full XPan 65:24/4:3/5:4 + live-view + GVFF icons + AF-C + RAM labels on STOCK images."""
    _, orig1, _ = packer.extract_record(raw_stock, 1)
    _, orig5_raw, _ = packer.extract_record(raw_stock, 5)
    _, orig6, _ = packer.extract_record(raw_stock, 6)
    _, orig7, _ = packer.extract_record(raw_stock, 7)

    assert len(orig5_raw) == 0x69C1D0
    orig5 = orig5_raw + bytes(IMG5_DECLARED - len(orig5_raw))

    img1 = bytearray(orig1)
    img5 = bytearray(orig5)
    img6 = bytearray(orig6)
    img7 = bytearray(orig7)

    c5 = CAVE5_START
    c6 = CAVE6_START

    def p1(va, data):
        img1[va - B1 : va - B1 + len(data)] = data

    def p5(va, data):
        img5[va - B5 : va - B5 + len(data)] = data

    def p6(va, data):
        img6[va - B6 : va - B6 + len(data)] = data

    def p7(off, data):
        img7[off : off + len(data)] = data

    def alloc5(code_str):
        nonlocal c5
        va = c5
        code = asm(code_str, va)
        assert va + len(code) <= CAVE5_END and img5[va - B5 : va - B5 + len(code)] == bytes(len(code))
        p5(va, code)
        c5 = (va + len(code) + 3) & ~3
        return va

    def alloc6(code_str):
        nonlocal c6
        va = c6
        code = asm(code_str, va)
        assert va + len(code) <= CAVE6_END and img6[va - B6 : va - B6 + len(code)] == bytes(len(code))
        p6(va, code)
        c6 = (va + len(code) + 3) & ~3
        return va

    # 1. Scalar width (0x12ac1c8) & height (0x12ac290) — exact 0x58-byte camera-verified Stage 2 stubs
    #    (MUST NOT exceed 0x58 bytes: 0x012ac220..0x012ac248 is a separate function called on photo capture!)
    p5(0x12AC1C8, pad_nop(asm("""
        cmp r0, #0; bne table; cmp r1, #0; movweq r0, #5536; bxeq lr
        cmp r1, #4; movweq r0, #6240; bxeq lr; cmp r1, #5; movweq r0, #5200; bxeq lr
      table:
        cmp r1, #3; movhi r1, #4; cmpls r1, r1
        movw r3, #0x1150; movt r3, #0x0161; add r0, r0, r0, lsl #2
        add r0, r0, r1; ldr r0, [r3, r0, lsl #2]; bx lr
    """, 0x12AC1C8), 0x58))
    p5(0x12AC290, pad_nop(asm("""
        cmp r0, #0; bne table; cmp r1, #0; movweq r0, #4152; bxeq lr
        cmp r1, #4; movweq r0, #2304; bxeq lr; cmp r1, #5; movweq r0, #4160; bxeq lr
      table:
        cmp r1, #3; movhi r1, #4; cmpls r1, r1
        movw r3, #0x1434; movt r3, #0x0161; add r0, r0, r0, lsl #2
        add r0, r0, r1; ldr r0, [r3, r0, lsl #2]; bx lr
    """, 0x12AC290), 0x58))
    assert bytes(img5[0x012AC220 - B5 : 0x012AC248 - B5]) == orig5[0x012AC220 - B5 : 0x012AC248 - B5]

    # 2. Capture/AF geometry (0x12ab540)
    coords_va = alloc6("""
        ldrb r3, [r0, #0xa26]; cmp r3, #0; bne original
        ldrb r3, [r4, #0x5be]; cmp r3, #0; beq r43; cmp r3, #4; beq r6524; cmp r3, #5; bne original
        movw r7, #5200; movw r8, #4160; b common
      r43: movw r7, #5536; movw r8, #4152; b common
      r6524: movw r7, #6240; movw r8, #2304
      common:
        ldr r3, [r4, #0x53c]; ldr r2, [r4, #0x540]; str r3, [fp, #-0x44]; str r2, [fp, #-0x40]
        ldr r2, [r4, #0x568]; movw r0, #4160; mul r0, r2, r8; movw r1, #4160; udiv r0, r0, r1
        str r0, [fp, #-0x4c]; ldr r2, [r4, #0x54c]; ldr r3, [r4, #0x550]
        movw r0, #6240; mul r1, r2, r7; udiv r6, r1, r0; movw r0, #4160; mul r1, r3, r8; udiv r5, r1, r0
        add r0, r4, #0x3f00; ldrb r0, [r0, #0xc1]; cmp r0, #1; bne sec_chk
        ldr r2, [r4, #0x544]; sub r2, r6, r2; ldr r0, [r4, #0x548]; sub r3, r5, r0; b apply_d
      sec_chk:
        ldrb r0, [r4, #0x612]; cmp r0, #1; bne normal_m
        mov r2, #0; mov r3, #0; b apply_d
      normal_m:
        add r0, r4, #0xb00; add r0, r0, #0xc; ldrh r2, [r0]; ldrh r3, [r0, #2]
        cmp r2, #0; cmpeq r3, #0; bne has_m; mov r2, #0; mov r3, #0; b apply_d
      has_m:
        sub r0, r6, r2; sub r1, r5, r3; mov r2, r0; str r2, [fp, #-0x34]
        mul r0, r2, r7; sdiv r3, r0, r8
      apply_d:
        sub r6, r6, r2; sub r5, r5, r3
        ldrb r0, [r4, #0xb52]; cmp r0, #1; moveq lr, r2, asr #1; moveq sl, r3, asr #1; movne lr, #0; movne sl, #0
        b 0x12abe70
      original:
        ldrb r3, [r0, #0xa26]; b 0x12ab544
    """)
    p5(0x12AB540, asm(f"b {coords_va:#x}", 0x12AB540))

    # 3. Capacity selector & reservation
    cap_gate = alloc5("""
        cmp r0, #1; beq 0x12a991c; cmp r1, #0; bne 0x12a98c8
        cmp r3, #0; cmpne r3, #4; cmpne r3, #5; moveq r3, #1; b 0x12a98c8
    """)
    p5(0x12A98C0, asm(f"b {cap_gate:#x}", 0x12A98C0))
    p5(0x12AC2E8, pad_nop(asm("""
        cmp r0, #0; bne scan; cmp r2, #0; cmpne r2, #4; cmpne r2, #5; moveq r2, #1
      scan: movw ip, #0x0980; movt ip, #0x0161
      loop: ldrb r3, [ip]; cmp r3, #12; beq missing; cmp r3, r0; bne next
        ldrb r3, [ip, #1]; cmp r3, r1; bne next; ldrb r3, [ip, #2]; cmp r3, r2; bne next
        ldr r0, [ip, #4]; bx lr
      next: add ip, ip, #8; b loop
      missing: mov r0, #0; bx lr
    """, 0x12AC2E8), 0x68))

    # 4. Ratio-pair init, classifier, whitelist
    p5(0x12ADA78, pad_nop(asm("""
        cmp r1, #7; bxhi lr; cmp r1, #6; bxeq lr; adr r3, ratios
        ldr r3, [r3, r1, lsl #2]; strh r3, [r0]; lsr r3, r3, #16; strh r3, [r0, #2]; bx lr
      ratios: .word 0x00040003, 0x00030002, 0x00100009, 0x00010001, 0x00410018, 0x00050004, 0, 0x00110009
    """, 0x12ADA78), 0x9C))
    p5(0x12B0BC0, pad_nop(asm("""
        ldrh r3, [r0]; cmp r3, #1; cmpne r3, #2; cmpne r3, #9; cmpne r3, #4; cmpne r3, #24
        movne r0, #0; bxne lr; push {r1, lr}; ldrh r1, [r0, #2]; mov r0, #0
        cmp r3, #2; cmpeq r1, #3; moveq r0, #1; popeq {r1, pc}
        cmp r3, #9; bne not9; cmp r1, #16; moveq r0, #2; cmp r1, #17; moveq r0, #7; pop {r1, pc}
      not9: cmp r3, #1; cmpeq r1, #1; moveq r0, #3; popeq {r1, pc}
        cmp r3, #24; cmpeq r1, #65; moveq r0, #4; popeq {r1, pc}
        cmp r3, #4; cmpeq r1, #5; moveq r0, #5; pop {r1, pc}
    """, 0x12B0BC0), 0x8C))
    p5(0x161171C, bytes([0, 0]))

    # 5. Inner-YC ratio fit & crop
    inner_a4 = alloc5("mov r2, #24; mov lr, #65; b 0x12ab300")
    inner_a5 = alloc5("mov r2, #4; mov lr, #5; b 0x12ab300")
    p5(0x12AB2B8, struct.pack("<2I", inner_a4, inner_a5))
    inner_wrap = alloc6("""
        cmp r8, #4; cmpne r8, #5; bne orig; sub sp, sp, #24
        ldr r0, [r4, #0x10]; lsr r0, r0, #1; ldr r1, [r4, #0x14]; mov r2, r8; mov r3, sp
        bl 0x12ab294; ldr r6, [sp]; ldr r0, [sp, #4]; add sp, sp, #24; b 0x214c9f0
      orig: ldrb r3, [fp, #0xc]; b 0x214c9a0
    """)
    p6(0x214C99C, asm(f"b {inner_wrap:#x}", 0x214C99C))

    # 6. Still detection L 5:4
    det_stub = alloc6("""
        cmp r1, #3; beq 0x20e9a70; cmp r1, #5; bne 0x20e9904
        push {r0, r2}; ldrb r0, [r4, #0xa26]; cmp r0, #0; pop {r0, r2}; beq 0x20e9a70; b 0x20e9904
    """)
    p6(0x20E98FC, asm(f"b {det_stub:#x}", 0x20E98FC))

    # 7. Working-window producers
    work_common = alloc6("""
        ldrb r1, [r0, #0xa26]; cmp r1, #0; bxne lr
        ldrb r1, [r0, #0x5be]; cmp r1, #0; beq r43; cmp r1, #4; beq r6524; cmp r1, #5; bxne lr
        movw r1, #5200; movw r2, #4160; b comp
      r43: movw r1, #5536; movw r2, #4152; b comp
      r6524: movw r1, #6240; movw r2, #2304
      comp:
        push {r4-r7, lr}; mov r4, r0; mov r5, r1; mov r6, r2; movw r7, #6240
        ldr r0, [r4, #0x568]; mul r0, r6, r0; movw r1, #4160; udiv r0, r0, r1; str r0, [r4, #0x538]
        ldr r0, [r4, #0x55c]; mul r0, r5, r0; udiv r5, r0, r7
        ldr r0, [r4, #0x578]; mul r0, r6, r0; udiv r6, r0, r1
        str r5, [r4, #0x53c]; str r6, [r4, #0x540]; str r5, [r4, #0x524]; str r6, [r4, #0x528]
        str r5, [r4, #0x544]; str r6, [r4, #0x548]; pop {r4-r7, pc}
    """)
    ws1 = alloc6(f"push {{r0-r3, ip, lr}}; mov r0, r4; bl {work_common:#x}; pop {{r0-r3, ip, lr}}; sub sp, fp, #0x14; b 0x20e8f08")
    ws2 = alloc6(f"push {{r0-r3, ip, lr}}; mov r0, r4; bl {work_common:#x}; pop {{r0-r3, ip, lr}}; ldr r5, [sb, #0xc]; b 0x20ee3b8")
    p6(0x20E8F04, asm(f"b {ws1:#x}", 0x20E8F04))
    p6(0x20EE3B4, asm(f"b {ws2:#x}", 0x20EE3B4))

    # 8. Pair-to-dimension query
    pq_stub = alloc6("""
        push {r4-r7, fp, lr}; add fp, sp, #20; sub r3, r1, #1; cmp r3, #13; bhi 0x20dfde0
        cmp r1, #5; beq 0x20dfde0; ldrh r3, [r2]
        cmp r3, #24; ldrheq ip, [r2, #2]; cmpeq ip, #65; beq new_p
        cmp r3, #4; ldrheq ip, [r2, #2]; cmpeq ip, #5; bne fb
      new_p: mov r5, r1; mov r6, r2; mov r7, r0; mov r0, r1; bl 0x12b0b0c; cmp r0, #0; bne rej
        mov r0, r7; mov r1, r5; mov r2, r6; mov r4, #1; b 0x20dfd50
      rej: mov r4, #0; b 0x20dfde4
      fb: b 0x20dfc90
    """)
    p6(0x20DFC88, asm(f"b {pq_stub:#x}; nop", 0x20DFC88))

    # 9. FDI 7-ratio table
    fdi_old = 0x2635D54
    fdi_rows = []
    for mode in range(3):
        grp = [list(struct.unpack_from("<11I", orig6, fdi_old - B6 + mode * 0xB0 + a * 44)) for a in range(4)]
        if mode == 0 and grp[0][5] == 0 and grp[0][7] == 0 and grp[0][1] == 900 and grp[0][9] == 800:
            grp[0][5] = 50; grp[0][7] = 50
        cw, ch = grp[0][1:3]
        for a in (4, 5, 6):
            r = list(grp[0]); height = grp[3][10]
            if a == 4: w = grp[2][9]; h = (w * 24 // 65) & ~3
            else: w = (height * (5 if a == 5 else 7) // (4 if a == 5 else 6)) & ~3; h = height
            left = (cw - w) // 2; top = (ch - h) // 2
            r[5:11] = [left, top, cw - w - left, ch - h - top, w, h]
            grp.append(r)
        fdi_rows.append(grp)
    p5(FDI_NEW_VA, b"".join(struct.pack("<11I", *r) for grp in fdi_rows for r in grp))
    for a in [0x214D518, 0x214D7F4, 0x214DA58, 0x214DACC, 0x214DAF4, 0x214DD40, 0x214DE80, 0x214E04C]:
        w0, w1 = struct.unpack_from("<2I", orig6, a - B6)
        reg = (w0 >> 12) & 15
        p6(a, asm(f"movw r{reg}, #{FDI_NEW_VA & 0xFFFF}; movt r{reg}, #{FDI_NEW_VA >> 16}", a))
        for d in (8, 12, 16):
            ws = struct.unpack_from("<I", orig6, a + d - B6)[0]
            if (ws & 0x0FF00FFF) == 0x03A000B0:
                p6(a + d, asm(f"movw r{(ws >> 12) & 15}, #{7 * 0x2C}", a + d))
                break
    for a, reg in [(0x214D940, 1), (0x214D958, 2)]:
        p6(a, asm(f"cmp r{reg}, #6", a))

    # 10. AF-S 4:3 grid + Review layout + Live-view wrapper + OSD remaining-count
    p5(0x13DB228, b"\x0b")
    for idx, vals in {
        0:  (0, 0,  900, 600, 50,   0,  800, 600,  900, 600, 1152),
        4:  (0, 0,  900, 600,  0, 134,  900, 332,  900, 600, 1152),
        5:  (0, 0,  900, 600, 76,   0,  748, 600,  900, 600, 1152),
        7:  (0, 0, 1024, 768,  0,   0, 1024, 768, 1024, 768, 1152),
        11: (0, 43, 1024, 682, 0, 195, 1024, 378, 1024, 682, 1152),
        12: (0, 0, 1024, 768, 32,   0,  960, 768, 1024, 768, 1152),
    }.items():
        p6(0x2509DD0 + idx * 32, struct.pack("<16H", *vals, 0, 0, 0, 0, 0))

    preview_wrap = alloc6("""
        push {r4-r8, lr}; sub sp, sp, #16; mov r4, r3; mov r6, r0; mov r7, r1; mov r8, r2
        add ip, sp, #40; ldm ip, {r0-r2}; stm sp, {r0-r2}; ldr r5, [sp, #8]
        mov r0, r6; mov r1, r7; mov r2, r8; bl 0x12f7d74
        cmp r6, #1; bne done; mov r0, r7; mov r1, r8; bl 0x1336ba4; cmp r0, #3; bhi done
        ldrh r6, [r4]; ldrh r7, [r4, #2]
        cmp r6, #3; cmpeq r7, #4; beq fit; cmp r6, #4; cmpeq r7, #5; beq fit; cmp r6, #24; cmpeq r7, #65; bne done
      fit:
        ldr r0, [r5, #40]; ldr r1, [r5, #44]; mul r2, r0, r6; mul r3, r1, r7; cmp r2, r3
        udivhi r0, r3, r6; bichi r0, r0, #1; udivlo r1, r2, r7; biclo r1, r1, #1
        ldr r2, [r5, #40]; sub r2, r2, r0; ldr r3, [r5, #44]; sub r3, r3, r1
        str r0, [r5, #40]; str r1, [r5, #44]; lsr r6, r2, #1; lsr r7, r3, #1; sub r8, r2, r6; sub lr, r3, r7
        ldr r0, [r5, #32]; ldr r1, [r5, #36]; add r0, r0, r6; add r1, r1, r8; str r0, [r5, #32]; str r1, [r5, #36]
        ldr r0, [r5, #24]; ldr r1, [r5, #28]; add r0, r0, r7; add r1, r1, lr; str r0, [r5, #24]; str r1, [r5, #28]
        ldr r0, [r5, #48]; ldr r1, [r5, #52]; add r0, r0, r6; add r1, r1, r7; str r0, [r5, #48]; str r1, [r5, #52]
      done: mov r0, r5; add sp, sp, #16; pop {r4-r8, pc}
    """)
    for site in (0x236731C, 0x23673D0, 0x2367D08):
        p6(site, asm(f"bl {preview_wrap:#x}", site))
    for q in (0, 1):
        row_va = 0x24158E8 + q * 8
        idx_val = img6[row_va + 1 - B6]
        for asp in (0, 4, 5):
            p6(row_va + asp, bytes([idx_val]))

    # 11. IMG7 JPEG encoder profiles + tuning + resolution text formatter + native GVFF icons + AF-C bbox + RAM-only labels
    p7(0x62E490 + 33 * 6, b"".join(struct.pack("<HHBB", *e) for e in [
        (5536, 4152, 1, 2), (6240, 2304, 1, 3), (5200, 4160, 1, 4), (0, 0, 4, 0)
    ]))
    tune_rows = []
    for k in range(200):
        o = 0x62E598 + k * 12
        v, q, pad, pr, pid = struct.unpack_from("<BBHII", img7, o)
        if v <= 5 and q <= 5 and pad == 0 and pr <= 45: tune_rows.append((o, v, q, pr, pid))
        else: break
    src_tune = {(v, q): pid for _, v, q, pr, pid in tune_rows if pr == 5}
    for o, v, q, pr, _ in tune_rows:
        if pr in (2, 3, 4) and (v, q) in src_tune:
            p7(o + 8, struct.pack("<I", src_tune[(v, q)]))

    # Image Size resolution formatter (0x03aab250 -> 0x03dd8200)
    p7(0x03DD8200 - B7, asm("""
        cmp r2, #0; movweq r7, #5536; movweq r6, #4152; beq 0x03aab260
        cmp r2, #5; movweq r7, #5200; movweq r6, #4160; beq 0x03aab260
        cmp r2, #4; movweq r7, #6240; movweq r6, #2304; beq 0x03aab260
        b 0x03aab29c
    """, 0x03DD8200))
    p7(0x03AAB250 - B7, asm("bne 0x03dd8200", 0x03AAB250))

    # 9 Native GVFF vector icons (main/Q/direct)
    DIR1_OFF = 0x896C
    DIR_NEW_VA = 0x03DD8240

    def _src1(rid):
        row = struct.unpack_from("<4HI", orig1, DIR1_OFF + rid * 12)
        at = row[4] - B1
        info = G.parse(orig1[at:])
        return row, orig1[at : at + info["bytes"]], info

    def _contours(path):
        res, cmds, coords, at = [], [], [], 0
        for c in path["segments"]:
            if c == 2 and cmds: res.append((cmds, coords)); cmds, coords = [], []
            n = G.COORDS[c]; cmds.append(c); coords.extend(path["coordinates"][at : at + n]); at += n
        if cmds: res.append((cmds, coords))
        return res

    def _xform(parts, sx=1.0, sy=1.0, tx=0.0, ty=0.0):
        cmds, vals = [], []
        for cmd, coords in parts:
            cmds.extend(cmd)
            for n in range(0, len(coords), 2): vals.extend([coords[n] * sx + tx, coords[n + 1] * sy + ty])
        return cmds, vals

    glyphs = {c: _src1(rid) for c, rid in {"2": 3, "3": 4, "4": 5, "5": 6, "6": 7, ":": 0x1C}.items()}
    new_gvff = []
    for fam, tmpl, dims, badge_parts, left, right, maxh in [
        ("main", 0x9D9, (150, 42), (0, 1), 54, 147, 32),
        ("q", 0x8A0, (80, 48), (4, 5), 40, 79, 32),
        ("direct", 0x7E8, (72, 36), (0, 1), 37, 71, 22),
    ]:
        _, blob, info = _src1(tmpl)
        badge = [_contours(info["paths"][1])[n] for n in badge_parts]
        for ratio in ("4:3", "5:4", "65:24"):
            scale = min(maxh / 30.0, (right - left) / (14.0 * len(ratio)))
            ty = -(dims[1] - 30.0 * scale) / 2.0
            cmds, vals = _xform(badge)
            for n, ch in enumerate(ratio):
                c2, v2 = _xform(_contours(glyphs[ch][2]["paths"][1]), scale, scale, left + n * 14.0 * scale, ty)
                cmds.extend(c2); vals.extend(v2)
            hdr = list(struct.unpack_from("<10I4f", blob)); hdr[5] = 1; hdr[6] = info["paint_count"]; hdr[7] = 0
            ob = bytearray(struct.pack("<10I4f", *hdr)) + b"".join(bytes.fromhex(v) for v in info["paints"])
            ph = info["paths"][1]["header"][:]; ph[11] = len(cmds); ph[12] = len(vals) * 4
            ob += struct.pack("<13I", *ph) + bytes(cmds) + bytes((4 - len(cmds) % 4) % 4)
            if len(cmds) % 4 == 0: ob += bytes(4)
            ob += struct.pack("<" + "f" * len(vals), *vals)
            new_gvff.append((dims, bytes(ob)))

    for rid, old_p, canon_p, _ in [
        (0x975, 0x32D264, 0x2D5DE4, 2484), (0x976, 0x32DC18, 0x2D6798, 832),
        (0x738, 0x394ED0, 0x393CC0, 2484), (0x81B, 0x4F8DE0, 0x28A4B8, 376),
        (0x81C, 0x4F8F58, 0x28A630, 376), (0x819, 0x4F90D0, 0x28A970, 376),
        (0x81A, 0x4F9248, 0x28AAE8, 376), (0x06C, 0x496254, 0x497510, 1384),
    ]:
        p1(B1 + DIR1_OFF + rid * 12 + 8, struct.pack("<I", canon_p))

    dir_entries = bytearray()
    for ((w, h), blob), (slot, va, cap) in zip(new_gvff, [
        (7, 0x03DD82B0, 1664), (7, 0x03DD8930, 1380), (7, 0x04081380, 2276),
        (1, 0x00394ED0, 2484), (1, 0x004F8DE0, 1504), (1, 0x0032D264, 3316),
        (7, 0x0439A430, 1664), (1, 0x00496254, 1384), (7, 0x0439F260, 2276),
    ]):
        if slot == 7: p7(va - B7, blob)
        else: p1(va, blob)
        dir_entries += struct.pack("<4HI", w, h, 1, 0, va)
    p7(DIR_NEW_VA - B7, bytes(dir_entries))

    dir_adj = DIR_NEW_VA - 12
    for entry_va, load_ins in [
        (0x03DA63CC, "ldrh r0, [r3]"), (0x03DA6428, "ldrh r0, [r3, #2]"),
        (0x03DA6484, "ldrb r0, [r3, #4]"), (0x03DA64E0, "ldr r0, [r3, #8]"),
    ]:
        p7(entry_va - B7, pad_nop(asm(f"""
            add r3, r0, #0x1000000; movw r2, #0xecd; cmp r3, r2; movhi r0, #0; bxhi lr
            movw r2, #0xec4; cmp r3, r2; subhi r3, r3, r2
            movwhi r1, #{dir_adj & 0xFFFF}; movthi r1, #{dir_adj >> 16}
            movweq r1, #0xfec0; movteq r1, #0x73; moveq r3, #0
            movwlo r1, #0x896c; movtlo r1, #0x1e
            mov r2, #12; mla r3, r2, r3, r1; {load_ins}; bx lr
        """, entry_va), 92))
    for ga in [0x03A52200, 0x03A5404C, 0x03A5438C, 0x03A545F4, 0x03A54D54,
               0x03DA15D0, 0x03DA1658, 0x03DA615C, 0x03DA6640, 0x03DA6730]:
        reg = (struct.unpack_from("<I", img7, ga - B7)[0] >> 12) & 15
        p7(ga - B7, asm(f"movw r{reg}, #0xecd", ga))

    # 30 M->L status overlay icons
    for off in range(0x54, len(img7) - 0xA8, 4):
        if struct.unpack_from("<I", img7, off)[0] == 0xFF000068:
            if (struct.unpack_from("<I", img7, off - 0x54)[0] == 0xFF000067
                    and struct.unpack_from("<I", img7, off + 0x54)[0] == 0xFF000069
                    and img7[off + 4 : off + 0x54] == img7[off - 0x50 : off] == img7[off + 0x58 : off + 0xA8]):
                p7(off, struct.pack("<I", 0xFF000067))

    # AF-C tracking bbox boundary fix
    afc_bbox_va = alloc6("""
        push {r4-r10, lr}; sub sp, sp, #0x40; mov r4, r0; mov r5, r1; mov r6, r2; bl 0x02052e4c; mov r8, r0
        ldrb r2, [r4]; cmp r2, #1; bhi done; ldrb r0, [r4, #1]; cmp r0, #13; beq done
        movw ip, #0x25d0; movt ip, #0x01a4; ldr ip, [ip]; ldrb r0, [ip, #0x6b]; cmp r0, #0; bne done
        ldrb r7, [r4, #2]; ldrb r0, [ip, #0x70]; cmp r0, r7; bne done
        cmp r7, #0; moveq r9, #3; moveq r10, #4; beq fit_setup
        cmp r7, #5; moveq r9, #4; moveq r10, #5; beq fit_setup
        cmp r7, #4; bne done; mov r9, #24; mov r10, #65
      fit_setup:
        movw ip, #0x9be0; movt ip, #0x0250; ldm ip, {r0-r3}; add ip, sp, #0x20; stm ip, {r0-r3}
        mul r2, r2, r9; mul r3, r3, r10; cmp r2, r3
        udivhi r0, r3, r9; bichi r0, r0, #1; strhi r0, [sp, #0x28]
        udivlo r0, r2, r10; biclo r0, r0, #1; strlo r0, [sp, #0x2c]
        movw ip, #0x9be0; movt ip, #0x0250; ldr r2, [ip, #8]; ldr r3, [sp, #0x28]; sub r2, r2, r3
        ldr r0, [sp, #0x20]; add r0, r0, r2, lsr #1; str r0, [sp, #0x20]
        ldr r2, [ip, #12]; ldr r3, [sp, #0x2c]; sub r2, r2, r3
        ldr r0, [sp, #0x24]; add r0, r0, r2, lsr #1; str r0, [sp, #0x24]
        ldrb r0, [r4]; lsl r0, r0, #7; movw ip, #0x9c60; movt ip, #0x0250; add ip, ip, r0
        ldm ip, {r0-r3}; add ip, sp, #0x30; stm ip, {r0-r3}
        ldr r0, [sp, #0x38]; ldr r1, [sp, #0x3c]; mul r2, r0, r9; mul r3, r1, r10; cmp r2, r3
        udivhi r0, r3, r9; bichi r0, r0, #1; udivlo r1, r2, r10; biclo r1, r1, #1
        ldr r2, [sp, #0x38]; sub r2, r2, r0; str r0, [sp, #0x38]
        ldr r3, [sp, #0x3c]; sub r3, r3, r1; str r1, [sp, #0x3c]
        ldr r0, [sp, #0x30]; add r0, r0, r2, lsr #1; str r0, [sp, #0x30]
        ldr r1, [sp, #0x34]; add r1, r1, r3, lsr #1; str r1, [sp, #0x34]
        add ip, sp, #0x30; ldm ip, {r0-r3}; add ip, sp, #8; stm ip, {r0-r3}
        add ip, sp, #0x20; ldm ip, {r0-r3}; str r2, [sp]; str r3, [sp, #4]
        mov r2, r0; mov r3, r1; mov r0, r6; mov r1, r5; bl 0x020b707c
      done: mov r0, r8; add sp, sp, #0x40; pop {r4-r10, pc}
    """)
    p7(0x03A9710C - B7, asm(f"bl {afc_bbox_va:#x}", 0x03A9710C))

    # RAM-only L 4:3 / L 5:4 / L 65:24 submenu UTF-16LE labels (hook IMG7 0x03da1688 -> IMG7 .text cave 0x03dd8ea0!)
    str_va = 0x0439FC00  # inside IMG7 cave_439f (well after direct 65:24 @ 0x0439fb44)
    s43 = ("\uf056  4:3\0").encode("utf-16le")
    s54 = ("\uf056  5:4\0").encode("utf-16le")
    s65 = ("\uf056  65:24\0").encode("utf-16le")
    p7(str_va - B7, s43 + bytes(0x20 - len(s43)) + s54 + bytes(0x20 - len(s54)) + s65 + bytes(0x20 - len(s65)))
    lang_hook = 0x03DD8EA0
    lang_code = asm(f"""
        cmp r1, #0; bne orig
        movw r3, #0x400; cmp r0, r3; beq ret43
        movw r3, #0x401; cmp r0, r3; beq ret54
        movw r3, #0x402; cmp r0, r3; beq ret65
      orig:
        b 0x03da6240
      ret43:
        movw r0, #{str_va & 0xFFFF}; movt r0, #{str_va >> 16}; bx lr
      ret54:
        movw r0, #{(str_va + 0x20) & 0xFFFF}; movt r0, #{(str_va + 0x20) >> 16}; bx lr
      ret65:
        movw r0, #{(str_va + 0x40) & 0xFFFF}; movt r0, #{(str_va + 0x40) >> 16}; bx lr
    """, lang_hook)
    assert img7[lang_hook - B7 : lang_hook - B7 + len(lang_code)] == bytes(len(lang_code))
    p7(lang_hook - B7, lang_code)
    assert img7[0x03DA1688 - B7 : 0x03DA168C - B7] == asm("bl 0x03da6240", 0x03DA1688)
    p7(0x03DA1688 - B7, asm(f"bl {lang_hook:#x}", 0x03DA1688))

    # 12. Menu tables, legality, remaining-photo-count
    for row, ident, asp, w, h, _ in SPECS:
        va = 0x1547C28 + 20 * row
        old = bytearray(img5[va - B5 : va - B5 + 20]); old[4:6] = bytes([0, asp]); struct.pack_into("<2I", old, 8, w, h)
        p5(va, bytes(old))
        sz_va = 0x14C3D20 + 16 * ident
        sz_old = bytearray(img5[sz_va - B5 : sz_va - B5 + 16]); struct.pack_into("<I", sz_old, 0, 0); struct.pack_into("<I", sz_old, 8, 0)
        p5(sz_va, bytes(sz_old))
        asp_va = 0x14B50E0 + 16 * ident
        asp_old = bytearray(img5[asp_va - B5 : asp_va - B5 + 16]); struct.pack_into("<I", asp_old, 0, asp); struct.pack_into("<I", asp_old, 8, asp)
        p5(asp_va, bytes(asp_old))
        p5(0x1023248 + 4 * ident, struct.pack("<I", 0x10232AC))

    r3_flags = bytes(img5[0x13F9868 + 4 - B5 : 0x13F9868 + 28 - B5])
    for asp in (0, 4, 5):
        p5(0x13F9814 + 28 * asp + 4, r3_flags)

    for i in range(3):
        p5(0x152027C + i * 48 + 8, struct.pack("<I", 0x998 + i))
        p5(0x152027C + (6 + i) * 48 + 4, struct.pack("<I", 0xFF000EC5 + i))
        p5(0x14FC124 + (6 + i) * 48 + 16, struct.pack("<I", 0xFF000EC8 + i))
        for foff in (8, 16):
            p5(0x14E054C + (6 + i) * 48 + foff, struct.pack("<I", 0xFF000ECB + i))

    rem_helper = alloc5("""
        push {r4, lr}; bl 0x1143acc; movw r4, #0x0054; movt r4, #0x01a7
        ldrb r1, [r4, #0x6b]; cmp r1, #0; bne done; ldrb r1, [r4]; cmp r1, #0x1d; beq done
        ldrb r1, [r4, #0x71]; cmp r1, #1; beq done; ldrb r1, [r4, #0x70]
        cmp r1, #0; beq nl; cmp r1, #4; beq nl; cmp r1, #5; bne done
      nl: ldrb r1, [r4, #0x6d]; cmp r1, #1; moveq r0, #3; movne r0, #4
      done: pop {r4, pc}
    """)
    p5(0x10B2B14, asm(f"bl {rem_helper:#x}", 0x10B2B14))

    origs = {1: orig1, 5: orig5, 6: orig6, 7: orig7}
    patched = {1: bytes(img1), 5: bytes(img5), 6: bytes(img6), 7: bytes(img7)}
    return origs, patched


def verify_hyb2_unicorn(stub: bytes, payload: bytes, origs: dict[int, bytes], expected_patched: dict[int, bytes]):
    """Emulate hyb2_stage (CRC32 + copy 0x40000->0x21000) and hyb2_verify_patch on real stock RAM."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(0x0000_0000, 0x0008_0000)  # loader + 0x20000 stub + 0x21000 meta + 0x40000 staging
    uc.mem_map(B1, (len(origs[1]) + 4095) & ~4095); uc.mem_write(B1, origs[1])
    uc.mem_map(B5, (len(origs[5]) + 4095) & ~4095); uc.mem_write(B5, origs[5])
    uc.mem_map(B6, (len(origs[6]) + 4095) & ~4095); uc.mem_write(B6, origs[6])
    uc.mem_map(B7, (len(origs[7]) + 4095) & ~4095); uc.mem_write(B7, origs[7])

    uc.mem_write(HYB2_STUB_BASE, stub)
    uc.mem_write(0x0004_0000, payload)

    # 1. Run hyb2_stage (stop at 0x115c)
    uc.reg_write(UC_ARM_REG_SP, 0x0001_F000)
    uc.reg_write(UC_ARM_REG_LR, 0x0000_0158)
    uc.emu_start(HYB2_STUB_BASE, 0x0000_115C, count=5000000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x0000_115C, hex(uc.reg_read(UC_ARM_REG_PC))
    assert uc.reg_read(UC_ARM_REG_LR) == 0x0000_0158
    assert bytes(uc.mem_read(HYB2_META_BASE, len(payload))) == payload
    print("  [PASS] HYB2 hyb2_stage: magic + IEEE CRC-32 verified & metadata staged to 0x21000")

    # Overwrite 0x40000 to simulate IMG0 unpacking
    uc.mem_write(0x0004_0000, b"\xAA" * len(payload))

    # 2. Run hyb2_verify_patch (Core 0, stop at OS entry 0x000578C0)
    OS_ENTRY = 0x0005_78C0
    uc.reg_write(UC_ARM_REG_R0, 0x0129_BBE0)
    uc.reg_write(UC_ARM_REG_R1, 0x0001_006C)
    uc.reg_write(UC_ARM_REG_R3, OS_ENTRY)
    uc.emu_start(HYB2_STUB_BASE + 0x400, OS_ENTRY, count=5000000)
    assert uc.reg_read(UC_ARM_REG_PC) == OS_ENTRY, hex(uc.reg_read(UC_ARM_REG_PC))
    assert uc.reg_read(UC_ARM_REG_R0) == 0x0129_BBE0 and uc.reg_read(UC_ARM_REG_R1) == 0x0001_006C
    assert struct.unpack("<I", uc.mem_read(HYB2_READY_FLAG, 4))[0] == 1

    # Verify EVERY SINGLE BYTE of IMG1, IMG5, IMG6, IMG7 in RAM matches expected_patched!
    for slot, base in [(1, B1), (5, B5), (6, B6), (7, B7)]:
        got = bytes(uc.mem_read(base, len(expected_patched[slot])))
        assert got == expected_patched[slot], f"RAM mismatch after HYB2 patch on slot {slot}"
    print("  [PASS] HYB2 hyb2_verify_patch: identity checks passed, all 4 RAM images (IMG1/5/6/7) 100% byte-exact!")

    # 3. Verify RAM-only language string hook (0x03da1688 -> L 4:3, L 5:4, L 65:24)
    uc.mem_map(0x0800_0000, 0x10000)
    RET = 0x0800_0000
    for rid, want in [(0x400, "\uf056  4:3"), (0x401, "\uf056  5:4"), (0x402, "\uf056  65:24")]:
        bl_w = struct.unpack_from("<I", expected_patched[7], 0x03DA1688 - B7)[0]
        imm = bl_w & 0xFFFFFF
        if imm & 0x800000: imm -= 0x1000000
        hook_va = (0x03DA1688 + 8 + (imm << 2)) & 0xFFFFFFFF
        uc.reg_write(UC_ARM_REG_R0, rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, 0x0800_F000); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(hook_va, RET, count=1000)
        ptr = uc.reg_read(UC_ARM_REG_R0)
        raw_u16 = bytes(uc.mem_read(ptr, 32))
        s = raw_u16.split(b"\x00\x00", 1)[0]
        if len(s) % 2: s += b"\x00"
        assert s.decode("utf-16le") == want, (hex(rid), s.decode("utf-16le"), want)
    print("  [PASS] RAM-only UTF-16LE menu labels (0x400..0x402): L 4:3, L 5:4, L 65:24 (zero NOR writes!)")


def main():
    raw_stock = STOCK_DAT.read_bytes()
    assert sdb.sha256_hex(raw_stock) == STOCK_SHA
    cdat = raw_stock.translate(packer.COMPLEMENT)

    origs, patched = build_xpan_ram_images(raw_stock)
    regions: list[tuple[int, bytes]] = []
    for slot, base in [(1, B1), (5, B5), (6, B6), (7, B7)]:
        regions.extend(diff_regions(origs[slot], patched[slot], base))
    total_reg_bytes = sum(len(d) for _, d in regions)
    print(f"Diffed {len(regions)} RAM overlay regions totaling {total_reg_bytes} bytes")

    # Build HYB2 payload (header + id1 + id2 + zeros + region table + region data)
    id1 = origs[5][ID1_ADDR - B5 : ID1_ADDR - B5 + ID1_SIZE]
    id2 = origs[6][ID2_ADDR - B6 : ID2_ADDR - B6 + ID2_SIZE]
    zeros = [(0x016B_D1D0, 0x016B_E000 - 0x016B_D1D0)]  # zero IMG5 declared slack before writing FDI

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
    assert len(meta) <= HYB2_META_MAX, f"HYB2 payload {len(meta)} > {HYB2_META_MAX}"

    struct.pack_into(
        "<16I", meta, 0,
        HYB2_MAGIC, len(meta), 0, len(regions),
        ID1_ADDR, ID1_SIZE, id1_off,
        ID2_ADDR, ID2_SIZE, id2_off,
        reg_off, len(zeros), zeros_off,
        0, 0, 0,
    )
    struct.pack_into("<I", meta, 8, sdb.crc32_u32(memoryview(meta)[12:]))
    payload = bytes(meta)

    stub = assemble_hyb2_stub()
    print("Running Unicorn ARM32 verification of X-E4 HYB2 RAM-overlay boot engine...")
    verify_hyb2_unicorn(stub, payload, origs, patched)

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
    ffinit = sdb.build_xe4_ffinit(cdat, ffboot, led_writes, fast_read=True)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "ffinit.bin").write_bytes(ffinit)
    (OUT_DIR / "ffboot.bin").write_bytes(ffboot)

    report = {
        "milestone": "1B (X-E4 v2.01 HYB2 Zero-Flash RAM-Overlay: XPan 65:24/4:3/5:4 + Native GVFF + AF-C, Stock Film Sims Intact)",
        "flash_writes": 0,
        "regions_count": len(regions),
        "overlay_bytes": total_reg_bytes,
        "hyb2_payload_bytes": len(payload),
        "ffinit": {"bytes": len(ffinit), "crc32": hex(sdb.crc32_u32(ffinit)), "sha256": sdb.sha256_hex(ffinit)},
        "ffboot": {"bytes": len(ffboot), "crc32": hex(sdb.crc32_u32(ffboot)), "sha256": sdb.sha256_hex(ffboot)},
    }
    (OUT_DIR / "build_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
