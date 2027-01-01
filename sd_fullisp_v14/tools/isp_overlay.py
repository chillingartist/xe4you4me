"""X-E4 v2.01 HYB2 r7 ISP + Movie (0x0430) + RAW Conv (0x067d) + SD /LUTS/*.cube overlay.

Strictly isolated in sd_fullisp_v7; never modifies root tools/ or earlier milestones.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

if not __debug__:
    raise RuntimeError("Do not disable assertions")
sys.dont_write_bytecode = True

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "tools"))

import build_xe4_hyb2 as hyb2
import build_xe4_hyb2_lut as sd
import build_xe4_nn_ra as old
import lut_tools
import r7_layout as r7
import sd_cube_loader as scl
from build_xe4_nn_ra import B2_CTX_OFF, FLOG_OFF, ID_OFF, cs, load_imm
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_SP,
)

ROOT = PROJECT
OUT_DIR = ROOT / "output" / "XE4_HYB2_XPAN_FULLISP_XM5_v201_r14"
STOCK_DAT = sd.STOCK_DAT
STOCK_SHA = sd.STOCK_SHA
B1, B5, B6, B7 = hyb2.B1, hyb2.B5, hyb2.B6, hyb2.B7
HYB2_HDR_SIZE = hyb2.HYB2_HDR_SIZE
HYB2_META_MAX = hyb2.HYB2_META_MAX
HYB2_MAGIC = hyb2.HYB2_MAGIC
HYB2_STUB_BASE = hyb2.HYB2_STUB_BASE
SLOT_A_BASE = r7.SLOT_A_BASE
sdb = sd.sdb
packer = sd.packer
asm = r7.asm
pad_nop = r7.pad_nop

M1_SHA = "13a1ae503d15df57b6b5f27eb559163fbadf357d9c3fec6a7dab57e550792449"
M2_SHA = "b11eccb62a3e0011658de46fc6624a085098f2e090fcfe0a2d33c425890f1e42"
B2_REF = "f8e825a4fb37fb355864aaa65923effe05028b77be548cc5870465ac88afda8f"

sha = lambda data: hashlib.sha256(data).hexdigest()

# Runtime control block aliases
ACTIVE_STILL_SLOT_VA = r7.ACTIVE_STILL_SLOT_VA
ACTIVE_MOVIE_SLOT_VA = r7.ACTIVE_MOVIE_SLOT_VA
ACTIVE_RAW_SLOT_VA = r7.ACTIVE_RAW_SLOT_VA
CUSTOM_LUT_COUNT_VA = r7.CUSTOM_LUT_COUNT_VA
SD_LOAD_STATE_VA = r7.SD_LOAD_STATE_VA
LAST_LV_SLOT_VA = r7.LAST_LV_SLOT_VA
IN_RAW_DEV_VA = r7.IN_RAW_DEV_VA
SD_LUT_POOL_VA = r7.SD_LUT_POOL_VA
assert IN_RAW_DEV_VA == r7.CTRL_BASE_VA + 32
assert ACTIVE_RAW_SLOT_VA + 24 == IN_RAW_DEV_VA
assert LAST_LV_SLOT_VA + 4 == IN_RAW_DEV_VA
assert CUSTOM_LUT_COUNT_VA + 20 == IN_RAW_DEV_VA

# Custom-setting library (C1..C7) LUT-shadow sync (see 0x0113D9B4 library copy routine).
# Library slots 0..6 (= C1..C7) each own a 0x400-byte record block at 0x01A4E368 + slot*0x400
# (= 0x01A4678C + 0x7BDC, bank-0 field-engine record area).  Stock fields only reach K=0x330,
# so +0x3E0..+0x3E3 is unused and travels with the whole 0x400-byte NVRAM block I/O unchanged.
SEL_REC_BASE_VA = 0x01A4_E368       # record block of library slot 0
SEL_CUR_LIB_VA = 0x01AF_3DA1        # 0x01AF35A8 + 0x7F9: active library (0=C1..6=C7, 7=BASE/live)
SEL_SHADOW_OFF = 0x3E0              # +0x3E0 still slot, +1 movie slot, +2 raw slot, +3 marker
SEL_SHADOW_MAGIC = 0xA5


def apply_r7_overlay(
    origs: dict[int, bytes],
    patched: dict[int, bytes],
    buf: bytearray,
    meta: dict,
) -> tuple[dict[str, int], dict]:
    """Embed SD cube loader in IMG7, append X-M5 donor ISP data to SLOT_A, and wire all r7 hooks."""
    assert sha((ROOT / "firmware/FWUP0034_XM5.DAT").read_bytes()) == (
        "0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c"
    )
    assert sha((ROOT / "unpacked_xm5/xm5_slot7.bin").read_bytes()) == (
        "8bd88929e684021633b7eedef4669794fc15077c5b59318f5a136322551d621f"
    )

    syms: dict[str, int] = {
        "last_lv_slot_va": LAST_LV_SLOT_VA,
        "menu_meta_va": meta["menu_meta_va"],
        "sd_lit_va": meta["sd_lit_va"],
        "sd_kw_tbl_va": meta["sd_kw_tbl_va"],
        "trans_42d_va": meta["trans_42d_va"],
        "trans_67d_va": meta["trans_67d_va"],
    }

    # 1. Append immutable X-M5 donor ISP data to SLOT_A (must stay <= 0x00ec_0000)
    donor_base = SLOT_A_BASE + len(buf)
    edits, rgb, banks, tables = old.extract_xm5_donor()
    parts: dict[str, list] = {}

    def data(name: str, val: bytes) -> int:
        assert val and name not in parts
        buf.extend(bytes((-len(buf)) % 8))
        addr = SLOT_A_BASE + len(buf)
        parts[name] = [hex(addr), len(val)]
        buf.extend(val)
        return addr

    index = bytearray()
    pool: dict[bytes, int] = {}
    for bank in banks:
        for k in range(256):
            body = bank.get(k, bank[0])
            index += struct.pack("<H", pool.setdefault(body, len(pool)))
    assert len(index) == 2048 and len(pool) == 497 and sum(map(len, banks)) == 705
    idx = data("B2_index", bytes(index))
    bodies = data("B2_curves", b"".join(pool))

    p = tables["profiles"]
    assert len(p) == 80
    tables["profiles"] = p[:20] + p[50:] + p[20:50]
    table_addrs = {k: data("B2_" + k, v) for k, v in tables.items()}

    def block(start: int, count: int) -> bytes:
        return bytes(edits[k] for k in range(start, start + count))

    mat = data("matrices", b"".join(struct.pack("<9Q", *struct.unpack("<9H", block(p0, 18))) for p0 in (41356, 41428)))
    chroma = bytearray()
    for p0 in (42104, 42136):
        c0 = struct.unpack("<4h", block(p0, 8))
        chroma.extend(struct.pack("<4q", c0[0], c0[2], c0[3], c0[1]))
    c_data = data("C", bytes(chroma))
    ab_data = data("AB", b"".join(block(p0 + 4, 20) + block(p0, 4) for p0 in (45144, 45192)))
    nn = [rgb[old.CURVE_LIB5 + k * 76] for k in (22, 23, 24)]
    rgb_addr = data("RGB_NN", b"".join(record[14:] for record in nn) + nn[1][4:14])

    from xm5_native import donor_tables, read_bank
    bank = read_bank(ROOT)
    for p0, va in ((41356, 0xACB4), (41428, 0xACD8)):
        assert block(p0, 18) == bank[va : va + 18]
    nn_pair, ra_descriptors = donor_tables((ROOT / "unpacked_xm5/xm5_slot7.bin").read_bytes(), bank)
    nn_raw = data("NN_pair8", nn_pair)
    ra_data = data("RA_six_axes", ra_descriptors)

    # 1b. Append the small UTF-8 -> UTF-16LE title decoder into SLOT_A (executable DRAM gap).
    buf.extend(bytes((-len(buf)) % 8))
    utf8_va = SLOT_A_BASE + len(buf)
    helper_code = scl.assemble_utf8_helper(utf8_va)
    buf.extend(helper_code)
    buf.extend(bytes((-len(buf)) % 64))
    assert SLOT_A_BASE + len(buf) <= r7.SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(buf))
    assert len(buf) <= r7.SLOT_A_MAX

    # 1c. EXIF FilmMode (0x1401) getter hook stub in SLOT_A tail.
    #     IMG6 0x02167ebc maps ctx[0x5c4] (film index) through jump table 0x2167f00; every extended
    #     key 25..36 clamps to index 11 -> 0x500 (PRO Neg. Std / NS).  We hook that return site
    #     (0x02167ff8 `mov r0, #0x500`) via a 12-byte IMG6 veneer (SLOT_A is outside direct ARM B
    #     range of IMG6) and report the active custom slot instead:
    #         slot 1  NN       -> 0xA00 (Nostalgic Neg., official)
    #         slot 2  RA       -> 0xB00 (Reala Ace, official)
    #         slot 3..12 L1..L10 -> 0x901..0x90A (X-T3 cfw / X-Pro3 EROS convention for LUT rows)
    #     Slot 0 (stock) returns 0x500 unchanged.  Reads the same CTRL fields as get_active_slot:
    #     raw conv uses [+8] when [+32] != 0, movie (ctx[0x5b0]==0x2d) uses [+4], else still [+0],
    #     clamped by count+2.
    buf.extend(bytes((-len(buf)) % 8))
    exif_film_va = SLOT_A_BASE + len(buf)
    exif_film_code = asm(f"""
        ldrb   r1, [r0, #0x5b0]
        movw   r2, #{r7.CTRL_BASE_VA & 0xFFFF}
        movt   r2, #{r7.CTRL_BASE_VA >> 16}
        ldr    r3, [r2, #32]
        cmp    r3, #0
        ldrne  r3, [r2, #8]
        bne    clamp
        cmp    r1, #0x2d
        ldreq  r3, [r2, #4]
        ldrne  r3, [r2, #0]
      clamp:
        ldr    r1, [r2, #12]
        cmp    r1, #10
        movhi  r1, #10
        add    r1, r1, #2
        cmp    r3, r1
        movhi  r3, #0
        cmp    r3, #0
        beq    stock_500
        cmp    r3, #1
        moveq  r0, #0xa00
        beq    done
        cmp    r3, #2
        movweq r0, #0xb00
        beq    done
        sub    r0, r3, #3
        movw   r1, #0x901
        add    r0, r1, r0
        pop    {{r4, r5, fp, pc}}
      stock_500:
        mov    r0, #0x500
      done:
        pop    {{r4, r5, fp, pc}}
    """, exif_film_va)
    buf.extend(exif_film_code)
    buf.extend(bytes((-len(buf)) % 64))
    assert SLOT_A_BASE + len(buf) <= r7.SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(buf))
    assert len(buf) <= r7.SLOT_A_MAX

    # 1d. Playback film-simulation predicate hook function (SLOT_A; IMG7 0x03a903e8 replaced by a
    #     12-byte veneer at 0x03dd8ff4, the last 12 B of the IMG7 cave).  Stock compares the
    #     playback photo film index ([[0x018d3a34]+0x437]) against one stock slot argument.
    #     With our decode hook the stored index is 16..27 for custom rows; report them as stock
    #     slot 14 (Classic Neg.) so the playback UI builds its 36x36 film-badge item, whose GVFF
    #     id is then redirected to our custom badge by the GVFF lookup helper (r7_layout.py).
    buf.extend(bytes((-len(buf)) % 8))
    pb_pred_va = SLOT_A_BASE + len(buf)
    pb_pred_code = asm(f"""
        push    {{r4, r5, fp, lr}}
        add     fp, sp, #0xc
        mov     r4, r0
        movw    r12, #{0x03A8D434 & 0xFFFF}
        movt    r12, #{0x03A8D434 >> 16}
        blx     r12
        cmp     r0, #1
        beq     pb_pred_zero
        movw    r3, #0x3a34
        movt    r3, #0x18d
        ldr     r2, [r3]
        movw    r3, #0x437
        ldrsb   r0, [r2, r3]
        sub     r1, r0, #{r7.PB_CUSTOM_INDEX_BASE}
        cmp     r1, #{r7.MAX_TOTAL_CUSTOM - 1}
        bhi     pb_pred_cmp
        mov     r0, #14
      pb_pred_cmp:
        cmp     r0, r4
        movne   r0, #0
        moveq   r0, #1
        pop     {{r4, r5, fp, pc}}
      pb_pred_zero:
        mov     r0, #0
        pop     {{r4, r5, fp, pc}}
    """, pb_pred_va)
    buf.extend(pb_pred_code)
    buf.extend(bytes((-len(buf)) % 64))
    assert SLOT_A_BASE + len(buf) <= r7.SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(buf))
    assert len(buf) <= r7.SLOT_A_MAX

    # 1e. Custom-setting library (C1..C7) LUT-slot shadow sync.  Stock copies all ~250 per-library
    #     fields through 0x0113D9B4, called as 0x1021260(src_lib, dst_lib, sub, mode) where library
    #     slots 0..6 = C1..C7 and 7 = live/BASE.  We mirror the active custom-LUT slots
    #     (still/movie/raw) in the unused tail of each 0x400-byte record block so that applying a
    #     library (dst=7) restores its LUT slot and saving into a library (dst<7) stores the
    #     current one; library-to-library copies carry the shadow along with the stock fields.
    buf.extend(bytes((-len(buf)) % 8))
    rec_sync_va = SLOT_A_BASE + len(buf)
    rec_sync_code = asm(f"""
        push   {{r0-r12, lr}}
        mov    r4, r0
        mov    r5, r1
        cmp    r4, #8
        bhs    rs_done
        cmp    r5, #8
        bhs    rs_done
        cmp    r4, r5
        beq    rs_done
        {load_imm('r7', SEL_REC_BASE_VA)}
        {load_imm('r8', ACTIVE_STILL_SLOT_VA)}
        cmp    r5, #7
        bne    rs_dst_lib
        add    r9, r7, r4, lsl #10
        ldrb   r10, [r9, #{SEL_SHADOW_OFF + 3}]
        cmp    r10, #{SEL_SHADOW_MAGIC}
        bne    rs_clear
        ldrb   r10, [r9, #{SEL_SHADOW_OFF}]
        str    r10, [r8, #0]
        ldrb   r10, [r9, #{SEL_SHADOW_OFF + 1}]
        str    r10, [r8, #4]
        ldrb   r10, [r9, #{SEL_SHADOW_OFF + 2}]
        str    r10, [r8, #8]
        b      rs_done
      rs_clear:
        mov    r10, #0
        str    r10, [r8, #0]
        str    r10, [r8, #4]
        str    r10, [r8, #8]
        b      rs_done
      rs_dst_lib:
        add    r9, r7, r5, lsl #10
        cmp    r4, #7
        bne    rs_copy
        ldr    r10, [r8, #0]
        strb   r10, [r9, #{SEL_SHADOW_OFF}]
        ldr    r10, [r8, #4]
        strb   r10, [r9, #{SEL_SHADOW_OFF + 1}]
        ldr    r10, [r8, #8]
        strb   r10, [r9, #{SEL_SHADOW_OFF + 2}]
        mov    r10, #{SEL_SHADOW_MAGIC}
        strb   r10, [r9, #{SEL_SHADOW_OFF + 3}]
        b      rs_done
      rs_copy:
        add    r11, r7, r4, lsl #10
        ldr    r10, [r11, #{SEL_SHADOW_OFF}]
        str    r10, [r9, #{SEL_SHADOW_OFF}]
      rs_done:
        pop    {{r0-r12, lr}}
        push   {{r4, r5, r6, r7, r8, sb, sl, fp, lr}}
        b      {0x0113D9B4 + 4:#x}
    """, rec_sync_va)
    buf.extend(rec_sync_code)
    buf.extend(bytes((-len(buf)) % 64))
    assert SLOT_A_BASE + len(buf) <= r7.SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(buf))
    assert len(buf) <= r7.SLOT_A_MAX
    syms["rec_sync"] = rec_sync_va

    # 1f. SEND_EVENT (0x0114491c) hook body: event 0x31 for Still (0x42d/0x42f) / Movie (0x430/0x433)
    #     maps custom keys 25..36 to a LUT slot, stores it in CTRL, hands stock value 12 to the
    #     field engine, and mirrors the active slots into the current custom library's shadow.
    #     Body lives in SLOT_A so the IMG5 code cave does not grow.
    buf.extend(bytes((-len(buf)) % 8))
    set_event_va = SLOT_A_BASE + len(buf)
    set_event_code = asm(f"""
        push   {{r4, r5, r6, r7, fp, lr}}
        cmp    r0, #0x31
        bne    ev_cont
        movw   ip, #0x042d
        cmp    r1, ip
        movwne ip, #0x042f
        cmpne  r1, ip
        beq    ev_still
        movw   ip, #0x0430
        cmp    r1, ip
        movwne ip, #0x0433
        cmpne  r1, ip
        bne    ev_cont
        {load_imm('lr', ACTIVE_MOVIE_SLOT_VA)}
        b      ev_apply
      ev_still:
        {load_imm('lr', ACTIVE_STILL_SLOT_VA)}
      ev_apply:
        {load_imm('ip', CUSTOM_LUT_COUNT_VA)}
        mov    r4, #0
        str    r4, [ip, #20]
        ldr    ip, [ip]
        cmp    ip, #10
        movhi  ip, #10
        add    ip, ip, #1
        sub    r4, r2, #25
        cmp    r4, ip
        addls  r4, r4, #1
        movhi  r4, #0
        str    r4, [lr]
        movls  r2, #12
        {load_imm('r4', SEL_CUR_LIB_VA)}
        ldrb   r4, [r4]
        cmp    r4, #7
        bhs    ev_cont
        {load_imm('r5', SEL_REC_BASE_VA)}
        add    r5, r5, r4, lsl #10
        {load_imm('r6', ACTIVE_STILL_SLOT_VA)}
        ldr    r7, [r6, #0]
        strb   r7, [r5, #{SEL_SHADOW_OFF}]
        ldr    r7, [r6, #4]
        strb   r7, [r5, #{SEL_SHADOW_OFF + 1}]
        ldr    r7, [r6, #8]
        strb   r7, [r5, #{SEL_SHADOW_OFF + 2}]
        mov    r7, #{SEL_SHADOW_MAGIC}
        strb   r7, [r5, #{SEL_SHADOW_OFF + 3}]
      ev_cont:
        b      {sd.SEND_EVENT_VA + 4:#x}
    """, set_event_va)
    buf.extend(set_event_code)
    buf.extend(bytes((-len(buf)) % 64))
    assert SLOT_A_BASE + len(buf) <= r7.SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(buf))
    assert len(buf) <= r7.SLOT_A_MAX
    syms["iset_event"] = set_event_va

    # 1g. Aspect-ratio persistence guard (stock-safe flash image).
    #     The XPan build adds three non-stock aspect codes (0 = 4:3, 5 = 5:4, 4 = 65:24) to the
    #     base image-setting block (0x01A4678C + 0x2C8 -> shadow 0x01AF9C00 + 0x2C8 = 0x01AF9EC8)
    #     and to each of the seven C1..C7 record blocks (shadow 0x01AF9C00 + 0x7BDC + slot*0x400
    #     + 0x5F; live source 0x01A4678C + 0x7BDC + slot*0x400).  Stock firmware only understands
    #     aspect values 1/2/3 (3:2 / 16:9 / 1:1); persisting 0/4/5 freezes the next stock boot.
    #     Every flash-image update stages into the RAM shadow at 0x01AF9C00 and is sealed by
    #     0x01278410 (header CRC + change notify; called right after each 0x01278A0C field copy),
    #     and 0x0127B62C copies the shadow records into the flash cache before the actual write.
    #     Hook BOTH: any aspect byte outside {1,2,3} becomes 2 (16:9), in the shadow base byte,
    #     the seven shadow records and the 0x015FDD30 default record templates (copied verbatim
    #     into the shadow by 0x0127B6FC on restore).  Result: powering off on 4:3 / 5:4 / 65:24
    #     is safe; the next boot (SD or stock) is 16:9.
    MIRROR_BASE = 0x01AF_9C00
    MIRROR_SHAPE_VA = MIRROR_BASE + 8 + 0x2C0            # base aspect byte in the 0x7AD4 block
    MIRROR_REC_SHAPE_VA = MIRROR_BASE + 0x7BDC + 0x5F    # slot 0 record aspect byte
    TPL_REC_SHAPE_VA = 0x015F_DD30 + 0x5F                # default record templates (copied by 0x0127B6FC)
    buf.extend(bytes((-len(buf)) % 8))
    shape_guard_va = SLOT_A_BASE + len(buf)
    shape_guard_code = asm(f"""
      sg_guard:
        push   {{r4, r5, fp, lr}}
        bl     sg_fix_all
        b      {0x01278410 + 4:#x}
      sg_guard_b:
        push   {{r4, r5, fp, lr}}
        bl     sg_fix_all
        b      {0x0127B62C + 4:#x}
      sg_fix_all:
        push   {{r4, r5, r6, lr}}
        {load_imm('r4', MIRROR_SHAPE_VA)}
        bl     sg_fix
        {load_imm('r4', MIRROR_REC_SHAPE_VA)}
        {load_imm('r5', MIRROR_REC_SHAPE_VA + 7 * 0x400)}
      sg_loop:
        bl     sg_fix
        add    r4, r4, #0x400
        cmp    r4, r5
        bne    sg_loop
        {load_imm('r4', TPL_REC_SHAPE_VA)}
        {load_imm('r5', TPL_REC_SHAPE_VA + 7 * 0x400)}
      sg_tpl:
        bl     sg_fix
        add    r4, r4, #0x400
        cmp    r4, r5
        bne    sg_tpl
        pop    {{r4, r5, r6, pc}}
      sg_fix:
        ldrb   ip, [r4]
        cmp    ip, #1
        bxeq   lr
        cmp    ip, #2
        bxeq   lr
        cmp    ip, #3
        bxeq   lr
        mov    ip, #2
        strb   ip, [r4]
        bx     lr
    """, shape_guard_va)
    buf.extend(shape_guard_code)
    shape_guard_b_va = shape_guard_va + 12               # second entry: push/bl/b (3 words)
    assert bytes(buf[shape_guard_b_va - SLOT_A_BASE : shape_guard_b_va - SLOT_A_BASE + 4]) == asm(
        "push {r4, r5, fp, lr}", shape_guard_b_va
    )
    buf.extend(bytes((-len(buf)) % 64))
    assert SLOT_A_BASE + len(buf) <= r7.SLOT_A_STATIC_CEIL, hex(SLOT_A_BASE + len(buf))
    assert len(buf) <= r7.SLOT_A_MAX
    syms["shape_guard"] = shape_guard_va
    syms["shape_guard_b"] = shape_guard_b_va

    # 0. Embed SD /LUTS/*.cube loader in verified zero-filled IMG7 .text cave [0x03dd_81f0, 0x03dd_8f80)
    sd_code, sd_info = scl.assemble_sd_cube_loader(
        meta["menu_meta_va"], meta["sd_lit_va"], meta["sd_lit_offs"], meta["sd_kw_tbl_va"], utf8_va
    )
    assert not any(
        i.mnemonic.startswith("v")
        for k in range(0, len(sd_code), 4)
        for i in cs.disasm(sd_code[k : k + 4], r7.SD_LOADER_CAVE_VA + k)
    ), "NEON/VFP forbidden in sd_cube_loader"
    img7 = bytearray(patched[7])
    sd_off = r7.SD_LOADER_CAVE_VA - B7
    assert origs[7][sd_off : sd_off + len(sd_code)] == bytes(len(sd_code)), "IMG7 SD cave not zero"
    assert img7[sd_off : sd_off + len(sd_code)] == bytes(len(sd_code)), "IMG7 SD cave already modified"
    img7[sd_off : sd_off + len(sd_code)] = sd_code
    patched[7] = bytes(img7)
    syms["sd_maybe_load"] = sd_info["sd_maybe_load"]
    syms["utf8_to_utf16"] = utf8_va

    # 2. Verified executable .text caves (4,204 B total):
    #    - IMG6 [0x01d8_5600, 0x01d8_6000) 2,560 B zero (NEVER touch < 0x01d8_5600; M1B XPan hooks live there!)
    #    - IMG6 [0x0241_2dc0, 0x0241_3000)   576 B zero (within +-27 MB of all IMG7 sites)
    #    - IMG5 [0x013d_9f00, 0x013d_a000)   256 B zero
    #    - IMG5 [0x0127_3680, 0x0127_3874)   500 B dead SLOT6_UNPACK_VA body (0 ext branches/ptrs/PC-rel ldrs)
    #    - IMG5 [0x0127_38d0, 0x0127_3a08)   312 B dead SLOT7_SKIP_VA body (0 ext branches/ptrs)
    orig_img5, orig_img6 = origs[5], origs[6]
    img5 = bytearray(patched[5])
    img6 = bytearray(patched[6])
    gaps = [
        [0x01D8_5600, 0x01D8_6000, False],
        [0x0241_2DC0, 0x0241_3000, False],
        [0x013D_9F00, 0x013D_A000, False],
        [0x0127_3680, 0x0127_3874, True],
        [0x0127_38D0, 0x0127_3A08, True],
    ]
    objects: list[list] = []

    def alloc_stub(name: str, code: str, img5_only: bool = False) -> int:
        target_gaps = [gaps[2], gaps[3], gaps[4]] if img5_only else [gaps[0], gaps[1], gaps[3], gaps[4], gaps[2]]
        last_len = 0
        for gap in target_gaps:
            addr, end, is_dead = gap
            v = asm(code, addr)
            last_len = len(v)
            if addr + len(v) > end:
                continue
            arr, orig_arr, off = (img6, orig_img6, addr - B6) if addr >= B6 else (img5, orig_img5, addr - B5)
            assert len(v) % 4 == 0, (name, hex(addr))
            if is_dead:
                assert arr[off : off + len(v)] == orig_arr[off : off + len(v)], (name, hex(addr))
            else:
                assert arr[off : off + len(v)] == bytes(len(v)), (name, hex(addr))
            arr[off : off + len(v)] = v
            gap[0] += len(v)
            syms["isp_" + name] = addr
            objects.append([name, hex(addr), len(v)])
            return addr
        raise ValueError((name, last_len, gaps))

    def stub6(name: str, code: str) -> int:
        return alloc_stub(name, code, img5_only=False)

    def stub5(name: str, code: str) -> int:
        return alloc_stub(name, code, img5_only=True)

    def stub6_b(name: str, code: str) -> int:
        addr, end, _ = gaps[1]
        v = asm(code, addr)
        assert len(v) % 4 == 0 and addr + len(v) <= end, (name, len(v), end - addr)
        assert img6[addr - B6 : addr - B6 + len(v)] == bytes(len(v)), (name, hex(addr))
        img6[addr - B6 : addr - B6 + len(v)] = v
        gaps[1][0] += len(v)
        syms[name] = addr
        objects.append([name, hex(addr), len(v)])
        return addr

    # 2b. Allocate ALL IMG7-reachable hooks FIRST in IMG6_b (0x0241_2dc0..0x0241_3000)
    #     so every IMG7 b/bl fits within +-32 MB direct ARM branch range.
    img7_p = bytearray(patched[7])

    def hook7(addr: int, dest: int, name: str, before: str) -> None:
        off = addr - B7
        assert bytes(img7_p[off : off + 4]) == asm(before, addr), (name, hex(addr), before)
        cond_prefix = before.split()[0]
        mnem = cond_prefix if cond_prefix in ("bne", "beq", "bl") else "b"
        img7_p[off : off + 4] = asm(f"{mnem} {dest:#x}", addr)
        syms[name] = addr

    # (i) r8 INFO sample-photo hook (0x03ac_5d6c)
    db_addr = stub6_b("direct_banner_hook", """
        cmp   r7, #0
        bne   0x03ac5ec8
        cmp   r6, #25
        beq   0x03ac61c8
        cmp   r6, #26
        beq   0x03ac6160
        sub   ip, r6, #27
        cmp   ip, #9
        bls   0x03ac61ec
        b     0x03ac5ec8
    """)
    hook7(r7.DIRECT_BANNER_SITE_VA, db_addr, "hook_direct_banner", "bne 0x03ac5ec8")

    # (ii) r9 native multi-line string entry wrappers -> str_rec_lookup (IMG7 0x03dd_8fb0)
    lookup_va = meta["str_rec_lookup_va"]
    str_rec_stub = stub6_b("get_str_rec_hook", f"""
        push    {{r0, lr}}
        bl      {lookup_va:#x}
        cmp     r0, #0
        addne   sp, sp, #4
        popne   {{pc}}
        pop     {{r0, lr}}
        str     fp, [sp, #-4]!
        b       {r7.GET_STR_REC_VA + 4:#x}
    """)
    hook7(r7.GET_STR_REC_VA, str_rec_stub, "hook_get_str_rec", "str fp, [sp, #-4]!")

    line_cnt_stub = stub6_b("get_line_count_hook", f"""
        push    {{r0, lr}}
        bl      {lookup_va:#x}
        cmp     r0, #0
        ldrsbne r0, [r0, #2]
        addne   sp, sp, #4
        popne   {{pc}}
        pop     {{r0, lr}}
        str     fp, [sp, #-4]!
        b       {r7.GET_LINE_COUNT_VA + 4:#x}
    """)
    hook7(r7.GET_LINE_COUNT_VA, line_cnt_stub, "hook_get_line_count", "str fp, [sp, #-4]!")

    max_w_stub = stub6_b("get_max_width_hook", f"""
        push    {{r0, lr}}
        bl      {lookup_va:#x}
        cmp     r0, #0
        ldrshne r0, [r0, #0]
        addne   sp, sp, #4
        popne   {{pc}}
        pop     {{r0, lr}}
        str     fp, [sp, #-4]!
        b       {r7.GET_MAX_WIDTH_VA + 4:#x}
    """)
    hook7(r7.GET_MAX_WIDTH_VA, max_w_stub, "hook_get_max_width", "str fp, [sp, #-4]!")

    # (iii) r9 shared 350x68 Direct Menu colored film-box drawer + 3 cluster trampolines (cl0/cl3/cl5)
    #       Inputs: r0=key, r1=night_flag, r2=cluster_widgets_base, r3=x | (y << 16)
    dfd_va = stub6_b("direct_filmbox_draw", """
        cmp   r0, #25
        moveq ip, #0
        beq   dfd_hit
        cmp   r0, #26
        moveq ip, #2
        beq   dfd_hit
        sub   ip, r0, #27
        cmp   ip, #9
        movls ip, #4
        bxhi  lr
      dfd_hit:
        cmp   r1, #0
        addne ip, ip, #1
        mov   r1, #84
        mla   r0, r1, ip, r2
        strh  r3, [r0, #0x14]
        lsr   r3, r3, #16
        strh  r3, [r0, #0x16]
        push  {ip, lr}
        bl    0x03a55160
        pop   {ip, pc}
    """)

    bw = meta["banner_widgets"]
    cl_specs = [
        (
            "cl0_banner", 0x03BD_F018, bw["cl0"],
            "ldrd r0, r1, [fp, #-0x34]", "ldr r1, [fp, #-0x98]",
            "ldrd r2, r3, [fp, #-0x2c]; orrs r1, r2, r3",
            "uxth r3, sl; orr r3, r3, r8, lsl #16",
            [(0x03BE_007C, "bne"), (0x03BE_009C, "beq"), (0x03BE_00D0, "bne"), (0x03BE_00E4, "bne")],
        ),
        (
            "cl3_banner", 0x03BD_8084, bw["cl3"],
            "ldrd r0, r1, [fp, #-0x3c]", "ldr r1, [fp, #-0x10c]",
            "orrs r1, r8, sb",
            "uxth r3, r4; orr r3, r3, r5, lsl #16",
            [(0x03BD_93EC, "bne"), (0x03BD_9408, "beq"), (0x03BD_943C, "bne"), (0x03BD_9450, "bne")],
        ),
        (
            "cl5_banner", 0x03BE_9160, bw["cl5"],
            "ldrd r0, r1, [fp, #-0x2c]", "ldr r1, [fp, #-0xac]",
            "orrs r1, r8, sb",
            "uxth r3, r4; orr r3, r3, sl, lsl #16",
            [(0x03BE_A210, "bne"), (0x03BE_A22C, "beq"), (0x03BE_A260, "bne"), (0x03BE_A274, "bne")],
        ),
    ]
    for cname, exit_va, tbl_va, ld_key0, ld_arg1, ld_night, pack_xy, sites in cl_specs:
        c_va = stub6_b(cname, f"""
            movw  r3, #0x45a8
            movt  r3, #0x01af
            ldrb  r2, [r3, #0xb8d]
            cmp   r2, #0
            bne   chk1
            {ld_key0}
            cmp   r1, #0
            bne   {exit_va:#x}
            b     draw
          chk1:
            cmp   r2, #1
            bne   {exit_va:#x}
            {ld_arg1}
            movw  r0, #0x042d
            bl    0x03dd7f80
          draw:
            {ld_night}
            {load_imm('r2', tbl_va)}
            {pack_xy}
            bl    {dfd_va:#x}
            b     {exit_va:#x}
        """)
        for s_va, cond in sites:
            hook7(s_va, c_va, f"hook_{cname}_{s_va:x}", f"{cond} {exit_va:#x}")

    # (iv) Playback FilmMode decoder (IMG7 0x0417cbbc): maps EXIF FilmMode -> film index byte at
    #      [r0, #0x3a3]; stock returns 0xff for every unknown code, so our custom EXIF codes
    #      (0xA00 / 0xB00 / 0x901..0x90A) would show no film icon in playback.  Hook the default
    #      branch (0x0417ccdc `mvn r3, #0`) and store our virtual playback indices 16..27:
    #         NN (0xA00) -> 16              RA (0xB00) -> 17
    #         L1..L10 (0x901..0x90A) -> 18..27
    #      The playback film predicate (0x03a903e8) treats 16..27 as stock slot 14, and the GVFF
    #      lookup helper redirects the stock 36x36 film badge to our matching 36x36 OSD badge
    #      (0xff000ef2..0xff000efd: NN/RA/L1..L10), so playback shows our custom name badge.
    #      Stock codes / unknown codes keep stock behaviour.  r1 = FilmMode is still intact at the
    #      default branch; r2 = Saturation is scratch here (caller-saved).
    #      Stub lives at 0x03dd8fc0 (64 B cave freed by moving str_rec_lookup to SLOT_A);
    #      the last 12 B (0x03dd8ff4) host the predicate hook veneer.
    pb_film_va = r7.PB_FILM_CAVE_VA
    pb_film_code = asm(f"""
        sub   r2, r1, #0x900
        cmp   r2, #10
        addls r3, r2, #{r7.PB_CUSTOM_INDEX_BASE + 1:#x}
        bls   pb_store
        cmp   r2, #0x100
        moveq r3, #{r7.PB_CUSTOM_INDEX_BASE:#x}
        beq   pb_store
        cmp   r2, #0x200
        moveq r3, #{r7.PB_CUSTOM_INDEX_BASE + 1:#x}
        beq   pb_store
        mvn   r3, #0
      pb_store:
        strb  r3, [r0, #0x3a3]
        b     0x0417cc48
    """, pb_film_va)
    assert len(pb_film_code) == 52, len(pb_film_code)
    pb_off = pb_film_va - B7
    assert origs[7][pb_off : pb_off + len(pb_film_code)] == bytes(len(pb_film_code)), "IMG7 playback cave not zero"
    assert img7_p[pb_off : pb_off + len(pb_film_code)] == bytes(len(pb_film_code)), "IMG7 playback cave already used"
    img7_p[pb_off : pb_off + len(pb_film_code)] = pb_film_code
    syms["pb_film_hook"] = pb_film_va
    hook7(r7.PB_FILM_SITE_VA, pb_film_va, "hook_playback_filmmode", "mvn r3, #0")
    pb_pred_veneer = asm(f"""
        movw ip, #{pb_pred_va & 0xFFFF}
        movt ip, #{pb_pred_va >> 16}
        bx   ip
    """, r7.PB_PRED_CAVE_VA)
    assert len(pb_pred_veneer) == 12, len(pb_pred_veneer)
    pv_off = r7.PB_PRED_CAVE_VA - B7
    assert origs[7][pv_off : pv_off + 12] == bytes(12), "IMG7 predicate veneer cave not zero"
    assert img7_p[pv_off : pv_off + 12] == bytes(12), "IMG7 predicate veneer cave already used"
    img7_p[pv_off : pv_off + 12] = pb_pred_veneer
    syms["pb_pred_hook"] = pb_pred_va
    hook7(r7.PB_PRED_SITE_VA, r7.PB_PRED_CAVE_VA, "hook_playback_filmpred", "push {r4, r5, fp, lr}")

    patched[7] = bytes(img7_p)

    def hook5(addr: int, dest: int, name: str, before: str | None = None, link: bool = False) -> None:
        off = addr - B5
        if before is not None:
            assert bytes(img5[off : off + 4]) == asm(before, addr), (name, hex(addr))
        assert img5[off : off + 4] == orig_img5[off : off + 4]
        img5[off : off + 4] = asm(("bl " if link else "b ") + hex(dest), addr)
        syms[name] = addr

    def hook6(addr: int, dest: int, name: str, before: str | None = None, link: bool = False) -> None:
        off = addr - B6
        if before is not None:
            assert bytes(img6[off : off + 4]) == asm(before, addr), (name, hex(addr))
        assert img6[off : off + 4] == orig_img6[off : off + 4]
        img6[off : off + 4] = asm(("bl " if link else "b ") + hex(dest), addr)
        syms[name] = addr

    # 3. IMG5 hwlut_get_count (0x011bf598, 0x20 B) -> 4 + min(CUSTOM_LUT_COUNT, 10)
    get_count_code = pad_nop(asm(f"""
        {load_imm('r3', CUSTOM_LUT_COUNT_VA)}
        ldr   r0, [r3]
        cmp   r0, #10
        movhi r0, #10
        add   r0, r0, #4
        bx    lr
    """, sd.HWLUT_GET_COUNT_VA), 0x20)
    img5[sd.HWLUT_GET_COUNT_VA - B5 : sd.HWLUT_GET_COUNT_VA - B5 + 0x20] = get_count_code
    syms["hwlut_get_count"] = sd.HWLUT_GET_COUNT_VA

    # 4. IMG5 hwlut_get_ptr (0x011bf554, 0x44 B): inline fast path (IDs 0..3) + 44 B SD tail in IMG5 cave
    ptr_store_va = sd.HWLUT_GET_PTR_VA + 0x2C
    ptr_ret0_va = sd.HWLUT_GET_PTR_VA + 0x3C
    hwlut_get_ptr_va = stub5("hwlut_get_ptr_stub", f"""
        {load_imm('ip', CUSTOM_LUT_COUNT_VA)}
        ldr    ip, [ip]
        cmp    ip, #10
        movhi  ip, #10
        add    ip, ip, #4
        cmp    r1, ip
        bhs    {ptr_ret0_va:#x}
        sub    r1, r1, #4
        mov    r3, #{SD_LUT_POOL_VA:#x}
        b      {ptr_store_va:#x}
    """)
    syms["hwlut_get_ptr_stub"] = hwlut_get_ptr_va
    ptr_patch = asm(f"""
        cmp    r0, #0
        beq    ret0
        cmp    r1, #2
        movwlo r3, #{sd.STOCK_LUT0_VA & 0xFFFF}
        movtlo r3, #{sd.STOCK_LUT0_VA >> 16}
        blo    store
        cmp    r1, #4
        sublo  r1, r1, #2
        movwlo r3, #{SLOT_A_BASE & 0xFFFF}
        movtlo r3, #{SLOT_A_BASE >> 16}
        bhs    {hwlut_get_ptr_va:#x}
      store:
        add    r3, r3, r1, lsl #15
        str    r3, [r0]
        mov    r0, #1
        bx     lr
      ret0:
        mov    r0, #0
        bx     lr
    """, sd.HWLUT_GET_PTR_VA)
    assert len(ptr_patch) == 0x44, len(ptr_patch)
    img5[sd.HWLUT_GET_PTR_VA - B5 : sd.HWLUT_GET_PTR_VA - B5 + 0x44] = ptr_patch

    # 4b. Slot 3 PrFILE2 exFAT pure-RAM fixes (applied at boot by hyb2_verify_patch):
    #     - Force 2-sector contiguous scratch buffer (use_scratch=1) on both read-only count=2 exFAT
    #       directory readers (0x00e389d0 & 0x00e3af48) so entries straddling 512B cache-block
    #       boundaries are never truncated/dropped.
    #     - Preserve 3-char ASCII [0-9A-Za-z_-] prefix + '~' + 4 hex hash digits (e.g. 01_~7D62.ub~)
    #       in 0x00e35c90 for >8-char stems so numbered 01_..10_ LUTs keep strict sort order on exFAT.
    exfat_short_prefix_va = stub5("exfat_short_prefix_stub", f"""
        mov     r3, #2
        mov     ip, #6
      esp_l:
        ldrh    r0, [r7, ip]
        cmp     r0, #'_'
        cmpne   r0, #'-'
        beq     esp_n
        sub     r1, r0, #'0'
        cmp     r1, #9
        orrhi   r1, r0, #0x20
        subhi   r1, r1, #'a'
        cmphi   r1, #25
        movhi   r3, #0
      esp_n:
        subs    ip, ip, #2
        bne     esp_l
        mov     r0, #0x7e
        add     r1, sb, r3
        strb    r0, [r1, #1]
        add     r0, r1, #2
        sub     r1, fp, #0x2e
        add     r1, r1, r3
        rsb     r2, r3, #6
        bl      {r7.SLOT3_MEMCPY_VA:#x}
        b       {r7.SLOT3_EXFAT_SHORT_RESUME_VA:#x}
    """)
    syms["exfat_short_prefix_stub"] = exfat_short_prefix_va

    img3 = bytearray(patched[3])
    s3_scan_off = r7.SLOT3_EXFAT_SCAN_SCRATCH_VA - r7.B3
    assert bytes(img3[s3_scan_off : s3_scan_off + 4]) == asm(
        "ldr r3, [fp, #-0x8c]", r7.SLOT3_EXFAT_SCAN_SCRATCH_VA
    )
    img3[s3_scan_off : s3_scan_off + 4] = asm("mov r3, #1", r7.SLOT3_EXFAT_SCAN_SCRATCH_VA)
    syms["slot3_exfat_scan_scratch"] = r7.SLOT3_EXFAT_SCAN_SCRATCH_VA

    s3_attr_off = r7.SLOT3_EXFAT_ATTR_SCRATCH_VA - r7.B3
    assert bytes(img3[s3_attr_off : s3_attr_off + 4]) == asm(
        "mov r3, #0", r7.SLOT3_EXFAT_ATTR_SCRATCH_VA
    )
    img3[s3_attr_off : s3_attr_off + 4] = asm("mov r3, #1", r7.SLOT3_EXFAT_ATTR_SCRATCH_VA)
    syms["slot3_exfat_attr_scratch"] = r7.SLOT3_EXFAT_ATTR_SCRATCH_VA

    s3_hash_off = r7.SLOT3_EXFAT_SHORT_HASH_VA - r7.B3
    assert bytes(img3[s3_hash_off : s3_hash_off + 24]) == asm(f"""
        mov     r2, #6
        sub     r1, fp, #0x2e
        add     r0, sb, #2
        bl      {r7.SLOT3_MEMCPY_VA:#x}
        mov     r3, #0x7e
        strb    r3, [sb, #1]
    """, r7.SLOT3_EXFAT_SHORT_HASH_VA)
    img3[s3_hash_off : s3_hash_off + 4] = asm(
        f"b {exfat_short_prefix_va:#x}", r7.SLOT3_EXFAT_SHORT_HASH_VA
    )
    syms["slot3_exfat_short_hash"] = r7.SLOT3_EXFAT_SHORT_HASH_VA
    patched[3] = bytes(img3)

    # 5. IMG5 SEND_EVENT_VA (0x0114491c): event 0x31 -> Still (0x42d/0x42f) or Movie (0x430/0x433)
    #    Body lives in SLOT_A (see 1f) to keep the tiny IMG5 code caves free.
    hook5(sd.SEND_EVENT_VA, set_event_va, "hook_send_event", "push {r4, r5, r6, r7, fp, lr}")

    # 5b. Hook the stock custom-setting library copy routine (0x0113D9B4: src_lib=r0, dst_lib=r1)
    #     so C1..C7 carry their custom LUT slot selection in the record-block shadow.
    hook5(0x0113D9B4, rec_sync_va, "hook_rec_sync", "push {r4, r5, r6, r7, r8, sb, sl, fp, lr}")

    # 5c. Hook the settings-shadow header checksum (0x01278410) so the flash image never stores
    #     our non-stock aspect values (0/4/5); see 1g.
    hook5(0x01278410, shape_guard_va, "hook_shape_guard", "push {r4, r5, fp, lr}")
    hook5(0x0127B62C, shape_guard_b_va, "hook_shape_guard_b", "push {r4, r5, fp, lr}")

    # 6. Shared IMG6 helpers (get_active_slot, call_maybe_load_sd, subst_slot)
    #    Playback/RAW Conversion detection uses explicit IN_RAW_DEV_VA (0x00e8_7fe0),
    #    set by raw_dev_enter / raw_dev_set and cleared on Live View / Shoot menu events.
    get_active_slot = stub6("get_active_slot", f"""
        push   {{r0, r1}}
        {load_imm('r1', r7.CTRL_BASE_VA)}
        ldr    r0, [r1, #32]
        cmp    r0, #0
        ldrne  ip, [r1, #8]
        bne    gas_clamp
        {load_imm('r0', r7.MODE_FLAG_VA)}
        ldrb   r0, [r0]
        cmp    r0, #0x2d
        ldreq  ip, [r1, #4]
        ldrne  ip, [r1, #0]
      gas_clamp:
        ldr    r0, [r1, #12]
        cmp    r0, #10
        movhi  r0, #10
        add    r0, r0, #2
        cmp    ip, r0
        movhi  ip, #0
        pop    {{r0, r1}}
        bx     lr
    """)
    syms["get_active_slot"] = get_active_slot

    call_maybe_load_sd = stub6("call_maybe_load_sd", f"""
        {load_imm('ip', SD_LOAD_STATE_VA)}
        ldr    ip, [ip]
        cmp    ip, #0
        bxne   lr
        push   {{r0, r1, r2, r3, ip, lr}}
        {load_imm('ip', r7.SD_LOADER_CAVE_VA)}
        blx    ip
        pop    {{r0, r1, r2, r3, ip, pc}}
    """)
    syms["call_maybe_load_sd"] = call_maybe_load_sd

    subst_slot = stub6("subst_slot", f"""
        cmp    r0, r2
        bxne   lr
        push   {{r2}}
        ldr    ip, [r1]
        {load_imm('r2', CUSTOM_LUT_COUNT_VA)}
        ldr    r2, [r2]
        cmp    r2, #10
        movhi  r2, #10
        add    r2, r2, #1
        sub    ip, ip, #1
        cmp    ip, r2
        addls  r0, r3, ip
        addls  r0, r0, #1
        pop    {{r2}}
        bx     lr
    """)
    syms["subst_slot"] = subst_slot

    # 7. X-M5 donor B2 hooks
    b2_loader = stub6("b2_donor_curve", f"""
        cmp r2, #0
        bxeq lr
        cmp r1, #3
        movhi r1, #0
        cmp r0, #255
        movhi r0, #0
        {load_imm('ip', idx)}
        add ip, ip, r1, lsl #9
        add ip, ip, r0, lsl #1
        ldrh r3, [ip]
        add r3, r3, r3, lsl #2
        {load_imm('ip', bodies)}
        add ip, ip, r3, lsl #4
        mov r0, #40
      next:
        ldrh r3, [ip], #2
        strh r3, [r2], #2
        subs r0, r0, #1
        bne next
        sub r1, r2, #2
        bx lr
    """)
    b2_profile = stub6("b2_profile", f"""
        ldrb ip, [r1, #2]
        sub r3, ip, #35
        cmp r3, #7
        bls manual
        ldrb r3, [r1, #3]
        cmp r3, #3
        movhi r3, #0
        cmp r3, #0
        addne r3, r3, #1
        ldrb ip, [r0, #{B2_CTX_OFF}]
        cmp ip, #0
        beq selected
        cmp r3, #0
        moveq r3, #1
        addne r3, r3, #3
      selected:
        add r3, r3, r3, lsl #2
        lsl r3, r3, #1
        ldrb ip, [r0, #{ID_OFF}]
        cmp ip, #2
        addeq r3, r3, #5
        ldrb ip, [r1]
        add r3, r3, ip
        {load_imm('ip', table_addrs['profiles'])}
        ldrb r0, [ip, r3]
        strb r0, [r2]
        bx lr
      manual:
        sub ip, ip, #1
        ldrb r0, [r1]
        mov r3, #42
        mla r3, r0, r3, ip
        {load_imm('ip', table_addrs['manual_profiles'])}
        ldrb r0, [ip, r3]
        strb r0, [r2]
        bx lr
    """)
    b2_weight = stub6("b2_weights", f"""
        ldrb ip, [r1, #2]
        cmp ip, #0
        beq 0x1febda0
        push {{r4, lr}}
        sub ip, ip, #1
        ldrb r0, [r1]
        mov r4, #42
        mla r0, r4, r0, ip
        {load_imm('ip', table_addrs['manual_weights'])}
        ldrb r0, [ip, r0]
        {load_imm('ip', 0x24EB6FC)}
        and r4, r0, #15
        ldrb r4, [ip, r4]
        strb r4, [r2]
        lsr r0, r0, #4
        ldrb r0, [ip, r0]
        strb r0, [r3]
        pop {{r4, pc}}
    """)
    b2_subrow = stub6("b2_profile_subrows", f"""
        cmp r0, #0
        moveq r3, #0
        strbeq r3, [r2]
        strbeq r3, [r2, #1]
        bxeq lr
        mov r3, #2
        cmp r1, #16
        bhi col
        mov r3, #0
        cmp r1, #12
        movls r3, #1
        cmp r1, #8
        movls r3, #2
        cmp r1, #4
        movls r3, #3
      col:
        sub r0, r0, #1
        add r0, r3, r0, lsl #2
        {load_imm('ip', table_addrs['subrows'])}
        add ip, ip, r0
        ldrb r3, [ip]
        strb r3, [r2]
        ldrb r3, [ip, #100]
        strb r3, [r2, #1]
        bx lr
    """)
    b2_curve_id = stub6("b2_subrow_id", f"""
        cmp r0, #0
        strbeq r0, [r2]
        bxeq lr
        sub r0, r0, #1
        rsb r0, r0, r0, lsl #3
        add r0, r0, r1
        {load_imm('ip', table_addrs['primary'])}
        ldrb r0, [ip, r0]
        strb r0, [r2]
        bx lr
    """)
    b2_counts = stub6("b2_point_count", f"""
        cmp r0, #0
        strbeq r0, [r2]
        bxeq lr
        ldrb r3, [r1, #3]
        cmp r3, #3
        movhi r3, #0
        mov ip, #175
        mul r3, ip, r3
        sub r0, r0, #1
        rsb r0, r0, r0, lsl #3
        add r0, r0, r3
        ldrb r1, [r1, #1]
        add r0, r0, r1
        {load_imm('ip', table_addrs['counts'])}
        ldrb r0, [ip, r0]
        strb r0, [r2]
        bx lr
    """)

    def clone6(name: str, start: int, end: int, repl: dict[int, int]) -> int:
        lines = []
        for ins in cs.disasm(orig_img6[start - B6 : end - B6], start):
            if ins.mnemonic == "bl":
                tgt = int(ins.op_str.lstrip("#"), 0)
                lines.append(f"bl {repl.get(tgt, tgt):#x}")
            else:
                assert ins.mnemonic not in ("b", "ldr pc"), ins
                lines.append(f"{ins.mnemonic} {ins.op_str}")
        return stub6(name, "\n".join(lines))

    pair1 = clone6("b2_pair1", 0x1FEBECC, 0x1FEBEF8, {0x1FEBDE0: b2_subrow})
    pair2 = clone6("b2_pair2", 0x1FEBEF8, 0x1FEBF2C, {0x1FEB7F0: b2_curve_id})
    pair3 = clone6("b2_pair3", 0x1FEBF2C, 0x1FEBF60, {0x1FEB844: b2_loader})
    b2_main = clone6("b2_main", 0x1FEC144, 0x1FEC274, {
        0x1FEBC3C: b2_profile, 0x1FEBDA0: b2_weight,
        0x1FEBECC: pair1, 0x1FEBEF8: pair2, 0x1FEBF2C: pair3,
        0x1FEBF60: b2_counts,
    })
    b2_gate = stub6("b2_gate", f"""
        ldrb ip, [r0, #0x5a]
        cmp ip, #10
        bne stock
        ldrb ip, [r0, #{ID_OFF}]
        cmp ip, #1
        beq donor
        cmp ip, #2
        bne stock
      donor:
        ldrb ip, [r0, #{FLOG_OFF}]
        cmp ip, #0
        bne stock
        ldrb ip, [r0, #0x4a]
        cmp ip, #24
        bne {b2_main:#x}
      stock:
        push {{r4, r5, r6, r7, r8, fp, lr}}
        b 0x1fec148
    """)
    hook6(0x1FEC144, b2_gate, "hook_b2_gate", "push {r4-r8,fp,lr}")

    # 8. Context initializer & mode-aware producer
    initializer = stub6("initialize", f"""
        strb r3, [r0, #{ID_OFF}]
        str  r3, [r0, #0x4c]
        b    0x1fff8f0
    """)
    hook6(0x1FFF8EC, initializer, "hook_initialize", "str r3,[r0,#0x4c]")

    producer = stub6("produce", f"""
        movw ip, #0x0310
        movt ip, #0x0200
        cmp  lr, ip
        bne  pr_chk
        {load_imm('ip', IN_RAW_DEV_VA)}
        mov  r1, #0
        str  r1, [ip]
      pr_chk:
        mov  ip, #0
        cmp  r3, #6
        bne  save
        push {{lr}}
        bl   {get_active_slot:#x}
        pop  {{lr}}
        cmp  ip, #1
        cmpne ip, #2
        moveq r3, #10
      save:
        strb ip, [r0, #{ID_OFF - 0x5A}]
        strb r3, [r0]
        b    0x1fffeb4
    """)
    hook6(0x1FFFEB0, producer, "hook_produce", "strb r3,[r0]")

    # 9. Sampled LUT slot selector (bypass sentinel = 0xFF, supports SD slots 3..2+N)
    choose = stub6("sampled_slot", f"""
        ldrb ip, [r4, #0x144]
        cmp  ip, #7
        beq  stock
        ldrb r0, [r4, #0x5a]
        ldrb ip, [r4, #{ID_OFF}]
        cmp  r0, #6
        bne  donor
        cmp  ip, #3
        blo  stock
        push {{r1}}
        {load_imm('r0', CUSTOM_LUT_COUNT_VA)}
        ldr  r0, [r0]
        cmp  r0, #10
        movhi r0, #10
        add  r0, r0, #2
        cmp  ip, r0
        pop  {{r1}}
        bhi  stock
        ldrb r0, [r4, #{FLOG_OFF}]
        cmp  r0, #0
        bne  stock
        ldrb r0, [r4, #0x59]
        cmp  r0, #0
        beq  stock
        bx   lr
      donor:
        cmp  r0, #10
        bne  stock
        cmp  ip, #1
        cmpne ip, #2
        bne  stock
        ldrb r0, [r4, #{FLOG_OFF}]
        cmp  r0, #0
        bne  stock
        ldrb r0, [r4, #0x59]
        cmp  r0, #0
        beq  bypass
        ldrb r0, [r4, #0x4a]
        cmp  r0, #24
        beq  bypass
        ldrb r0, [r4, #0x4b]
        cmp  r0, #0
        bxeq lr
      bypass:
        mov  ip, #0xFF
        bx   lr
      stock:
        mov  ip, #0
        bx   lr
    """)

    route = stub6("route", f"""
        cmp   r0, #0
        bne   keep
        push  {{r0, lr}}
        bl    {choose:#x}
        pop   {{r0, lr}}
        cmp   ip, #0
        addne r5, ip, #1
        cmp   ip, #0xFF
        moveq r5, #0
      keep:
        mov   r6, r5
        bx    lr
    """)
    hook6(sd.ISP_LUT_SITE_VA, route, "hook_lut_ctx", "mov r6,r5", True)

    lut_enable_va = stub6("lut_enable_stub", f"""
        push  {{r0, lr}}
        bl    {choose:#x}
        pop   {{r0, lr}}
        cmp   ip, #0
        movne r0, #1
        cmp   ip, #0xFF
        moveq r0, #0
        pop   {{r4, r5, fp, pc}}
    """)
    syms["lut_enable_stub"] = lut_enable_va
    hook6(sd.ISP_LUT_EN_RET_VA, lut_enable_va, "hook_lut_en", "pop {r4, r5, fp, pc}", False)

    for name, site_va, reg, flag, orig_ins in (
        ("force_lv_lut_en", sd.LV_LUT_EN_SITE_VA, "r3", 0x20, "ldrb r3, [r4, #0x20]"),
        ("force_still_lut_en", sd.STILL_LUT_EN_SITE_VA, "r2", 0x42, "ldrb r2, [r4, #0x42]"),
    ):
        va = stub6(name, f"""
            push  {{r0, lr}}
            bl    {choose:#x}
            pop   {{r0, lr}}
            ldrb  {reg}, [r4, #{flag}]
            cmp   ip, #0
            bxeq  lr
            mov   {reg}, #1
            cmp   ip, #0xFF
            moveq {reg}, #0
            strb  {reg}, [r4, #{flag}]
            bx    lr
        """)
        syms[name] = va
        hook6(site_va, va, "hook_" + name, orig_ins, True)

    # 10. X-M5 donor matrix / RGB / C / AB / NN_pair8 / RA_six_axes / RA_DR hooks
    active = stub6("film", f"""
        ldrb ip, [r0, #{FLOG_OFF}]
        cmp ip, #0
        ldrbeq ip, [r0, #0x5a]
        cmpeq ip, #10
        ldrbeq ip, [r0, #{ID_OFF}]
        movne ip, #3
        sub ip, ip, #1
        cmp ip, #1
        bx lr
    """)

    def check(reg: str) -> str:
        return f"""
        push {{r0, lr}}
        mov r0, {reg}
        bl {active:#x}
        pop {{r0, lr}}
        bhi stock
        """

    matrix = stub6("matrix", f"""
        {check("r5")}
        {load_imm('r0', mat)}
        cmp ip, #1
        addeq r0, r0, #72
        sub r1, fp, #0x64
        mov r2, #18
      copy:
        ldr r3, [r0], #4
        str r3, [r1], #4
        subs r2, r2, #1
        bne copy
        b 0x1ff36ac
      stock:
        ldrb r3, [r5, #{FLOG_OFF}]
        b 0x1ff34e8
    """)
    hook6(0x1FF34E4, matrix, "hook_matrix", "ldrb r3,[r5,#0x136]")

    curve = stub6("rgb_select", f"""
        {check("r4")}
        ldrb r3, [fp, #-0x15]
        sub r3, r3, #35
        cmp r3, #7
        bls stock
        ldrb r3, [r4, #0x4a]
        cmp r3, #24
        beq stock
        cmp ip, #1
        beq ra
        cmp r6, #5
        bhs stock
        mov r3, #22
        strb r3, [r5]
        mov r3, #23
        strb r3, [r5, #1]
        mov r3, #24
        strb r3, [r5, #2]
        b 0x1ff3bf8
      ra:
        mov r3, #1
        strb r3, [r5]
        strb r3, [r5, #1]
        strb r3, [r5, #2]
        b 0x1ff3bf8
      stock:
        ldrb r3, [r4, #{FLOG_OFF}]
        b 0x1ff3bc4
    """)
    hook6(0x1FF3BC0, curve, "hook_rgb_select", "ldrb r3,[r4,#0x136]")

    rgbout = stub6("rgb_out", f"""
        {check("r6")}
        cmp ip, #0
        bne stock
        ldrb ip, [r0]
        cmp ip, #22
        bne stock
        {load_imm("r1", rgb_addr)}
        mov r0, #196
      copy:
        ldrb r3, [r1], #1
        strb r3, [r2], #1
        subs r0, r0, #1
        bne copy
        bx lr
      stock:
        b 0x1ff31e4
    """)
    hook6(0x1FF4068, rgbout, "hook_rgb_out", "bl 0x1ff31e4", True)

    csel = stub6("c_selector", f"""
        {check("r4")}
        cmp ip, #0
        moveq r0, #10
        movne r0, #14
        strb r0, [r5]
        pop {{r4, r5, fp, pc}}
      stock:
        ldr r0, [r3, r2, lsl #2]
        b 0x1fed3e4
    """)
    hook6(0x1FED3E0, csel, "hook_c_select", "ldr r0,[r3,r2,lsl #2]")

    cout = stub6("c_coefficients", f"""
        {check("r5")}
        mov r2, #9
        add r2, r2, ip, lsl #2
        cmp r1, r2
        bne stock
        {load_imm('r1', c_data)}
        add r1, r1, ip, lsl #5
        mov r2, #32
        b 0x128c2cc
      stock:
        b 0x1fed3f0
    """)
    hook6(0x1FED564, cout, "hook_c_data", "bl 0x1fed3f0", True)

    cscale = stub6("c_scale", f"""
        {check("r5")}
        ldrb ip, [r5, #0x4a]
        cmp ip, #40
        bne stock
        mov ip, #64
        strb ip, [r0]
        bx lr
      stock:
        b 0x1fed4c8
    """)
    hook6(0x1FED904, cscale, "hook_c_scale", "bl 0x1fed4c8", True)

    ab = stub6("ab", f"""
        {check("r5")}
        {load_imm('r0', ab_data)}
        cmp ip, #0
        addne r0, r0, #24
        sub r1, fp, #0x2c
        mov r2, #6
      copy:
        ldr r3, [r0], #4
        str r3, [r1], #4
        subs r2, r2, #1
        bne copy
        b 0x1fedc88
      stock:
        ldr r0, [r3, r2, lsl #2]
        b 0x1fedc08
    """)
    hook6(0x1FEDC04, ab, "hook_ab", "ldr r0,[r3,r2,lsl #2]")

    nnp = stub6("nn_pair", f"""
        cmp r3, #10
        ldrbeq ip, [r5, #{ID_OFF}]
        cmpeq ip, #1
        ldrbeq ip, [r5, #{FLOG_OFF}]
        cmpeq ip, #0
        bne stock
        {load_imm('r0', nn_raw)}
        sub r1, fp, #0x58
        mov r2, #21
      words:
        ldrh r3, [r0], #2
        strh r3, [r1], #2
        subs r2, r2, #1
        bne words
        sub r1, fp, #0x2c
        mov r2, #6
      small:
        ldrb r3, [r0], #1
        strb r3, [r1], #1
        subs r2, r2, #1
        bne small
        mov r6, #1
        mov r7, #0
        b 0x1fede28
      stock:
        movw r2, #0xbadc
        b 0x1fee510
    """)
    hook6(0x1FEE50C, nnp, "hook_nn_pair", "movw r2,#0xbadc")

    valid = stub6("ra_color", f"""
        ldrb ip, [r4, #{ID_OFF}]
        cmp ip, #2
        ldrbeq ip, [r4, #0x5a]
        cmpeq ip, #10
        ldrbeq ip, [r4, #{FLOG_OFF}]
        cmpeq ip, #0
        ldrbeq ip, [r4, #0x59]
        cmpeq ip, #1
        bxne lr
        ldrb ip, [r4, #0x144]
        cmp ip, #7
        moveq ip, #1
        movne ip, #0
        cmp ip, #0
        bx lr
    """)

    desc = stub6("ra_descriptor", f"""
        push {{r4, lr}}
        mov r4, r0
        bl {valid:#x}
        pop {{r4, lr}}
        bne stock
        ldrb ip, [r0, #0x55]
        ldrb r2, [r0, #0x56]
        cmp ip, #2
        cmpls r2, #2
        bhi stock
        add ip, ip, ip, lsl #1
        add ip, ip, r2
        mov r3, #156
        {load_imm('r2', ra_data)}
        mla r0, ip, r3, r2
        mov r2, #155
      copy:
        ldrb r3, [r0, #1]!
        strb r3, [r1, #1]!
        subs r2, r2, #1
        bne copy
        bx lr
      stock:
        push {{r4, r5, fp, lr}}
        b 0x1ff3040
    """)
    hook6(0x1FF303C, desc, "hook_ra_descriptor", "push {r4,r5,fp,lr}")

    gate = stub6("ra_enable", f"""
        bl {valid:#x}
        moveq r0, #1
        ldrb r3, [r4, #0x144]
        b 0x1ff3144
    """)
    hook6(0x1FF3140, gate, "hook_ra_enable", "ldrb r3,[r4,#0x144]")

    for mode, va, flag, stores, next_pc in (
        ("lv", 0x1FE70D8, 0x21, "strb r3,[r5,#0x3dc]", 0x1FE70E4),
        ("still", 0x1FE73D0, 0x41, "mov r2,r3\nadd r3,r5,#0x1000\nstrb r2,[r3,#0x52e]\nmov r3,r2", 0x1FE73E0),
    ):
        site = stub6("ra_" + mode, f"""
            ldrb r3, [r4, #{flag}]
            cmp r3, #0
            bne keep
            push {{ip, lr}}
            bl {valid:#x}
            pop {{ip, lr}}
            moveq r3, #1
          keep:
            {stores}
            b {next_pc:#x}
        """)
        hook6(va, site, "hook_ra_" + mode, "ldrb " + ("r3" if mode == "lv" else "r2") + f",[r4,#{flag}]")

    tail = stub6("ra_dr_lookup", """
        cmpeq ip, #2
        cmpeq r1, #10
        moveq r1, #0
        b 0x1fec610
    """)
    for name, va, owner in (("lv", 0x1FEC71C, "r4"), ("still", 0x1FF0234, "r5")):
        entry = stub6("ra_dr_" + name, f"""
            ldrb ip, [{owner}, #{FLOG_OFF}]
            cmp ip, #0
            ldrbeq ip, [{owner}, #{ID_OFF}]
            b {tail:#x}
        """)
        hook6(va, entry, "hook_ra_dr_" + name, "bl 0x1fec610", True)

    # 11. Live View 3D LUT + mode-aware same-base refresh hooks
    lv_full_lut_bit = stub6("lv_full_lut_bit", """
        ldrb   r3, [r4, #0x42]
        cmp    r3, #1
        moveq  r3, #0
        ldrbne r3, [r4, #0x14c]
        bx     lr
    """)
    hook6(0x01FE741C, lv_full_lut_bit, "hook_lv_full_lut_bit", "ldrb r3,[r4,#0x14c]", True)

    lv_incr_lut = stub6("lv_incr_lut", f"""
        push  {{r4, r5, lr}}
        mov   r5, r0
        mov   r4, r1
        bl    0x1fff24c
        {load_imm('r2', LAST_LV_SLOT_VA)}
        mov   ip, #0
        str   ip, [r2, #4]
        bl    {get_active_slot:#x}
        str   ip, [r2]
        ldrb  r3, [r4, #0x17]
        cmp   r3, #1
        popne {{r4, r5, pc}}
        add   r4, r5, #0x150
        add   r4, r4, #0x384
        mov   r1, r4
        mov   r0, r5
        bl    0x1ff1f28
        mov   r1, r4
        mov   r0, r5
        bl    0x1ff1c58
        ldr   r3, [r5, #0x74]
        orr   r3, r3, #0x400
        str   r3, [r5, #0x74]
        pop   {{r4, r5, pc}}
    """)
    hook6(0x021C826C, lv_incr_lut, "hook_lv_incr_lut", "bl 0x1fff24c", True)

    lv_filmsim_dedup = stub6("lv_filmsim_dedup", f"""
        bne   0x21d35e4
        cmp   r2, #11
        bxne  lr
        push  {{lr}}
        bl    {get_active_slot:#x}
        pop   {{lr}}
        {load_imm('r3', LAST_LV_SLOT_VA)}
        ldr   r3, [r3]
        cmp   ip, r3
        bxeq  lr
        b     0x21d35e4
    """)
    hook6(0x021D35E0, lv_filmsim_dedup, "hook_lv_filmsim_dedup", "bxeq lr", False)

    lv_dirty_check = stub6("lv_dirty_check", f"""
        tst   r3, #4
        bne   0x21da5e0
        movw  r3, #0x559c
        movt  r3, #0x31a
        ldrb  r3, [r3, #0x88]
        cmp   r3, #11
        bxne  lr
        push  {{lr}}
        bl    {get_active_slot:#x}
        pop   {{lr}}
        {load_imm('r3', LAST_LV_SLOT_VA)}
        ldr   r3, [r3]
        cmp   ip, r3
        bxeq  lr
        b     0x21da5e0
    """)
    hook6(0x021DA5D8, lv_dirty_check, "hook_lv_dirty_check", "tst r3,#4", False)

    # 12. Menu legality, getter wrapper, mode-specific & RAW Conv (0x067d) hooks
    legality_core = stub6("legality_core", f"""
        push   {{r4, r5, r6, r7, r8, sb, sl, fp, lr}}
        movw   r2, #0x042d
        cmp    r0, r2
        movwne r2, #0x0430
        cmpne  r0, r2
        moveq  r3, #25
        moveq  ip, #12
        beq    lc_do
        movw   r2, #0x067d
        cmp    r0, r2
        bne    lc_cont
        mov    r3, #18
        mov    ip, #5
      lc_do:
        push   {{r3, ip}}
        bl     {call_maybe_load_sd:#x}
        pop    {{r3, ip}}
        {load_imm('r2', CUSTOM_LUT_COUNT_VA)}
        ldr    r2, [r2]
        cmp    r2, #10
        movhi  r2, #10
        add    r2, r2, #1
        sub    r3, r1, r3
        cmp    r3, r2
        movls  r1, ip
      lc_cont:
        b      {sd.SET_SET_INNER_VA + 4:#x}
    """)
    hook6(sd.SET_SET_INNER_VA, legality_core, "hook_legality_core", "push {r4-r8,sb,sl,fp,lr}")

    getter_hook = stub6("getter_hook", f"""
        push   {{r4, fp, lr}}
        add    fp, sp, #8
        mov    r4, r0
        movw   r3, #0x042d
        cmp    r0, r3
        movwne r3, #0x0430
        cmpne  r0, r3
        movwne r3, #0x067d
        cmpne  r0, r3
        bleq   {call_maybe_load_sd:#x}
        bl     {sd.SET_GET_INNER_VA:#x}
        {load_imm('r1', r7.CTRL_BASE_VA)}
        movw   r3, #0x042d
        cmp    r4, r3
        beq    gh_cmn
        movw   r3, #0x0430
        cmp    r4, r3
        addeq  r1, r1, #4
        beq    gh_cmn
        movw   r3, #0x067d
        cmp    r4, r3
        bne    gh_ret
        add    r1, r1, #8
        mov    r2, #5
        mov    r3, #17
        b      gh_sub
      gh_cmn:
        mov    r2, #12
        mov    r3, #24
      gh_sub:
        bl     {subst_slot:#x}
      gh_ret:
        mov    r1, #0
        pop    {{r4, fp, pc}}
    """)
    hook6(sd.SET_GET_WRAP_VA, getter_hook, "hook_getter_wrap", "push {fp, lr}")

    get_42d_inact = stub6("get_42d_inact", f"""
        {load_imm('r1', ACTIVE_STILL_SLOT_VA)}
        mov  r2, #12
        mov  r3, #24
        bl   {subst_slot:#x}
        str  r0, [fp, #-0x28]
        b    {sd.GET_INNER_EXIT_VA:#x}
    """)
    hook6(r7.GET_42D_INACT_VA, get_42d_inact, "hook_get_42d_inact", "str r0, [fp, #-0x28]")

    get_430_inact = stub6("get_430_inact", f"""
        {load_imm('r1', ACTIVE_MOVIE_SLOT_VA)}
        b    {get_42d_inact + 8:#x}
    """)
    hook6(r7.GET_430_INACT_VA, get_430_inact, "hook_get_430_inact", "str r0, [fp, #-0x28]")

    get_act_ret = stub6("get_act_ret", f"""
        movw   r3, #0x042d
        cmp    r4, r3
        beq    {get_42d_inact:#x}
        movw   r3, #0x0430
        cmp    r4, r3
        beq    {get_430_inact:#x}
        str    r0, [fp, #-0x28]
        b      {sd.GET_INNER_EXIT_VA:#x}
    """)
    hook6(r7.GET_ACT_RET_VA, get_act_ret, "hook_get_act_ret", "str r0, [fp, #-0x28]")

    hook6(r7.GET_42F_STILL_RET_VA, get_42d_inact, "hook_get_42f_ret", "str r0, [fp, #-0x28]")

    get_67d_pns = stub6("get_67d_pns", f"""
        cmp   r3, #6
        bne   0x01fca040
        {load_imm('r1', ACTIVE_RAW_SLOT_VA)}
        ldr   r3, [r1]
        ldr   r2, [r1, #4]
        cmp   r2, #10
        movhi r2, #10
        add   r2, r2, #1
        sub   ip, r3, #1
        cmp   ip, r2
        addls r3, r3, #17
        movhi r3, #5
        str   r3, [fp, #-0x28]
        b     {sd.GET_INNER_EXIT_VA:#x}
    """)
    hook6(r7.GET_67D_PNS_VA, get_67d_pns, "hook_get_67d_pns", "cmp r3, #6")

    ui_get_42d = stub6("ui_get_42d_stub", f"""
        {load_imm('r1', ACTIVE_STILL_SLOT_VA)}
        mov  r2, #12
        mov  r3, #24
        bl   {subst_slot:#x}
        b    {sd.UI_GET_42D_EXIT_VA:#x}
    """)
    syms["ui_get_42d_stub"] = ui_get_42d
    hook6(sd.UI_GET_42D_RET_VA, ui_get_42d, "hook_ui_get_42d", f"b {sd.UI_GET_42D_EXIT_VA:#x}")

    ui_get_generic = stub6("ui_get_generic", f"""
        movw r3, #0x0430
        cmp  r4, r3
        beq  ug_430
        movw r3, #0x067d
        cmp  r4, r3
        bne  {sd.UI_GET_42D_EXIT_VA:#x}
        {load_imm('r1', ACTIVE_RAW_SLOT_VA)}
        mov  r2, #5
        mov  r3, #17
        b    ug_sub
      ug_430:
        {load_imm('r1', ACTIVE_MOVIE_SLOT_VA)}
        mov  r2, #12
        mov  r3, #24
      ug_sub:
        bl   {subst_slot:#x}
        b    {sd.UI_GET_42D_EXIT_VA:#x}
    """)
    hook6(r7.UI_GET_GENERIC_VA, ui_get_generic, "hook_ui_get_generic", f"b {sd.UI_GET_42D_EXIT_VA:#x}")

    raw_dev_set = stub6("raw_dev_set", f"""
        push  {{r2, r3}}
        {load_imm('r3', ACTIVE_RAW_SLOT_VA)}
        mov   ip, #1
        str   ip, [r3, #24]
        ldr   r2, [r3, #4]
        cmp   r2, #10
        movhi r2, #10
        add   r2, r2, #2
        sub   ip, r5, #18
        cmp   ip, r2
        addlo ip, ip, #1
        movhs ip, #0
        str   ip, [r3]
        pop   {{r2, r3}}
        blo   {r7.RAW_DEV_SET_PNS_VA:#x}
        cmp   r5, #0xd
        b     {r7.RAW_DEV_SET_67D_VA + 4:#x}
    """)
    hook6(r7.RAW_DEV_SET_67D_VA, raw_dev_set, "hook_raw_dev_set", "cmp r5, #0xd")

    raw_dev_enter = stub6("raw_dev_enter", f"""
        mov  ip, #0
        {load_imm('r0', ACTIVE_RAW_SLOT_VA)}
        str  ip, [r0]
        mov  ip, #1
        str  ip, [r0, #24]
        mov  r0, #0x9e
        bx   lr
    """)
    for i, site_va in enumerate(r7.RAW_DEV_ENTER_SITES):
        hook6(site_va, raw_dev_enter, f"hook_raw_dev_enter_{i}", "mov r0, #0x9e", True)

    # 13. EXIF FilmMode (0x1401) getter hook: 0x02167ff8 `mov r0, #0x500` -> 12-byte IMG6 veneer
    #     (last 12 bytes of IMG6_b cave) -> SLOT_A stub.  Must run after all other stub6_b allocations.
    exif_veneer = stub6_b("exif_film_veneer", f"""
        movw ip, #{exif_film_va & 0xFFFF}
        movt ip, #{exif_film_va >> 16}
        bx   ip
    """)
    syms["exif_film_hook"] = exif_film_va
    syms["exif_film_veneer"] = exif_veneer
    hook6(0x02167FF8, exif_veneer, "hook_exif_filmmode", "mov r0, #0x500")

    # Safety assertions: preserve IMG5 stock 0x012ac220..0x012ac248 & M1B XPan 0x013d9e60..0x013d9efb
    assert img5[0x012A_C220 - B5 : 0x012A_C248 - B5] == orig_img5[0x012A_C220 - B5 : 0x012A_C248 - B5]
    assert img5[0x013D_9E60 - B5 : 0x013D_9EFB - B5] == patched[5][0x013D_9E60 - B5 : 0x013D_9EFB - B5]

    patched[5], patched[6] = bytes(img5), bytes(img6)
    free_bytes = [end - start for start, end, _ in gaps]
    print(f"Code space remaining (IMG6_a, IMG6_b, IMG5_zero, IMG5_dead6, IMG5_dead7): {free_bytes}")
    layout = {
        "data": parts,
        "code": objects,
        "free_code_bytes": free_bytes,
        "donor_base": hex(donor_base),
        "donor_curve_records": 705,
        "unique_donor_curve_bodies": len(pool),
        "sd_loader": sd_info,
    }
    return syms, layout
