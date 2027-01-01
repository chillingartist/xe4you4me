"""Unicorn ARM32 verification suite for X-E4 v2.01 HYB2 r9 (Tests 1..18 + banners & multi-line strings)."""
from __future__ import annotations

import struct
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_FP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_SP,
)

import custom_lut
import r7_layout as r7
import sd_cube_loader as scl
from isp_overlay import (
    ACTIVE_MOVIE_SLOT_VA,
    ACTIVE_RAW_SLOT_VA,
    ACTIVE_STILL_SLOT_VA,
    B1,
    B5,
    B6,
    B7,
    CUSTOM_LUT_COUNT_VA,
    HYB2_STUB_BASE,
    LAST_LV_SLOT_VA,
    SD_LOAD_STATE_VA,
    SD_LUT_POOL_VA,
    SEL_CUR_LIB_VA,
    SEL_REC_BASE_VA,
    SEL_SHADOW_MAGIC,
    SEL_SHADOW_OFF,
    SLOT_A_BASE,
    asm,
    hyb2,
    lut_tools,
    sd,
)


def _read_u16_str(uc: Uc, ptr: int) -> str:
    raw = bytes(uc.mem_read(ptr, 64)).split(b"\x00\x00", 1)[0]
    if len(raw) % 2:
        raw += b"\x00"
    return raw.decode("utf-16le")


def _make_cube(n: int, fn, domain_min=None, domain_max=None, irange=None, title=None, bom=False, crlf=False, description=None, desc_key="DESCRIPTION") -> bytes:
    lines = []
    if title:
        lines.append(f'TITLE "{title}"')
    if description:
        lines.append(f'{desc_key} "{description}"')
    lines.append("# r7 test cube")
    lines.append(f"LUT_3D_SIZE {n}")
    if domain_min is not None:
        lines.append("DOMAIN_MIN " + " ".join(f"{x:.6f}" for x in domain_min))
    if domain_max is not None:
        lines.append("DOMAIN_MAX " + " ".join(f"{x:.6f}" for x in domain_max))
    if irange is not None:
        lines.append(f"LUT_3D_INPUT_RANGE {irange[0]:.6f} {irange[1]:.6f}")
    for bi in range(n):
        for gi in range(n):
            for ri in range(n):
                r, g, b = fn(ri / (n - 1), gi / (n - 1), bi / (n - 1))
                lines.append(f"{r:.6g} {g:.6g} {b:.6g}")
    sep = "\r\n" if crlf else "\n"
    data = (sep.join(lines) + sep).encode("utf-8")
    return (b"\xef\xbb\xbf" + data) if bom else data


def verify_all_unicorn(
    stub: bytes,
    payload: bytes,
    meta_len: int,
    slot_a: bytes,
    origs: dict[int, bytes],
    expected_patched: dict[int, bytes],
    syms: dict[str, int],
    meta: dict,
) -> None:
    # Test 1: Identity == IMG5 0x016a0f10; NN & RA distinct
    ident = lut_tools.make_identity_lut16()
    assert ident == origs[5][sd.STOCK_LUT0_VA - B5 : sd.STOCK_LUT0_VA - B5 + lut_tools.LUT16_BYTES]
    lut_nn = slot_a[0x0000:0x8000]
    lut_ra = slot_a[0x8000:0x10000]
    assert lut_nn != ident and lut_ra != ident and lut_nn != lut_ra
    print("  [PASS] Test 1: identity == IMG5 0x016a0f10; NN & RA distinct valid 4096-entry 12-bit LUTs")

    # Map RAM regions in Unicorn
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(0x0000_0000, 0x0010_0000)  # loader + stub + meta + 0x40000 staging
    uc.mem_map(0x00E2_0000, 0x0006_0000)  # Slot 3 (0x00e20400..0x00e444e0) + .bss low
    uc.mem_write(r7.B3, origs[3])
    uc.mem_map(0x00E8_0000, 0x000A_0000)  # Slot 3 .bss top + CTRL + SLOT_A + SD_LUT_POOL + SD_SCRATCH
    uc.mem_map(0x01A6_D000, 0x0000_1000)  # LANG_ID_VA (0x01a6d634)
    uc.mem_write(r7.LANG_ID_VA, bytes([r7.LANG_ID_ZH_CN]))
    uc.mem_map(0x01A7_0000, 0x0000_1000)  # MODE_FLAG_VA
    uc.mem_map(0x01AE_E000, 0x0000_1000)  # PLAYBACK_STATE_VA (0x01aeea58)
    uc.mem_map(0x01A4_E000, 0x0000_3000)  # C1..C7 library record blocks (0x01A4E368 + slot*0x400)
    uc.mem_map(0x01A4_6000, 0x0000_8000)  # base image-setting block 0x01A4678C..0x01A4E000 (Test 17c)
    uc.mem_map(0x01AF_3000, 0x0000_1000)  # custom-setting manager (cur lib at 0x01AF3DA1)
    uc.mem_map(0x01AF_4000, 0x0001_2000)  # settings flash-image shadow 0x01AF9C00..0x01B06000 (Test 17c)
    uc.mem_map(0x019C_7000, 0x0000_1000)  # last-sealed header copy 0x019C7E6C (Test 17c)
    uc.mem_write(r7.PLAYBACK_STATE_VA, struct.pack("<H", 0x02DF))  # Still mode
    uc.mem_map(0x01B1_0000, 0x0000_5000)  # RAW_DEV_STATE_VA (0x01b1394c)
    uc.mem_map(B1, (len(origs[1]) + 4095) & ~4095); uc.mem_write(B1, origs[1])
    uc.mem_map(B5, (len(origs[5]) + 4095) & ~4095); uc.mem_write(B5, origs[5])
    uc.mem_map(B6, (len(origs[6]) + 4095) & ~4095); uc.mem_write(B6, origs[6])
    uc.mem_map(B7, (len(origs[7]) + 4095) & ~4095); uc.mem_write(B7, origs[7])
    uc.mem_map(0x0800_0000, 0x0002_0000)  # stack / sentinel / scratch
    RET = 0x0800_0000
    SP = 0x0801_F000
    OUT_PTR = 0x0800_1000
    ISP_CTX = 0x0800_3000

    # Test 2: hyb2_stage + hyb2_verify_patch zeros FULL 32 B control block & patches IMG1/5/6/7 byte-exact
    uc.mem_write(r7.CTRL_BASE_VA, b"\xEF\xBE\xAD\xDE" * 8)
    uc.mem_write(HYB2_STUB_BASE, stub)
    uc.mem_write(0x0004_0000, payload)
    uc.reg_write(UC_ARM_REG_SP, 0x0001_F000)
    uc.reg_write(UC_ARM_REG_LR, 0x0000_0158)
    uc.emu_start(HYB2_STUB_BASE, 0x0000_115C, count=16_000_000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x0000_115C
    assert bytes(uc.mem_read(hyb2.HYB2_META_BASE, meta_len)) == payload[:meta_len]
    assert bytes(uc.mem_read(SLOT_A_BASE, len(slot_a))) == slot_a
    uc.mem_write(0x0004_0000, b"\xAA" * len(payload))
    OS_ENTRY = 0x0005_78C0
    uc.reg_write(UC_ARM_REG_R0, 0x0129_BBE0)
    uc.reg_write(UC_ARM_REG_R1, 0x0001_006C)
    uc.reg_write(UC_ARM_REG_R3, OS_ENTRY)
    uc.emu_start(HYB2_STUB_BASE + 0x400, OS_ENTRY, count=10_000_000)
    assert uc.reg_read(UC_ARM_REG_PC) == OS_ENTRY
    assert struct.unpack("<I", uc.mem_read(hyb2.HYB2_READY_FLAG, 4))[0] == 1
    assert bytes(uc.mem_read(r7.CTRL_BASE_VA, r7.CTRL_SIZE)) == bytes(r7.CTRL_SIZE)
    for slot, base in [(1, B1), (3, r7.B3), (5, B5), (6, B6), (7, B7)]:
        assert bytes(uc.mem_read(base, len(expected_patched[slot]))) == expected_patched[slot], f"RAM mismatch slot {slot}"
    # Mark SD_LOAD_STATE=2 for Tests 3..17 (Test 18 resets & exercises live loader)
    uc.mem_write(SD_LOAD_STATE_VA, struct.pack("<I", 2))
    print("  [PASS] Test 2: hyb2_stage + hyb2_verify_patch zeroed full 36 B control block (incl. IN_RAW_DEV_VA) & patched IMG1/3/5/6/7 byte-exact")

    # Test 3: Dynamic hwlut_get_count() & hwlut_get_ptr() for count=0, count=5, count=99 (clamped to 10)
    for raw_cnt, exp_cnt in ((0, 4), (5, 9), (99, 14)):
        uc.mem_write(CUSTOM_LUT_COUNT_VA, struct.pack("<I", raw_cnt))
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.HWLUT_GET_COUNT_VA, RET, count=1000)
        assert uc.reg_read(UC_ARM_REG_R0) == exp_cnt, (raw_cnt, uc.reg_read(UC_ARM_REG_R0), exp_cnt)
        for lut_id in range(exp_cnt):
            want = (
                sd.STOCK_LUT0_VA + lut_id * 0x8000 if lut_id < 2
                else SLOT_A_BASE + (lut_id - 2) * 0x8000 if lut_id < 4
                else SD_LUT_POOL_VA + (lut_id - 4) * 0x8000
            )
            uc.mem_write(OUT_PTR, bytes(4))
            uc.reg_write(UC_ARM_REG_R0, OUT_PTR); uc.reg_write(UC_ARM_REG_R1, lut_id)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(sd.HWLUT_GET_PTR_VA, RET, count=1000)
            assert uc.reg_read(UC_ARM_REG_R0) == 1
            assert struct.unpack("<I", uc.mem_read(OUT_PTR, 4))[0] == want
        uc.reg_write(UC_ARM_REG_R0, OUT_PTR); uc.reg_write(UC_ARM_REG_R1, exp_cnt)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.HWLUT_GET_PTR_VA, RET, count=1000)
        assert uc.reg_read(UC_ARM_REG_R0) == 0
    print("  [PASS] Test 3: hwlut_get_count/ptr dynamic for count=0(4), 5(9), 99->10(14); out-of-range returns 0")

    def _set_isp_ctx(cls_val: int, id_val: int, c59: int = 1, flog: int = 0, c144: int = 0):
        uc.mem_write(ISP_CTX, bytes(0x200))
        uc.mem_write(ISP_CTX + 0x59, bytes([c59]))
        uc.mem_write(ISP_CTX + 0x5A, bytes([cls_val]))
        uc.mem_write(ISP_CTX + 0x71, bytes([id_val]))
        uc.mem_write(ISP_CTX + 0x136, bytes([flog]))
        uc.mem_write(ISP_CTX + 0x144, bytes([c144]))

    def _run_route(r0_mono: int, r5_in: int) -> tuple[int, int]:
        uc.reg_write(UC_ARM_REG_R0, r0_mono); uc.reg_write(UC_ARM_REG_R4, ISP_CTX)
        uc.reg_write(UC_ARM_REG_R5, r5_in); uc.reg_write(UC_ARM_REG_R6, 99)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.ISP_LUT_SITE_VA, sd.ISP_LUT_SITE_VA + 4, count=1000)
        return uc.reg_read(UC_ARM_REG_R5), uc.reg_read(UC_ARM_REG_R6)

    # Test 4: Live ISP routing for NN/RA (1..2) and SD L1..L10 (3..12), bypass 0xFF
    uc.mem_write(CUSTOM_LUT_COUNT_VA, struct.pack("<I", 10))
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 0))
    for id_val in range(1, 13):
        cls_val = 10 if id_val <= 2 else 6
        want = id_val + 1
        _set_isp_ctx(cls_val, id_val, c59=1, flog=0)
        assert _run_route(0, 0) == (want, want)
        assert _run_route(1, 0) == (0, 0)
        for flog in (1, 2):
            _set_isp_ctx(cls_val, id_val, c59=1, flog=flog)
            assert _run_route(0, 1) == (1, 1)
        _set_isp_ctx(cls_val, id_val, c59=0, flog=0)
        exp = 0 if id_val <= 2 else 1
        assert _run_route(0, 1) == (exp, exp)
    # Stock isolation
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 7))
    for cls_val in (0, 4, 5, 6, 10, 11):
        _set_isp_ctx(cls_val, 0, c59=1, flog=0)
        assert _run_route(0, 1) == (1, 1)
    # Over-count SD slot (id=13) rejected back to stock
    _set_isp_ctx(6, 13, c59=1, flog=0)
    assert _run_route(0, 1) == (1, 1)
    print("  [PASS] Test 4: live ISP route 0x01ff2020 maps slots 1..12 -> LUT 2..13; 0xFF bypass/stock/F-Log/Mono safe")

    # Test 5: Still setting-change event 0x31 (0x42d/0x42f) keys 25..36, legality 0x01fcbad8, getter 0x01d98dcc
    uc.mem_write(sd.SET_GET_INNER_VA, asm("movw r3, #0x2000; movt r3, #0x0800; ldr r0, [r3]; bx lr", sd.SET_GET_INNER_VA))
    for sid in (0x042D, 0x042F):
        for test_key in (*range(25, 37), 12, 5, 0):
            uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, sid); uc.reg_write(UC_ARM_REG_R2, test_key)
            uc.reg_write(UC_ARM_REG_R3, 0x55AA_1234)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=1000)
            assert uc.reg_read(UC_ARM_REG_R3) == 0x55AA_1234
            r2_out = uc.reg_read(UC_ARM_REG_R2)
            active = struct.unpack("<I", uc.mem_read(ACTIVE_STILL_SLOT_VA, 4))[0]
            if 25 <= test_key <= 36:
                assert r2_out == 12 and active == test_key - 24
            else:
                assert r2_out == test_key and active == 0
            if sid == 0x042D:
                uc.mem_write(0x0800_2000, struct.pack("<I", r2_out))
                uc.reg_write(UC_ARM_REG_R0, 0x042D)
                uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
                uc.emu_start(sd.SET_GET_WRAP_VA, RET, count=1000)
                assert uc.reg_read(UC_ARM_REG_R0) == test_key and uc.reg_read(UC_ARM_REG_R1) == 0
    # Out-of-range key 27 when CUSTOM_LUT_COUNT=0 clears slot to 0
    uc.mem_write(CUSTOM_LUT_COUNT_VA, struct.pack("<I", 0))
    uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, 0x042D); uc.reg_write(UC_ARM_REG_R2, 27)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=1000)
    assert struct.unpack("<I", uc.mem_read(ACTIVE_STILL_SLOT_VA, 4))[0] == 0 and uc.reg_read(UC_ARM_REG_R2) == 27
    uc.mem_write(CUSTOM_LUT_COUNT_VA, struct.pack("<I", 10))
    # Legality scanner must leave ACTIVE_STILL_SLOT_VA untouched
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 4))
    for scan_key in (*range(25, 37), 0x18, 12, 5, 0):
        uc.reg_write(UC_ARM_REG_R0, 0x042D); uc.reg_write(UC_ARM_REG_R1, scan_key)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.SET_SET_INNER_VA, sd.SET_SET_INNER_VA + 4, count=1000)
        assert uc.reg_read(UC_ARM_REG_R1) == (12 if 25 <= scan_key <= 36 else scan_key)
        assert struct.unpack("<I", uc.mem_read(ACTIVE_STILL_SLOT_VA, 4))[0] == 4
    print("  [PASS] Test 5: Still 0x42d/0x42f keys 25..36 roundtrip, r3 preserved, count=0 clamp & pure legality")

    # Test 6: Native multi-line string engine (0x03da5f7c/61a4/6210/6240/62c4/6338), XPan hook,
    #         r8 INFO sample-photo hook (0x03ac_5d6c), and all 3 Direct Menu 350x68 banner renderers (cl0/cl3/cl5)
    # 6a. Mock stock language table @ 0x0800_5000 + IMG7 string-width cache @ 0x0389_21a0 for 0x0C05 fallthrough
    uc.mem_map(0x0389_2000, 0x0000_1000)
    STOCK_TBL = 0x0800_5000
    STOCK_L0 = 0x0800_F000
    STOCK_L0_STR = 0x0800_F100
    uc.mem_write(STOCK_L0_STR, "STOCK0\0".encode("utf-16le"))
    uc.mem_write(STOCK_L0, struct.pack("<Ihhhh", STOCK_L0_STR, 100, 100, 1, 0))
    uc.mem_write(STOCK_TBL + 0x0C05 * 8, struct.pack("<hBBI", 400, 2, 0, STOCK_L0))
    uc.mem_write(0x0407_8520, struct.pack("<I", STOCK_TBL))

    def _call_img7(fn_va: int, *args: int) -> int:
        for reg, val in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            uc.reg_write(reg, val)
        uc.reg_write(UC_ARM_REG_SP, SP)
        uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(fn_va, RET, count=1000)
        return uc.reg_read(UC_ARM_REG_R0)

    W_OUT, H_OUT = 0x0800_2000, 0x0800_2004
    # XPan 0x0400..0x0402
    for rid, want in [(0x0400, "\uf056  4:3"), (0x0401, "\uf056  5:4"), (0x0402, "\uf056  65:24")]:
        assert _call_img7(sd.LANG_VALID_FN_VA, rid) == 1
        assert _call_img7(r7.GET_LINE_COUNT_VA, rid) == 1
        assert _call_img7(r7.GET_MAX_WIDTH_VA, rid) == 340
        assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, rid, 0)) == want
        assert _call_img7(0x03DA_62C4, rid, 0, 1) == 0
        uc.mem_write(W_OUT, b"\x00\x00"); uc.mem_write(H_OUT, b"\x00\x00")
        _call_img7(0x03DA_6338, rid, 0, W_OUT, H_OUT)
        assert struct.unpack("<H", uc.mem_read(W_OUT, 2))[0] == 100
        assert struct.unpack("<H", uc.mem_read(H_OUT, 2))[0] == 100
    # Film Sim names (0x0cd4..0x0cdf) & descs (0x0ce0..0x0ceb) under ZH-CN (lang_id=5)
    uc.mem_write(r7.LANG_ID_VA, bytes([r7.LANG_ID_ZH_CN]))
    for idx, (nm, d0) in enumerate(r7.DEFAULT_SIM_SPECS):
        n_rid = r7.STR_NAME_BASE_RID + idx
        d_rid = r7.STR_DESC_BASE_RID + idx
        assert _call_img7(sd.LANG_VALID_FN_VA, n_rid) == 1
        assert _call_img7(r7.GET_LINE_COUNT_VA, n_rid) == 1
        assert _call_img7(r7.GET_MAX_WIDTH_VA, n_rid) == 340
        assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, n_rid, 0)) == nm
        exp_lines = [d0, r7.EXTRA_DESC_LINE1[idx]] if idx in r7.EXTRA_DESC_LINE1 else [d0]
        assert _call_img7(sd.LANG_VALID_FN_VA, d_rid) == 1
        assert _call_img7(r7.GET_LINE_COUNT_VA, d_rid) == len(exp_lines)
        assert _call_img7(r7.GET_MAX_WIDTH_VA, d_rid) == 400
        for li, want in enumerate(exp_lines):
            assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, d_rid, li)) == want
            assert _call_img7(0x03DA_62C4, d_rid, li, 1) == 0
            uc.mem_write(W_OUT, b"\x00\x00"); uc.mem_write(H_OUT, b"\x00\x00")
            _call_img7(0x03DA_6338, d_rid, li, W_OUT, H_OUT)
            assert struct.unpack("<H", uc.mem_read(W_OUT, 2))[0] == 100
            assert struct.unpack("<H", uc.mem_read(H_OUT, 2))[0] == 100
    # Verify EN (lang_id=1) & JA/other fallback (lang_id=0) serve official X-M5 3-line ASCII EN NN/RA descs
    for lid in (1, 0):
        uc.mem_write(r7.LANG_ID_VA, bytes([lid]))
        for idx, (nm, d0) in enumerate(r7.DEFAULT_SIM_SPECS):
            n_rid = r7.STR_NAME_BASE_RID + idx
            d_rid = r7.STR_DESC_BASE_RID + idx
            r_rid = r7.STR_RAW_NAME_BASE_RID + idx
            assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, n_rid, 0)) == nm
            assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, r_rid, 0)) == nm
            exp_lines = list(r7.EN_DESC_LINES[idx]) if idx in r7.EN_DESC_LINES else [d0]
            assert _call_img7(r7.GET_LINE_COUNT_VA, d_rid) == len(exp_lines), (lid, idx)
            assert _call_img7(r7.GET_MAX_WIDTH_VA, d_rid) == 400
            for li, want in enumerate(exp_lines):
                assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, d_rid, li)) == want, (lid, idx, li)
                assert _call_img7(0x03DA_62C4, d_rid, li, 1) == 0
        for rid, want in [(0x0400, "\uf056  4:3"), (0x0401, "\uf056  5:4"), (0x0402, "\uf056  65:24")]:
            assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, rid, 0)) == want
    uc.mem_write(r7.LANG_ID_VA, bytes([r7.LANG_ID_ZH_CN]))
    # Verify stock ID 0x0C05 falls through untouched
    assert _call_img7(r7.GET_LINE_COUNT_VA, 0x0C05) == 2
    assert _call_img7(r7.GET_MAX_WIDTH_VA, 0x0C05) == 400
    assert _read_u16_str(uc, _call_img7(sd.LANG_FUNC_VA, 0x0C05, 0)) == "STOCK0"
    assert _call_img7(0x03DA_62C4, 0x0C05, 0, 1) == 1
    assert _call_img7(sd.LANG_FUNC_VA, 0x2000, 0) == 0
    # RAW Conversion right-aligned names (0x0109..0x0114: flag=2, max_w=440, sharing dynamic UTF-16LE name buffers)
    for idx, (want, _) in enumerate(r7.DEFAULT_SIM_SPECS):
        r_rid = r7.STR_RAW_NAME_BASE_RID + idx
        assert _call_img7(sd.LANG_VALID_FN_VA, r_rid) == 1
        assert _call_img7(r7.GET_LINE_COUNT_VA, r_rid) == 1
        assert _call_img7(r7.GET_MAX_WIDTH_VA, r_rid) == 440
        assert _read_u16_str(uc, _call_img7(sd.LANG_RESOLVE_FN_VA, r_rid, 0)) == want
        assert _call_img7(0x03DA_62C4, r_rid, 0, 1) == 2
        uc.mem_write(W_OUT, b"\x00\x00"); uc.mem_write(H_OUT, b"\x00\x00")
        _call_img7(0x03DA_6338, r_rid, 0, W_OUT, H_OUT)
        assert struct.unpack("<H", uc.mem_read(W_OUT, 2))[0] == 100
        assert struct.unpack("<H", uc.mem_read(H_OUT, 2))[0] == 100
    # Boundary miss check: 0x0108 and 0x0115 must fall through to stock language table
    for miss_rid, miss_txt, miss_str_va, miss_line_va in (
        (0x0108, "STOCK_108", 0x0800_F200, 0x0800_F240),
        (0x0115, "STOCK_115", 0x0800_F300, 0x0800_F340),
    ):
        uc.mem_write(miss_str_va, (miss_txt + "\0").encode("utf-16le"))
        uc.mem_write(miss_line_va, struct.pack("<Ihhhh", miss_str_va, 100, 100, 0, 0))
        uc.mem_write(STOCK_TBL + miss_rid * 8, struct.pack("<hBBI", 200, 1, 0, miss_line_va))
        assert _call_img7(r7.GET_MAX_WIDTH_VA, miss_rid) == 200
        assert _call_img7(r7.GET_LINE_COUNT_VA, miss_rid) == 1
        assert _read_u16_str(uc, _call_img7(sd.LANG_FUNC_VA, miss_rid, 0)) == miss_txt
    # Verify relocated DESC_RAW_FSIM custom rows (18..29) use 36x36 GVFF film icons (row[1]) and right-aligned names (row[3])
    _, raw_rows_va = meta["new_ptrs"][r7.DESC_RAW_FSIM]
    for sim_i in range(r7.MAX_TOTAL_CUSTOM):
        r_va = raw_rows_va + (18 + sim_i) * 48
        r1 = struct.unpack("<I", uc.mem_read(r_va + 1 * 4, 4))[0]
        r3 = struct.unpack("<I", uc.mem_read(r_va + 3 * 4, 4))[0]
        assert r1 == r7.FILM_SIM_GVFF_BASE + r7.MAX_TOTAL_CUSTOM + sim_i, (sim_i, hex(r1))
        assert r3 == r7.STR_RAW_NAME_BASE_RID + sim_i, (sim_i, hex(r3))
    # Relocated XPan aspect-ratio hook (0x03aa_b250 -> 0x03dd_8f78)
    for r2_v, exp_pc, exp_r7, exp_r6 in (
        (0, 0x03AA_B260, 0x15A0, 0x1038),
        (5, 0x03AA_B260, 0x1450, 0x1040),
        (4, 0x03AA_B260, 0x1860, 0x0900),
        (9, 0x03AA_B29C, 0, 0),
    ):
        uc.reg_write(UC_ARM_REG_R2, r2_v); uc.reg_write(UC_ARM_REG_R6, 0); uc.reg_write(UC_ARM_REG_R7, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(r7.XPAN_HOOK_CAVE_VA, exp_pc, count=100)
        assert uc.reg_read(UC_ARM_REG_PC) == exp_pc
        assert (uc.reg_read(UC_ARM_REG_R7), uc.reg_read(UC_ARM_REG_R6)) == (exp_r7, exp_r6)
    # r8 INFO sample-photo hook (0x03ac_5d6c -> IMG6_b)
    for r6_v, r7_v, exp_pc in [
        (25, 0, 0x03AC_61C8),
        (26, 0, 0x03AC_6160),
        *[(k, 0, 0x03AC_61EC) for k in range(27, 37)],
        (24, 0, 0x03AC_5EC8),
        (37, 0, 0x03AC_5EC8),
        (25, 1, 0x03AC_5EC8),
    ]:
        uc.reg_write(UC_ARM_REG_R6, r6_v); uc.reg_write(UC_ARM_REG_R7, r7_v)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(syms["direct_banner_hook"], exp_pc, count=100)
        assert uc.reg_read(UC_ARM_REG_PC) == exp_pc, (r6_v, r7_v, hex(uc.reg_read(UC_ARM_REG_PC)), hex(exp_pc))

    # 6b. Test ALL 3 Direct Menu 350x68 colored film-box banner renderers (cl0, cl3, cl5)
    #     (0x01AF_4000 is already mapped above for Test 17c)
    b_state = {"calls": [], "mock_key": 0}

    def _banner_hook(uc_i, addr, size, _ud):
        if addr == 0x03A5_5160:
            wp = uc_i.reg_read(UC_ARM_REG_R0)
            gid = struct.unpack("<I", uc_i.mem_read(wp + 4, 4))[0]
            wx = struct.unpack("<H", uc_i.mem_read(wp + 0x14, 2))[0]
            wy = struct.unpack("<H", uc_i.mem_read(wp + 0x16, 2))[0]
            b_state["calls"].append((wp, wx, wy, gid))
            uc_i.reg_write(UC_ARM_REG_PC, uc_i.reg_read(UC_ARM_REG_LR))
        elif addr == 0x03DD_7F80:
            assert uc_i.reg_read(UC_ARM_REG_R0) == 0x042D
            uc_i.reg_write(UC_ARM_REG_R0, b_state["mock_key"])
            uc_i.reg_write(UC_ARM_REG_PC, uc_i.reg_read(UC_ARM_REG_LR))

    bh = uc.hook_add(UC_HOOK_CODE, _banner_hook, begin=0x03A5_5160, end=0x03DD_7F84)
    try:
        FRAME_FP = SP - 0x40
        cl_tests = [
            ("cl0_banner", 0x03BD_F018, meta["banner_widgets"]["cl0"], -0x34, -0x98, -0x2C, UC_ARM_REG_R10, UC_ARM_REG_R8, 123, 45),
            ("cl3_banner", 0x03BD_8084, meta["banner_widgets"]["cl3"], -0x3C, -0x10C, None, UC_ARM_REG_R4, UC_ARM_REG_R5, 67, 89),
            ("cl5_banner", 0x03BE_9160, meta["banner_widgets"]["cl5"], -0x2C, -0xAC, None, UC_ARM_REG_R4, UC_ARM_REG_R10, 101, 202),
        ]
        for cname, exit_va, tbl_va, key_off, arg_off, night_off, rx, ry, xv, yv in cl_tests:
            entry = syms[cname]
            for mode_r2 in (0, 1):
                uc.mem_write(0x01AF_45A8 + 0xB8D, bytes([mode_r2]))
                for night in (0, 1):
                    for key, exp_bi in [
                        (25, 0 + night), (26, 2 + night), (27, 4 + night), (36, 4 + night),
                        (24, None), (37, None), (99, None),
                    ]:
                        b_state["calls"].clear()
                        b_state["mock_key"] = key
                        uc.mem_write(FRAME_FP + key_off, struct.pack("<2I", key, 0))
                        uc.mem_write(FRAME_FP + arg_off, struct.pack("<I", 0x5555))
                        if night_off is not None:
                            uc.mem_write(FRAME_FP + night_off, struct.pack("<2I", night, 0))
                        else:
                            uc.reg_write(UC_ARM_REG_R8, night)
                            uc.reg_write(UC_ARM_REG_R9, 0)
                        uc.reg_write(rx, xv); uc.reg_write(ry, yv)
                        uc.reg_write(UC_ARM_REG_FP, FRAME_FP)
                        uc.reg_write(UC_ARM_REG_SP, FRAME_FP - 0x180)
                        uc.reg_write(UC_ARM_REG_LR, RET)
                        uc.emu_start(entry, exit_va, count=500)
                        assert uc.reg_read(UC_ARM_REG_PC) == exit_va
                        assert (uc.reg_read(rx), uc.reg_read(ry)) == (xv, yv)
                        if exp_bi is None:
                            assert b_state["calls"] == [], (cname, mode_r2, night, key, b_state["calls"])
                        else:
                            exp_wp = tbl_va + exp_bi * r7.BANNER_WIDGET_SIZE
                            exp_gid = r7.BANNER_GVFF_BASE + exp_bi
                            assert b_state["calls"] == [(exp_wp, xv, yv, exp_gid)], (cname, mode_r2, night, key, b_state["calls"])
            # High-word != 0 guard (r2=0)
            b_state["calls"].clear()
            uc.mem_write(0x01AF_45A8 + 0xB8D, b"\x00")
            uc.mem_write(FRAME_FP + key_off, struct.pack("<2I", 25, 1))
            uc.reg_write(UC_ARM_REG_FP, FRAME_FP)
            uc.reg_write(UC_ARM_REG_SP, FRAME_FP - 0x180)
            uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(entry, exit_va, count=500)
            assert b_state["calls"] == []
    finally:
        uc.hook_del(bh)
    print("  [PASS] Test 6: Native multi-line strings (NN/RA 2-line X-M5 ZH + L1..L10 + stock 0xc05), XPan, INFO & cl0/cl3/cl5 350x68 banners")

    # Test 7: Translation tables for 0x042d (25..36), 0x0430 (25..36), and 0x067d (18..29)
    uc.mem_map(0x0170_0000, 0x0001_0000)
    for sid in (0x042D, 0x0430):
        for key in range(25, 37):
            for col, want_v in enumerate((0xD, 0x6, 0xB, 0x5), start=1):
                uc.mem_write(sd.SET_TRANS_ERR_FLAG_VA, b"\xAA")
                uc.reg_write(UC_ARM_REG_R0, sid); uc.reg_write(UC_ARM_REG_R1, key)
                uc.reg_write(UC_ARM_REG_R2, 0); uc.reg_write(UC_ARM_REG_R3, col)
                uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
                uc.emu_start(sd.SET_TRANS_FN_VA, RET, count=2000)
                assert uc.reg_read(UC_ARM_REG_R0) == want_v
                assert uc.mem_read(sd.SET_TRANS_ERR_FLAG_VA, 1)[0] == 0
    for key in range(18, 30):
        uc.mem_write(sd.SET_TRANS_ERR_FLAG_VA, b"\xAA")
        uc.reg_write(UC_ARM_REG_R0, 0x067D); uc.reg_write(UC_ARM_REG_R1, key)
        uc.reg_write(UC_ARM_REG_R2, 0); uc.reg_write(UC_ARM_REG_R3, 3)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.SET_TRANS_FN_VA, RET, count=2000)
        assert uc.reg_read(UC_ARM_REG_R0) == 6
        assert uc.mem_read(sd.SET_TRANS_ERR_FLAG_VA, 1)[0] == 0
    print("  [PASS] Test 7: 0x01142ae4 exact for 0x42d/0x430 (25..36) and 0x67d (18..29), [0x0170f7cc]==0")

    # Test 8: All 63 GVFF IDs (0xff000ec5..0xff000f03: 9 XPan + 48 Film Sim + 6 350x68 banners)
    expected_dims = (
        [(150, 42)] * 3 + [(80, 48)] * 3 + [(72, 36)] * 3
        + [(150, 42)] * 12 + [(36, 36)] * 12 + [(80, 48)] * 12 + [(36, 36)] * 12
        + [(350, 68)] * 6
    )
    assert len(expected_dims) == 63
    for gid, (ew, eh) in zip(range(0xFF00_0EC5, 0xFF00_0F04), expected_dims):
        uc.reg_write(UC_ARM_REG_R0, gid); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.GVFF_GET_PTR_VA, RET, count=1000)
        ptr = uc.reg_read(UC_ARM_REG_R0)
        in_img7 = B7 <= ptr < B7 + len(origs[7])
        in_slot_a = SLOT_A_BASE <= ptr < SLOT_A_BASE + len(slot_a)
        assert (in_img7 or in_slot_a), (hex(gid), hex(ptr))
        assert not (0x03DD_81F0 <= ptr < 0x03DD_9004), f"GVFF {hex(gid)} still inside SD cave!"
        assert bytes(uc.mem_read(ptr, 4)) == b"GVFF"
        for fn_va, exp_val in ((sd.GVFF_GET_W_VA, ew), (sd.GVFF_GET_H_VA, eh), (sd.GVFF_GET_KIND_VA, 1)):
            uc.reg_write(UC_ARM_REG_R0, gid); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(fn_va, RET, count=1000)
            assert uc.reg_read(UC_ARM_REG_R0) == exp_val
    print("  [PASS] Test 8: all 63 GVFF IDs (9 XPan + 48 Film Sim + 6 banners 0xec5..0xf03) valid outside IMG1 & SD cave")

    # Test 8b: Playback custom film badge: predicate hook (0x03a903e8) + GVFF lookup redirect
    uc.mem_map(0x018D_0000, 0x0001_0000)
    PB_STRUCT = 0x018D_8000
    uc.mem_write(0x018D_3A34, struct.pack("<I", PB_STRUCT))
    orig_disp = bytes(uc.mem_read(0x03A8_D434, 16))
    DISP_FLAG = 0x018D_E000
    # Replace 0x03a8d434 once (before any emulation, so no TB-cache issue) with a stub that returns
    # the word at DISP_FLAG: that models the UI mode check for both 0 (normal) and 1 (inactive).
    uc.mem_write(0x03A8_D434, asm(f"""
        movw    r0, #{DISP_FLAG & 0xFFFF}
        movt    r0, #{DISP_FLAG >> 16}
        ldr     r0, [r0]
        bx      lr
    """, 0x03A8_D434))

    def _run_pred(idx: int, arg: int, disp: int) -> int:
        uc.mem_write(PB_STRUCT + 0x437, bytes([idx & 0xFF]))
        uc.mem_write(DISP_FLAG, struct.pack("<I", disp))
        uc.reg_write(UC_ARM_REG_R0, arg)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(r7.PB_PRED_SITE_VA, RET, count=200)
        assert uc.reg_read(UC_ARM_REG_PC) == RET
        return uc.reg_read(UC_ARM_REG_R0)

    try:
        for disp in (0, 1):
            for idx in list(range(0, 16)) + [0xFF]:
                for arg in list(range(0, 16)) + [0xFFFFFFFF]:
                    want = 1 if (disp == 0 and ((idx == 0xFF and arg == 0xFFFFFFFF) or idx == arg)) else 0
                    got = _run_pred(idx, arg, disp)
                    assert got == want, (disp, idx, arg, got, want)
            for idx in range(16, 28):
                for arg in list(range(0, 16)) + [0xFFFFFFFF]:
                    want = 1 if (disp == 0 and arg == 14) else 0
                    got = _run_pred(idx, arg, disp)
                    assert got == want, (disp, idx, arg, got, want)
    finally:
        uc.mem_write(0x03A8_D434, orig_disp)

    def _gvff(gid: int, idx: int):
        uc.mem_write(PB_STRUCT + 0x437, bytes([idx & 0xFF]))
        vals = []
        for fn_va, exp_kind in ((sd.GVFF_GET_W_VA, "w"), (sd.GVFF_GET_H_VA, "h"), (sd.GVFF_GET_KIND_VA, "k"), (sd.GVFF_GET_PTR_VA, "p")):
            uc.reg_write(UC_ARM_REG_R0, gid); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(fn_va, RET, count=1000)
            vals.append(uc.reg_read(UC_ARM_REG_R0))
        return tuple(vals)

    # Stock badge ids 0xff0003a9..0xff0003ba redirect to our 36x36 OSD badges 0xff000ef2+k
    for idx in range(16, 28):
        k = idx - 16
        osp = _gvff(r7.PB_OSD_GVFF_BASE + k, 0)
        assert osp[0] == 36 and osp[1] == 36 and osp[2] == 1 and osp[3] != 0, (idx, osp)
        for stock_id in range(0xFF00_03A9, 0xFF00_03BB):
            assert _gvff(stock_id, idx) == osp, (hex(stock_id), idx)
        # non-badge ids and out-of-range ids unaffected by custom index
        assert _gvff(0xFF00_0186, idx) == _gvff(0xFF00_0186, 0)
        assert _gvff(0xFF00_0ECE + k, idx) == _gvff(0xFF00_0ECE + k, 0)
    # Stock / unknown film index leaves badges on stock resolution
    stock_badge = _gvff(0xFF00_03A9, 0)
    assert stock_badge[3] != 0 and stock_badge != _gvff(r7.PB_OSD_GVFF_BASE, 0)
    for idx in list(range(0, 16)) + [0xFF]:
        assert _gvff(0xFF00_03A9, idx) == stock_badge, idx
    assert _gvff(0xFF00_1000, 16)[0] == 0 and _gvff(0xFF00_1000, 0)[0] == 0
    print("  [PASS] Test 8b: playback predicate hook (custom 16..27 -> slot 14, stock parity) & custom 36x36 badge redirect")

    # Test 9: 0x01ff25ac..0x01ff25bc hardware 3D LUT enable hook (slots 1..12)
    FRAME_SP = SP - 16
    def _run_lut_en(ctx_144: int, ctx_5a: int, id_val: int, c59: int, flog: int, r5_val: int) -> int:
        _set_isp_ctx(ctx_5a, id_val, c59=c59, flog=flog, c144=ctx_144)
        uc.mem_write(FRAME_SP, struct.pack("<4I", 0x1111_1111, 0x2222_2222, 0x3333_3333, RET))
        uc.reg_write(UC_ARM_REG_R4, ISP_CTX); uc.reg_write(UC_ARM_REG_R5, r5_val)
        uc.reg_write(UC_ARM_REG_SP, FRAME_SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x01FF_25AC, RET, count=1000)
        return uc.reg_read(UC_ARM_REG_R0)

    for id_val in range(1, 13):
        cls_val = 10 if id_val <= 2 else 6
        assert _run_lut_en(0, cls_val, id_val, 1, 0, 0) == 1
        assert _run_lut_en(7, cls_val, id_val, 1, 0, 0) == 0
        assert _run_lut_en(0, cls_val, id_val, 0, 0, 0) == 0
        assert _run_lut_en(0, cls_val, id_val, 1, 1, 0) == 0
    assert _run_lut_en(0, 6, 0, 1, 0, 0) == 0
    assert _run_lut_en(0, 6, 0, 1, 0, 1) == 1
    print("  [PASS] Test 9: 0x01ff25bc enables 3D LUT for slots 1..12; isolates stock/F-Log/color_en=0/bypass")

    # Test 10: 0x01d988d8 UI selection return hook (Still keys 25..36)
    for active in (*range(1, 13), 0):
        uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", active))
        uc.reg_write(UC_ARM_REG_R0, 12); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.UI_GET_42D_RET_VA, sd.UI_GET_42D_EXIT_VA, count=1000)
        want = 24 + active if active else 12
        assert uc.reg_read(UC_ARM_REG_R0) == want
    print("  [PASS] Test 10: 0x01d988d8 maps Still 12 + slot 1..12 -> 25..36")

    # Test 11: IMG5 Slot 6 & Slot 7 NOR re-unpack skips
    uc.reg_write(UC_ARM_REG_R0, 99); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SLOT6_UNPACK_VA, RET, count=100)
    assert uc.reg_read(UC_ARM_REG_R0) == 0
    uc.reg_write(UC_ARM_REG_R4, 99); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SLOT7_SKIP_VA, sd.SLOT7_RESUME_VA, count=100)
    assert uc.reg_read(UC_ARM_REG_R4) == 0
    print("  [PASS] Test 11: IMG5 0x01273678 returns 0; 0x012738c8 skips to 0x01273a08")

    # Test 12: IMG5 0x012ac220..0x012ac248 intact & dims exact
    assert bytes(uc.mem_read(0x012A_C220, 0x28)) == origs[5][0x012A_C220 - B5 : 0x012A_C248 - B5]
    for (sz, asp), (want_w, want_h) in [
        ((0, 1), (6240, 4160)), ((0, 0), (5536, 4152)),
        ((0, 5), (5200, 4160)), ((0, 4), (6240, 2304)),
    ]:
        uc.reg_write(UC_ARM_REG_R0, sz); uc.reg_write(UC_ARM_REG_R1, asp)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x012A_C1C8, RET, count=100); got_w = uc.reg_read(UC_ARM_REG_R0)
        uc.reg_write(UC_ARM_REG_R0, sz); uc.reg_write(UC_ARM_REG_R1, asp)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x012A_C290, RET, count=100); got_h = uc.reg_read(UC_ARM_REG_R0)
        assert (got_w, got_h) == (want_w, want_h)
    print("  [PASS] Test 12: IMG5 0x012ac220..0x012ac248 preserved; 3:2/4:3/5:4/65:24 dims exact")

    # Test 13: 0x01fc8a90 (0x42d inact), 0x01fc8b04 (active 0x42d), 0x01fc8b28 (0x42f)
    FP_TEST = SP - 0x40
    for site_va in (r7.GET_42D_INACT_VA, r7.GET_ACT_RET_VA, r7.GET_42F_STILL_RET_VA):
        for active in (0, 1, 2, 7, 12):
            uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", active))
            uc.mem_write(FP_TEST - 0x28, struct.pack("<I", 0xDEAD_BEEF))
            uc.reg_write(UC_ARM_REG_FP, FP_TEST); uc.reg_write(UC_ARM_REG_R4, 0x042D)
            uc.reg_write(UC_ARM_REG_R0, 12); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(site_va, sd.GET_INNER_EXIT_VA, count=1000)
            want = 24 + active if active else 12
            assert struct.unpack("<I", uc.mem_read(FP_TEST - 0x28, 4))[0] == want
    print("  [PASS] Test 13: 0x01fc8a90/0x01fc8b04/0x01fc8b28 return 25..36 for active_slot=1..12")

    # Test 14: force_lv_lut_en & force_still_lut_en (slots 1..12)
    for fn_va, off_byte, out_reg in [
        (syms["force_lv_lut_en"], 0x20, UC_ARM_REG_R3),
        (syms["force_still_lut_en"], 0x42, UC_ARM_REG_R2),
    ]:
        for id_val, c59, flog, want in (
            [(i, 1, 0, 1) for i in range(1, 13)]
            + [(1, 0, 0, 0), (3, 0, 0, 0), (1, 1, 1, 0), (3, 1, 2, 0), (0, 1, 0, 0)]
        ):
            cls_val = 10 if id_val in (1, 2) else 6
            _set_isp_ctx(cls_val, id_val, c59=c59, flog=flog)
            uc.reg_write(UC_ARM_REG_R4, ISP_CTX)
            uc.reg_write(UC_ARM_REG_R2, 0); uc.reg_write(UC_ARM_REG_R3, 0)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
            uc.emu_start(fn_va, RET, count=1000)
            assert uc.reg_read(out_reg) == want and uc.mem_read(ISP_CTX + off_byte, 1)[0] == want
    print("  [PASS] Test 14: force_lv_lut_en & force_still_lut_en exact for slots 1..12 & bypasses")

    # Test 15: Live View 3D LUT upload & same-base refresh using LAST_LV_SLOT_VA
    LV_CTX = 0x02C3_836C
    LV_LUT_DESC = LV_CTX + 0x150 + 0x384
    LV_OUT_EN = 0x02C3_99D4
    LV_LUT_BUF = 0x026B_62C8
    LV_STATE = 0x031A_559C
    LV_DIRTY = 0x02C7_B244
    uc.mem_map(0x026A_0000, 0x0002_0000)
    uc.mem_map(0x02C3_0000, 0x0001_0000)
    uc.mem_map(0x02C7_0000, 0x0001_0000)
    uc.mem_map(0x031A_0000, 0x0001_0000)
    uc.mem_write(0x0127_2730, asm("mov r0, #0; bx lr", 0x0127_2730))
    uc.mem_write(0x0127_29C0, asm("mov r0, #0; bx lr", 0x0127_29C0))
    uc.mem_write(0x0128_C2CC, asm("""
        cmp r2, #0
        bxeq lr
      mc_loop:
        ldr r3, [r1], #4
        str r3, [r0], #4
        subs r2, r2, #4
        bhi mc_loop
        bx lr
    """, 0x0128_C2CC))
    uc.mem_write(0x012E_C7FC, asm("mov r3, #8; strh r3, [r1]; mov r0, #0; bx lr", 0x012E_C7FC))
    uc.mem_write(0x012E_B828, asm("bx lr", 0x012E_B828))
    # Populate 5 distinct SD LUTs in SD_LUT_POOL_VA
    for i in range(5):
        buf = bytearray(ident)
        struct.pack_into("<H", buf, 0, 100 + i * 77)
        uc.mem_write(SD_LUT_POOL_VA + i * 0x8000, bytes(buf))
    uc.ctl_flush_tb()

    def _run_lv_incr(mode_flag: int, slot_id: int, cls_val: int, id_val: int, en_17: int):
        uc.mem_write(r7.PLAYBACK_STATE_VA, struct.pack("<H", r7.PLAYBACK_MODE_VAL if mode_flag == 0x2C else 0x02DF))
        uc.mem_write(r7.MODE_FLAG_VA, bytes([mode_flag]))
        slot_va = ACTIVE_MOVIE_SLOT_VA if mode_flag == 0x2D else ACTIVE_RAW_SLOT_VA if mode_flag == 0x2C else ACTIVE_STILL_SLOT_VA
        uc.mem_write(slot_va, struct.pack("<I", slot_id))
        uc.mem_write(LAST_LV_SLOT_VA, struct.pack("<I", 0xFF))
        uc.mem_write(LV_CTX, bytes(0x200))
        uc.mem_write(LV_CTX + 0x59, b"\x01")
        uc.mem_write(LV_CTX + 0x5A, bytes([cls_val]))
        uc.mem_write(LV_CTX + 0x71, bytes([id_val]))
        uc.mem_write(LV_CTX + 0x74, bytes(4))
        uc.mem_write(LV_OUT_EN, bytes(0x20))
        uc.mem_write(LV_OUT_EN + 0x17, bytes([en_17]))
        uc.mem_write(LV_LUT_DESC, bytes(0x30))
        uc.mem_write(LV_LUT_BUF, b"\x5A" * 0x8000)
        uc.reg_write(UC_ARM_REG_R0, LV_CTX); uc.reg_write(UC_ARM_REG_R1, LV_OUT_EN)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x021C_826C, 0x021C_8270, count=200_000)
        return (
            struct.unpack("<I", uc.mem_read(LAST_LV_SLOT_VA, 4))[0],
            struct.unpack("<I", uc.mem_read(LV_CTX + 0x74, 4))[0],
            bytes(uc.mem_read(LV_LUT_BUF, 0x8000)),
        )

    for slot_id in range(1, 8):
        cls_val = 10 if slot_id <= 2 else 6
        last_s, d74, copied = _run_lv_incr(0x00, slot_id, cls_val, slot_id, en_17=1)
        want = slot_a[(slot_id - 1) * 0x8000 : slot_id * 0x8000] if slot_id <= 2 else bytes(uc.mem_read(SD_LUT_POOL_VA + (slot_id - 3) * 0x8000, 0x8000))
        assert last_s == slot_id and (d74 & 0x400) == 0x400 and copied == want
    # Stock sim stays isolated
    last_s, d74, copied = _run_lv_incr(0x00, 4, 0, 0, en_17=1)
    assert last_s == 4 and copied == ident
    print("  [PASS] Test 15: Live View lv_incr_lut exact for NN/RA + SD L1..L5 & stock isolation")

    # Test 16: Movie Mode (0x0430) independence across events, getters, legality, ISP & Live View
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 1))
    uc.mem_write(ACTIVE_MOVIE_SLOT_VA, struct.pack("<I", 0))
    for sid in (0x0430, 0x0433):
        uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, sid); uc.reg_write(UC_ARM_REG_R2, 29)  # slot 5 (SD L3)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=1000)
        assert uc.reg_read(UC_ARM_REG_R2) == 12
        assert struct.unpack("<I", uc.mem_read(ACTIVE_MOVIE_SLOT_VA, 4))[0] == 5
        assert struct.unpack("<I", uc.mem_read(ACTIVE_STILL_SLOT_VA, 4))[0] == 1  # untouched!
    # Inactive getter (0x01fc8acc), active getter (0x01fc8b04, r4=0x430), UI_GET_GENERIC (0x01d98618, r4=0x430)
    uc.mem_write(FP_TEST - 0x28, bytes(4))
    uc.reg_write(UC_ARM_REG_FP, FP_TEST); uc.reg_write(UC_ARM_REG_R0, 12)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.GET_430_INACT_VA, sd.GET_INNER_EXIT_VA, count=1000)
    assert struct.unpack("<I", uc.mem_read(FP_TEST - 0x28, 4))[0] == 29
    uc.mem_write(FP_TEST - 0x28, bytes(4))
    uc.reg_write(UC_ARM_REG_FP, FP_TEST); uc.reg_write(UC_ARM_REG_R4, 0x0430); uc.reg_write(UC_ARM_REG_R0, 12)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.GET_ACT_RET_VA, sd.GET_INNER_EXIT_VA, count=1000)
    assert struct.unpack("<I", uc.mem_read(FP_TEST - 0x28, 4))[0] == 29
    uc.reg_write(UC_ARM_REG_R4, 0x0430); uc.reg_write(UC_ARM_REG_R0, 12)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.UI_GET_GENERIC_VA, sd.UI_GET_42D_EXIT_VA, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 29
    # getter_hook & legality
    uc.mem_write(0x0800_2000, struct.pack("<I", 12))
    uc.reg_write(UC_ARM_REG_R0, 0x0430); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SET_GET_WRAP_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 29
    uc.reg_write(UC_ARM_REG_R0, 0x0430); uc.reg_write(UC_ARM_REG_R1, 29)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SET_SET_INNER_VA, sd.SET_SET_INNER_VA + 4, count=1000)
    assert uc.reg_read(UC_ARM_REG_R1) == 12
    # Movie ISP producer + LV refresh/dedup/dirty follow ACTIVE_MOVIE_SLOT_VA when MODE_FLAG==0x2d
    uc.mem_write(r7.MODE_FLAG_VA, b"\x2d")
    uc.mem_write(ISP_CTX, bytes(0x100))
    uc.reg_write(UC_ARM_REG_R0, ISP_CTX + 0x5A); uc.reg_write(UC_ARM_REG_R3, 6)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(0x01FF_FEB0, 0x01FF_FEB4, count=1000)
    assert uc.mem_read(ISP_CTX + 0x71, 1)[0] == 5 and uc.mem_read(ISP_CTX + 0x5A, 1)[0] == 6
    last_s, d74, copied = _run_lv_incr(0x2D, 5, 6, 5, en_17=1)
    assert last_s == 5 and copied == bytes(uc.mem_read(SD_LUT_POOL_VA + 2 * 0x8000, 0x8000))
    uc.mem_write(LV_STATE + 0x88, b"\x0b")
    uc.mem_write(0x0800_4000 + 0x88, b"\x0b")
    uc.mem_write(LAST_LV_SLOT_VA, struct.pack("<I", 1))
    uc.reg_write(UC_ARM_REG_R0, 0x0800_4000); uc.reg_write(UC_ARM_REG_R1, 1)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(0x021D_35CC, 0x021D_35E4, count=1000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x021D_35E4  # detects 5 != 1!
    uc.mem_write(LV_DIRTY + 3, b"\x00")
    uc.reg_write(UC_ARM_REG_R3, LV_DIRTY); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(0x021D_A5D4, 0x021D_A5E0, count=1000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x021D_A5E0
    print("  [PASS] Test 16: Movie Mode 0x0430 fully independent (events, getters, legality, ISP & LV)")

    # Test 17: Playback In-Camera RAW Conversion (0x067d) independence via explicit IN_RAW_DEV_VA
    IN_RAW_DEV_VA = r7.IN_RAW_DEV_VA
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 1))
    uc.mem_write(ACTIVE_MOVIE_SLOT_VA, struct.pack("<I", 5))
    uc.mem_write(IN_RAW_DEV_VA, bytes(4))
    uc.mem_write(r7.RAW_DEV_STATE_VA + 9, b"\x00")
    # Select custom key 22 (slot 5) via RAW_DEV_SET (0x01f9ae14) -> sets IN_RAW_DEV_VA=1
    uc.reg_write(UC_ARM_REG_R5, 22); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.RAW_DEV_SET_67D_VA, 0x01F9_AE54, count=1000)
    assert struct.unpack("<I", uc.mem_read(ACTIVE_RAW_SLOT_VA, 4))[0] == 5
    assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 1
    assert uc.mem_read(r7.RAW_DEV_STATE_VA + 9, 1)[0] == 6
    assert struct.unpack("<I", uc.mem_read(ACTIVE_STILL_SLOT_VA, 4))[0] == 1
    assert struct.unpack("<I", uc.mem_read(ACTIVE_MOVIE_SLOT_VA, 4))[0] == 5
    # Verify SEND_EVENT_VA ignores 0x67d (leaves IN_RAW_DEV_VA=1 & ACTIVE_RAW_SLOT_VA=5)
    uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, 0x067D); uc.reg_write(UC_ARM_REG_R2, 19)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=1000)
    assert struct.unpack("<I", uc.mem_read(ACTIVE_RAW_SLOT_VA, 4))[0] == 5 and uc.reg_read(UC_ARM_REG_R2) == 19
    assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 1
    # Verify 0x01fca030 (get_67d_pns), 0x01d98618 (UI_GET), 0x01d98dcc (getter_hook), 0x01fcbad8 (legality)
    uc.mem_write(FP_TEST - 0x28, bytes(4))
    uc.reg_write(UC_ARM_REG_FP, FP_TEST); uc.reg_write(UC_ARM_REG_R3, 6)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.GET_67D_PNS_VA, sd.GET_INNER_EXIT_VA, count=1000)
    assert struct.unpack("<I", uc.mem_read(FP_TEST - 0x28, 4))[0] == 22
    uc.reg_write(UC_ARM_REG_R4, 0x067D); uc.reg_write(UC_ARM_REG_R0, 5)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.UI_GET_GENERIC_VA, sd.UI_GET_42D_EXIT_VA, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 22
    uc.mem_write(0x0800_2000, struct.pack("<I", 5))
    uc.reg_write(UC_ARM_REG_R0, 0x067D); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SET_GET_WRAP_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 22
    uc.reg_write(UC_ARM_REG_R0, 0x067D); uc.reg_write(UC_ARM_REG_R1, 22)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SET_SET_INNER_VA, sd.SET_SET_INNER_VA + 4, count=1000)
    assert uc.reg_read(UC_ARM_REG_R1) == 5
    # Verify producer (Still/RAW caller lr=0x0200_1190) follows ACTIVE_RAW_SLOT_VA when IN_RAW_DEV_VA==1,
    # completely independent of MODE_FLAG and PLAYBACK_STATE_VA (set to 0x0000!)
    uc.mem_write(r7.PLAYBACK_STATE_VA, struct.pack("<H", 0x0000))
    uc.mem_write(IN_RAW_DEV_VA, struct.pack("<I", 1))
    for st_s, mv_s, rw_s, exp_id in ((3, 6, 1, 1), (0, 6, 3, 3), (3, 6, 0, 0)):
        uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", st_s))
        uc.mem_write(ACTIVE_MOVIE_SLOT_VA, struct.pack("<I", mv_s))
        uc.mem_write(ACTIVE_RAW_SLOT_VA, struct.pack("<I", rw_s))
        for mf in (0x00, 0x2D):
            uc.mem_write(r7.MODE_FLAG_VA, bytes([mf]))
            uc.mem_write(ISP_CTX, bytes(0x100))
            uc.reg_write(UC_ARM_REG_R0, ISP_CTX + 0x5A); uc.reg_write(UC_ARM_REG_R3, 6)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, 0x0200_1190)
            uc.emu_start(0x01FF_FEB0, 0x01FF_FEB4, count=1000)
            assert uc.mem_read(ISP_CTX + 0x71, 1)[0] == exp_id, (st_s, rw_s, hex(mf))
            assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 1
    # Verify producer (Live View caller lr=0x0200_0310) clears IN_RAW_DEV_VA=0 even on Provia (r3=0)!
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 3))
    uc.mem_write(ACTIVE_MOVIE_SLOT_VA, struct.pack("<I", 6))
    uc.mem_write(ACTIVE_RAW_SLOT_VA, struct.pack("<I", 1))
    for r3_in in (0, 6):
        for mf, exp_id in ((0x00, 3 if r3_in == 6 else 0), (0x2D, 6 if r3_in == 6 else 0)):
            uc.mem_write(IN_RAW_DEV_VA, struct.pack("<I", 1))
            uc.mem_write(r7.MODE_FLAG_VA, bytes([mf]))
            uc.mem_write(ISP_CTX, bytes(0x100))
            uc.reg_write(UC_ARM_REG_R0, ISP_CTX + 0x5A); uc.reg_write(UC_ARM_REG_R3, r3_in)
            uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, 0x0200_0310)
            uc.emu_start(0x01FF_FEB0, 0x01FF_FEB4, count=1000)
            assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 0, (r3_in, hex(mf))
            assert uc.mem_read(ISP_CTX + 0x71, 1)[0] == exp_id, (r3_in, hex(mf))
    # Verify lv_incr_lut clears IN_RAW_DEV_VA=0 before calling get_active_slot()
    uc.mem_write(IN_RAW_DEV_VA, struct.pack("<I", 1))
    uc.mem_write(ACTIVE_RAW_SLOT_VA, struct.pack("<I", 2))
    last_s, _, _ = _run_lv_incr(0x00, 3, 6, 3, en_17=1)
    assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 0 and last_s == 3
    # Verify set_event for Still (0x42d) & Movie (0x430) clears IN_RAW_DEV_VA=0
    for sid in (0x042D, 0x0430):
        uc.mem_write(IN_RAW_DEV_VA, struct.pack("<I", 1))
        uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, sid); uc.reg_write(UC_ARM_REG_R2, 26)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=1000)
        assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 0, hex(sid)
    # Restore Still mode state
    uc.mem_write(r7.PLAYBACK_STATE_VA, struct.pack("<H", 0x02DF))
    uc.mem_write(r7.MODE_FLAG_VA, b"\x00")
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<I", 1))
    uc.mem_write(ACTIVE_MOVIE_SLOT_VA, struct.pack("<I", 5))
    uc.mem_write(ACTIVE_RAW_SLOT_VA, struct.pack("<I", 5))
    # Verify stock key clears ACTIVE_RAW_SLOT_VA AND sets IN_RAW_DEV_VA=1
    uc.mem_write(IN_RAW_DEV_VA, bytes(4))
    uc.reg_write(UC_ARM_REG_R5, 0x0D); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(r7.RAW_DEV_SET_67D_VA, 0x01F9_AE80, count=1000)
    assert struct.unpack("<I", uc.mem_read(ACTIVE_RAW_SLOT_VA, 4))[0] == 0
    assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 1
    # Verify all 3 RAW_DEV_ENTER sites reset ACTIVE_RAW_SLOT_VA=0, set IN_RAW_DEV_VA=1 & return r0=0x9e
    for site_va in r7.RAW_DEV_ENTER_SITES:
        uc.mem_write(ACTIVE_RAW_SLOT_VA, struct.pack("<I", 4))
        uc.mem_write(IN_RAW_DEV_VA, bytes(4))
        uc.reg_write(UC_ARM_REG_R0, 0); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(site_va, site_va + 4, count=1000)
        assert uc.reg_read(UC_ARM_REG_R0) == 0x9E
        assert struct.unpack("<I", uc.mem_read(ACTIVE_RAW_SLOT_VA, 4))[0] == 0
        assert struct.unpack("<I", uc.mem_read(IN_RAW_DEV_VA, 4))[0] == 1
    uc.mem_write(IN_RAW_DEV_VA, bytes(4))
    print("  [PASS] Test 17: Playback RAW Conv 0x067d independent via IN_RAW_DEV_VA (enter/set/LV-clear/event-clear/producer)")

    # Test 17b: C1..C7 custom-setting libraries carry the custom LUT slot selection.
    #   Stock 0x0113D9B4 copies all per-library fields (src_lib=r0, dst_lib=r1: 0..6 = C1..C7, 7 = live);
    #   our hook shadows (still, movie, raw, 0xA5) in the unused tail (+0x3E0) of each 0x400-byte record block.
    rec_sync = syms["rec_sync"]
    saved_body = bytes(uc.mem_read(0x0113D9B8, 4))

    def _call_rec(src: int, dst: int, sub: int = 0, mode: int = 0x5A) -> None:
        uc.reg_write(UC_ARM_REG_R0, src); uc.reg_write(UC_ARM_REG_R1, dst)
        uc.reg_write(UC_ARM_REG_R2, sub); uc.reg_write(UC_ARM_REG_R3, mode)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x0113D9B4, RET, count=2000)

    # Stop execution right after our hook's jump-back prologue (original body +4 -> bx lr)
    uc.mem_write(0x0113D9B8, bytes.fromhex("1eff2fe1"))
    uc.mem_write(r7.CTRL_BASE_VA + 12, struct.pack("<I", 10))  # CUSTOM_LUT_COUNT=10
    # 1) Apply library slot 2 (C3) to live -> ACTIVE_* restored from its shadow
    rec2 = SEL_REC_BASE_VA + 2 * 0x400
    uc.mem_write(rec2 + SEL_SHADOW_OFF, bytes([3, 0, 5, SEL_SHADOW_MAGIC]))
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<III", 0, 0, 0))
    _call_rec(2, 7)
    assert struct.unpack("<III", uc.mem_read(ACTIVE_STILL_SLOT_VA, 12)) == (3, 0, 5)
    # 2) Save live -> library slot 5 (C6): shadow stores current ACTIVE_* + marker
    rec5 = SEL_REC_BASE_VA + 5 * 0x400
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<III", 1, 4, 0))
    _call_rec(7, 5)
    assert bytes(uc.mem_read(rec5 + SEL_SHADOW_OFF, 4)) == bytes([1, 4, 0, SEL_SHADOW_MAGIC])
    # 3) Library-to-library copy (2 -> 4) carries the shadow
    rec4 = SEL_REC_BASE_VA + 4 * 0x400
    _call_rec(2, 4)
    assert bytes(uc.mem_read(rec4 + SEL_SHADOW_OFF, 4)) == bytes([3, 0, 5, SEL_SHADOW_MAGIC])
    # 4) Apply a library without shadow marker -> ACTIVE_* cleared (stock film sim)
    rec3 = SEL_REC_BASE_VA + 3 * 0x400
    uc.mem_write(rec3 + SEL_SHADOW_OFF, bytes([9, 9, 9, 0x00]))
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<III", 6, 6, 6))
    _call_rec(3, 7)
    assert struct.unpack("<III", uc.mem_read(ACTIVE_STILL_SLOT_VA, 12)) == (0, 0, 0)
    # 5) Self copy (4 -> 4) and out-of-range library ids leave shadow/ACTIVE untouched
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<III", 2, 2, 2))
    uc.mem_write(rec4 + SEL_SHADOW_OFF, bytes([7, 7, 7, SEL_SHADOW_MAGIC]))
    _call_rec(4, 4); _call_rec(8, 4); _call_rec(4, 8)
    assert bytes(uc.mem_read(rec4 + SEL_SHADOW_OFF, 4)) == bytes([7, 7, 7, SEL_SHADOW_MAGIC])
    assert struct.unpack("<III", uc.mem_read(ACTIVE_STILL_SLOT_VA, 12)) == (2, 2, 2)
    # 6) Event 0x31 with a custom LUT key mirrors the new slots into the active library (cur < 7)
    rec1 = SEL_REC_BASE_VA + 1 * 0x400
    uc.mem_write(rec1 + SEL_SHADOW_OFF, bytes(4))
    uc.mem_write(SEL_CUR_LIB_VA, b"\x01")                 # cur = C2
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<III", 1, 2, 3))
    uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, 0x042D); uc.reg_write(UC_ARM_REG_R2, 28)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=2000)
    assert struct.unpack("<III", uc.mem_read(ACTIVE_STILL_SLOT_VA, 12)) == (4, 2, 3)
    assert uc.reg_read(UC_ARM_REG_R2) == 12
    assert bytes(uc.mem_read(rec1 + SEL_SHADOW_OFF, 4)) == bytes([4, 2, 3, SEL_SHADOW_MAGIC])
    # 7) cur == 7 (BASE/live) does not touch any library record block
    uc.mem_write(rec0 := SEL_REC_BASE_VA, b"\x00" * 4)
    rec0_shadow = bytes(uc.mem_read(rec0 + SEL_SHADOW_OFF, 4))
    uc.mem_write(SEL_CUR_LIB_VA, b"\x07")
    uc.reg_write(UC_ARM_REG_R0, 0x31); uc.reg_write(UC_ARM_REG_R1, 0x0430); uc.reg_write(UC_ARM_REG_R2, 27)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.SEND_EVENT_VA, sd.SEND_EVENT_VA + 4, count=2000)
    assert struct.unpack("<III", uc.mem_read(ACTIVE_STILL_SLOT_VA, 12)) == (4, 3, 3)
    assert bytes(uc.mem_read(rec0 + SEL_SHADOW_OFF, 4)) == rec0_shadow
    # 8) Applying the saved library 5 (C6) restores the slots stored by step 2
    uc.mem_write(ACTIVE_STILL_SLOT_VA, struct.pack("<III", 0, 1, 0))
    _call_rec(5, 7)
    assert struct.unpack("<III", uc.mem_read(ACTIVE_STILL_SLOT_VA, 12)) == (1, 4, 0)
    assert syms["hook_rec_sync"] == 0x0113D9B4
    uc.mem_write(0x0113D9B8, saved_body)
    print("  [PASS] Test 17b: C1..C7 library shadow sync (apply/save/copy/clear/self/event/cur=7)")

    # Test 17c: Aspect-ratio persistence guard (0x01278410 hook) — the settings flash-image shadow
    #   can never carry our non-stock aspect codes (0=4:3, 4=65:24, 5=5:4): base block byte 0x2C0
    #   (0x1AF9C08+0x2C0, == runtime 0x1A4678C+0x2C8), the seven 0x400 C1..C7 record bytes +0x5F and
    #   the 0x015FDD30 default record templates are clamped to 2 (16:9) when 0x01278410 seals the
    #   shadow.  Stock values 1/2/3 and neighbouring bytes stay untouched.
    assert syms["hook_shape_guard"] == 0x01278410 and syms["shape_guard"] > 0
    assert syms["hook_shape_guard_b"] == 0x0127B62C
    assert syms["shape_guard_b"] == syms["shape_guard"] + 12
    MIRROR_BASE = 0x01AF_9C00
    m_shape = MIRROR_BASE + 8 + 0x2C0        # 0x1AF9EC8 == 0x1A4678C + 0x2C8 (base/shape byte)
    m_rec = MIRROR_BASE + 0x7BDC + 0x5F      # 0x1B0183B (record slot 0 shape byte)
    t_rec = 0x015F_DD30 + 0x5F               # default record templates (copied by 0x0127B6FC)
    uc.mem_write(MIRROR_BASE, b"\x11" * 7)                       # 8-byte header seed bytes 0..6
    chk1 = (-0x11 * 7) & 0xFF
    uc.mem_write(0x019C7E6C, b"\x11" * 7 + bytes([chk1]))        # last-sealed header copy (same, incl CRC)
    uc.mem_write(MIRROR_BASE + 8, bytes([0x33, 0x11, 0x22, 0x44, 0x55, 0x66, 0x77, 0x88]))
    uc.mem_write(m_shape - 1, bytes([0x77]))
    uc.mem_write(m_shape, bytes([4]))                            # 65:24 -> 2
    uc.mem_write(m_shape + 1, bytes([0x88]))
    base_rec_vals = [5, 0, 1, 2, 3, 4, 5]
    for s, v in enumerate(base_rec_vals):
        uc.mem_write(m_rec - 1 + s * 0x400, bytes([0x66]))
        uc.mem_write(m_rec + s * 0x400, bytes([v]))
        uc.mem_write(m_rec + 1 + s * 0x400, bytes([0x99]))
        uc.mem_write(t_rec + s * 0x400, bytes([v]))
    # Pass 1: header unchanged -> guard sanitizes, header checksum recomputed, clean return
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.reg_write(UC_ARM_REG_R4, 0xDEADBEEF); uc.reg_write(UC_ARM_REG_R5, 0xCAFEBABE)
    uc.emu_start(0x01278410, RET, count=5000)
    assert uc.reg_read(UC_ARM_REG_PC) == RET
    assert uc.reg_read(UC_ARM_REG_SP) == SP
    assert uc.reg_read(UC_ARM_REG_R4) == 0xDEADBEEF and uc.reg_read(UC_ARM_REG_R5) == 0xCAFEBABE
    assert bytes(uc.mem_read(m_shape, 1)) == b"\x02"
    assert bytes(uc.mem_read(m_shape - 1, 1)) == b"\x77" and bytes(uc.mem_read(m_shape + 1, 1)) == b"\x88"
    fixed = [2, 2, 1, 2, 3, 2, 2]
    for s, v in enumerate(fixed):
        assert bytes(uc.mem_read(m_rec + s * 0x400, 1)) == bytes([v]), s
        assert bytes(uc.mem_read(m_rec - 1 + s * 0x400, 1)) == b"\x66"
        assert bytes(uc.mem_read(m_rec + 1 + s * 0x400, 1)) == b"\x99"
        assert bytes(uc.mem_read(t_rec + s * 0x400, 1)) == bytes([v]), ("tpl", s)
    # header checksum byte (shadow+7) == -(sum of header bytes 0..6) & 0xFF; block payload intact
    seed = bytes(uc.mem_read(MIRROR_BASE, 7))
    assert bytes(uc.mem_read(MIRROR_BASE + 7, 1)) == bytes([(-sum(seed)) & 0xFF])
    assert bytes(uc.mem_read(MIRROR_BASE + 8, 8)) == bytes([0x33, 0x11, 0x22, 0x44, 0x55, 0x66, 0x77, 0x88])
    # Pass 2: header changed -> change-notify path (0x0127848c bl 0x011f5fd8) is reached; stop there
    uc.mem_write(MIRROR_BASE, b"\x22" * 7)
    uc.mem_write(m_shape, b"\x04")
    uc.mem_write(m_rec + 2 * 0x400, b"\x00")
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(0x01278410, 0x0127848C, count=5000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x0127848C
    assert bytes(uc.mem_read(m_shape, 1)) == b"\x02"
    assert bytes(uc.mem_read(m_rec + 2 * 0x400, 1)) == b"\x02"
    chk2 = (-0x22 * 7) & 0xFF
    assert bytes(uc.mem_read(0x019C7E6C, 8)) == b"\x22" * 7 + bytes([chk2])  # last-seen header updated
    # Pass 3: idempotent all-stock pass (header matches) leaves everything intact
    uc.mem_write(m_shape, b"\x02")
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(0x01278410, RET, count=5000)
    assert uc.reg_read(UC_ARM_REG_PC) == RET
    assert bytes(uc.mem_read(m_shape, 1)) == b"\x02"
    assert bytes(uc.mem_read(m_rec + 3 * 0x400, 1)) == b"\x02"
    # Pass 4: second choke point 0x0127B62C (shadow records -> flash cache, before flash write):
    #   its hook entry must sanitize again and resume at 0x0127B630 (function body after prologue).
    uc.mem_write(m_shape, b"\x04")
    uc.mem_write(m_rec, b"\x05")
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(0x0127B62C, 0x0127B630, count=2000)
    assert uc.reg_read(UC_ARM_REG_PC) == 0x0127B630
    assert bytes(uc.mem_read(m_shape, 1)) == b"\x02"
    assert bytes(uc.mem_read(m_rec, 1)) == b"\x02"
    uc.reg_write(UC_ARM_REG_SP, SP)
    print("  [PASS] Test 17c: aspect persistence guard clamps 0/4/5 -> 2 (16:9) in shadow/templates pre-notify")

    # Test 18: On-camera SD /LUTS/*.cube dynamic loader (retry, empty, 5 mixed <=2 LSB, 12-file cap at 10)
    uc.mem_write(scl.FS_TASK_TID_VA, b"\x07")
    for fn_va in (
        scl.FS_GET_TID_VA, scl.FS_GET_DRIVE_VA, scl.FS_GET_STATUS_VA, scl.FS_FINDFIRST_VA,
        scl.FS_FINDNEXT_VA, scl.FS_SLEEP_VA, scl.FS_OPEN_VA, scl.FS_READ_VA, scl.FS_CLOSE_VA,
    ):
        uc.mem_write(fn_va, b"\x1e\xff\x2f\xe1")

    fs_ctx: dict = {"mounted": 0, "files": [], "idx": -1, "pending": None, "handles": {}, "next_h": 1, "by_path": {}}

    def _read_cstr(va: int) -> str:
        out_b = bytearray()
        while (b := uc.mem_read(va, 1)[0]) != 0:
            out_b.append(b); va += 1
        return out_b.decode("ascii", "replace")

    def _fs_hook(uc_i, addr, size, _):
        if addr == scl.FS_GET_TID_VA:
            uc_i.reg_write(UC_ARM_REG_R0, 5)
        elif addr == scl.FS_GET_DRIVE_VA:
            uc_i.reg_write(UC_ARM_REG_R0, 0x41 if fs_ctx["mounted"] == 4 else 0xFFFFFFFF)
        elif addr == scl.FS_GET_STATUS_VA:
            uc_i.reg_write(UC_ARM_REG_R0, fs_ctx["mounted"])
        elif addr == scl.FS_FINDFIRST_VA:
            files = fs_ctx["files"]
            fs_ctx["idx"] = 0
            if files:
                nm, attr, _ = files[0]
                buf = bytearray(0x34); buf[: len(nm)] = nm.encode("ascii"); buf[0x30] = attr
                uc_i.mem_write(uc_i.reg_read(UC_ARM_REG_R2), bytes(buf))
                fs_ctx["pending"] = (uc_i.reg_read(UC_ARM_REG_R1), 0)
            else:
                fs_ctx["pending"] = (uc_i.reg_read(UC_ARM_REG_R1), 1)
            uc_i.reg_write(UC_ARM_REG_R0, 0)
        elif addr == scl.FS_FINDNEXT_VA:
            fs_ctx["idx"] += 1
            files = fs_ctx["files"]
            if fs_ctx["idx"] < len(files):
                nm, attr, _ = files[fs_ctx["idx"]]
                buf = bytearray(0x34); buf[: len(nm)] = nm.encode("ascii"); buf[0x30] = attr
                uc_i.mem_write(uc_i.reg_read(UC_ARM_REG_R2), bytes(buf))
                fs_ctx["pending"] = (uc_i.reg_read(UC_ARM_REG_R1), 0)
            else:
                fs_ctx["pending"] = (uc_i.reg_read(UC_ARM_REG_R1), 1)
            uc_i.reg_write(UC_ARM_REG_R0, 0)
        elif addr == scl.FS_SLEEP_VA:
            if fs_ctx["pending"]:
                cb, status = fs_ctx["pending"]; fs_ctx["pending"] = None
                uc_i.reg_write(UC_ARM_REG_R0, status); uc_i.reg_write(UC_ARM_REG_PC, cb)
                return
        elif addr == scl.FS_OPEN_VA:
            p = _read_cstr(uc_i.reg_read(UC_ARM_REG_R0))
            if p in fs_ctx["by_path"]:
                h = fs_ctx["next_h"]; fs_ctx["next_h"] += 1
                fs_ctx["handles"][h] = [fs_ctx["by_path"][p], 0]
                uc_i.reg_write(UC_ARM_REG_R0, h)
            else:
                uc_i.reg_write(UC_ARM_REG_R0, 0)
        elif addr == scl.FS_READ_VA:
            h, ln, dst = uc_i.reg_read(UC_ARM_REG_R0), uc_i.reg_read(UC_ARM_REG_R1), uc_i.reg_read(UC_ARM_REG_R2)
            buf, pos = fs_ctx["handles"][h]
            ch = buf[pos : pos + ln]; fs_ctx["handles"][h][1] += len(ch)
            if ch:
                uc_i.mem_write(dst, ch)
            uc_i.reg_write(UC_ARM_REG_R0, len(ch))
        elif addr == scl.FS_CLOSE_VA:
            fs_ctx["handles"].pop(uc_i.reg_read(UC_ARM_REG_R0), None)
            uc_i.reg_write(UC_ARM_REG_R0, 0)
        uc_i.reg_write(UC_ARM_REG_PC, uc_i.reg_read(UC_ARM_REG_LR))

    uc.hook_add(UC_HOOK_CODE, _fs_hook, begin=0x0128_0000, end=0x0128_FFFF)
    uc.ctl_flush_tb()

    def _run_loader(files, mounted: int):
        fs_ctx.update(mounted=mounted, files=files, idx=-1, pending=None, handles={}, next_h=1,
                      by_path={(nm if nm[1:2] == ":" else f"A:\\LUTS\\{nm}"): d for nm, _, d in files})
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(r7.SD_LOADER_CAVE_VA, RET)
        return (
            struct.unpack("<I", uc.mem_read(SD_LOAD_STATE_VA, 4))[0],
            struct.unpack("<I", uc.mem_read(CUSTOM_LUT_COUNT_VA, 4))[0],
        )

    # 18a: Unmounted SD leaves state==0 so next menu open retries
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader([], mounted=0) == (0, 10)  # state stays 0, count untouched

    # 18b: Empty/missing /LUTS sets state=2, count=0, leaving only NN/RA in all 7 menus
    assert _run_loader([], mounted=4) == (2, 0)
    for kva, bc, fk in meta["menu_meta"]:
        vals = [struct.unpack("<I", uc.mem_read(kva + (bc + j) * 8, 4))[0] for j in range(3)]
        assert vals == [fk, fk + 1, 0x7FFF_FFFE]

    # 18c: 5 mixed .cube/.cub files + decoys + corrupt files
    files_5 = [
        ("01_c2.cube", 0x20, _make_cube(2, lambda r, g, b: (r * 0.9 + 0.05, g * 0.85, b * 0.95), title="Tiny2")),
        ("02_dmm.CUBE", 0x20, _make_cube(17, lambda r, g, b: (min(1, r * 1.1 + 1.2e-4), g ** 0.9, b * 0.8 + 0.1), domain_min=(0.1, 0.0, 0.05), domain_max=(0.9, 0.95, 1.0), bom=True, crlf=True)),
        ("03_ir.cub", 0x20, _make_cube(33, lambda r, g, b: (b, g * 0.95 + 0.02, r * 0.9), irange=(0.05, 0.95))),
        ("04_LONG~1.CUB", 0x20, _make_cube(17, lambda r, g, b: (r, g, b * 0.5 + 0.25), title="Film v1.2")),
        ("05_big.cube", 0x20, _make_cube(65, lambda r, g, b: (r * 0.7 + 0.3 * g, g * 0.8 + 0.1 * b, b * 0.9))),
        ("readme.txt", 0x20, b"ignore"),
        ("subdir.cube", 0x10, b"dir"),
        (".hidden.cube", 0x20, b"dot"),
        ("a" * 36 + ".cube", 0x20, b"too long"),
        ("00_bad1d.cube", 0x20, b"LUT_1D_SIZE 16\n0 0 0\n"),
        ("00_trunc.cube", 0x20, b"LUT_3D_SIZE 2\n0 0 0\n1 0 0\n"),
    ]
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader(files_5, mounted=4) == (2, 5)
    assert len(fs_ctx["handles"]) == 0
    for i, (nm, _, data) in enumerate(files_5[:5]):
        got = bytes(uc.mem_read(SD_LUT_POOL_VA + i * 0x8000, 0x8000))
        ref, _ = custom_lut.decode(data, nm)
        max_e = max(
            abs(g - r)
            for k in range(4096)
            for g, r in zip(struct.unpack_from("<3H", got, k * 8), struct.unpack_from("<3H", ref, k * 8))
        )
        tol = 1 if i in (2, 3, 4) else 2
        assert max_e <= tol, (nm, max_e, tol)
        # Check native string lookup (r1 = line_idx = 0)
        # r15: TITLE is always preferred when present (no exFAT tilde dependency)
        want_name = {0: "Tiny2", 3: "Film v1.2"}.get(i, nm.rsplit(".", 1)[0])
        n_rid = r7.STR_NAME_BASE_RID + 2 + i
        uc.reg_write(UC_ARM_REG_R0, n_rid); uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(r7.GET_LINE_COUNT_VA, RET, count=1000)
        assert uc.reg_read(UC_ARM_REG_R0) == 1
        uc.reg_write(UC_ARM_REG_R0, n_rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == want_name
    for kva, bc, fk in meta["menu_meta"]:
        vals = [struct.unpack("<I", uc.mem_read(kva + (bc + j) * 8, 4))[0] for j in range(8)]
        assert vals == [fk + j for j in range(7)] + [0x7FFF_FFFE]
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.HWLUT_GET_COUNT_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 9

    # 18c2: UTF-8 Chinese TITLE decodes to UTF-16LE, TITLE preferred even without a tilde short name
    files_zh = [
        ("06_zh.cube", 0x20, _make_cube(2, lambda r, g, b: (r, g, b), title="06 理光GR正片")),
    ]
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader(files_zh, mounted=4) == (2, 1)
    n_rid = r7.STR_NAME_BASE_RID + 2
    d_rid = r7.STR_DESC_BASE_RID + 2
    uc.reg_write(UC_ARM_REG_R0, n_rid); uc.reg_write(UC_ARM_REG_R1, 0)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
    assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == "06 理光GR正片"
    uc.reg_write(UC_ARM_REG_R0, d_rid); uc.reg_write(UC_ARM_REG_R1, 0)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
    assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == "SD /LUTS/06_zh.cube"

    # 18c3: DESCRIPTION / DESC keywords become the menu description (UTF-8 -> UTF-16LE)
    files_desc = [
        ("06_zd.cube", 0x20, _make_cube(2, lambda r, g, b: (r, g, b), title="理光GR正片", description="高对比浓郁，街拍人文直出")),
        ("07_zd2.cube", 0x20, _make_cube(2, lambda r, g, b: (r, g, b), title="Kodak Gold", description="Warm golden tones", desc_key="DESC")),
    ]
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader(files_desc, mounted=4) == (2, 2)
    for off, want in [(2, "高对比浓郁，街拍人文直出"), (3, "Warm golden tones")]:
        rid = r7.STR_DESC_BASE_RID + off
        uc.reg_write(UC_ARM_REG_R0, rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == want, want

    # 18d: 12 valid .cube files cap cleanly at 10 (IDs 4..13)
    files_12 = [(f"{i:02d}_lut.cube", 0x20, _make_cube(2, lambda r, g, b: (r, g, b))) for i in range(12)]
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader(files_12, mounted=4) == (2, 10)
    uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
    uc.emu_start(sd.HWLUT_GET_COUNT_VA, RET, count=1000)
    assert uc.reg_read(UC_ARM_REG_R0) == 14

    # 18e: Real X-E4 Slot 3 FINDDATA full paths (FAT32 ~1.CUB, exFAT long .UB~, exFAT short .C~B, decoys & attrs)
    files_full = [
        ("A:\\LUTS\\B~1A2B3C.UB~", 0x20, _make_cube(2, lambda r, g, b: (r, g, b), title="OrangeAndBlue")),
        ("A:\\LUTS\\BLUEAR~1.CUB", 0x21, _make_cube(2, lambda r, g, b: (r, g, b), title="Blue Architecture")),
        ("A:\\LUTS\\LUT1.C~B",     0x20, _make_cube(2, lambda r, g, b: (r, g, b))),
        ("A:\\LUTS\\WAVES.C~B",    0x20, _make_cube(2, lambda r, g, b: (r, g, b), title="Waves")),
        ("A:\\LUTS\\README.TXT",   0x20, b"ignore"),
        ("A:\\LUTS\\COUPON.PDF",   0x20, b"ignore"),
        ("A:\\LUTS\\SUBDIR",       0x10, b"dir"),
        ("A:\\LUTS\\HID.CUB",      0x02, b"hidden"),
        ("A:\\LUTS\\SYS.CUB",      0x04, b"system"),
        ("A:\\LUTS\\VOL.CUB",      0x08, b"volume"),
        ("A:\\LUTS\\.ub~",         0x20, b"\x00\x05\x16\x07appledouble"),
        ("A:\\LUTS\\._01_LUT.CUB", 0x20, b"\x00\x05\x16\x07appledouble"),
        ("A:\\LUTS\\.DS_Store",    0x20, b"Bud1"),
        ("A:\\LUTS\\.hidden.c~b",  0x20, _make_cube(2, lambda r, g, b: (r, g, b))),
    ]
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader(files_full, mounted=4) == (2, 4)
    assert len(fs_ctx["handles"]) == 0
    exp_full = [
        ("Blue Architecture", "SD /LUTS/BLUEAR~1.CUB"),
        ("OrangeAndBlue",     "SD /LUTS/B~1A2B3C.UB~"),
        ("LUT1",              "SD /LUTS/LUT1.C~B"),
        ("Waves",             "SD /LUTS/WAVES.C~B"),
    ]
    for i, (want_nm, want_ds) in enumerate(exp_full):
        n_rid = r7.STR_NAME_BASE_RID + 2 + i
        d_rid = r7.STR_DESC_BASE_RID + 2 + i
        r_rid = r7.STR_RAW_NAME_BASE_RID + 2 + i
        uc.reg_write(UC_ARM_REG_R0, n_rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == want_nm, (i, _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)))
        uc.reg_write(UC_ARM_REG_R0, r_rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == want_nm, (i, _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)))
        uc.reg_write(UC_ARM_REG_R0, d_rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == want_ds, (i, _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)))
    print("  [PASS] Test 18: SD /LUTS/*.cube/.cub/.ub~/.c~b loader (retry, empty, 5 mixed, 12->10 cap, real X-E4 FAT32/exFAT full paths & dot-files)")

    # Test 19: Real X-E4 Slot 3 PrFILE2 exFAT cross-sector 2-sector scratch + 3-char prefix short-name order
    # 19a: Emulate patched 0x00e389d0 & 0x00e3af48 -> 0x00e3cd8c across a 512B sector boundary
    S3_SCRATCH_2SEC = 0x0800_9000  # 1,024 B contiguous 2-sector scratch ([0x00e82da0])
    S3_FS_TABLE     = 0x0800_A000  # PrFILE2 mount table & hash workspace ([0x00e82dac])
    uc.mem_write(0x00E8_2DA0, struct.pack("<I", S3_SCRATCH_2SEC))
    uc.mem_write(0x00E8_2DAC, struct.pack("<I", S3_FS_TABLE))
    uc.mem_write(0x00E8_2DE0, bytes(4))  # clear LBA tag
    fs0 = bytearray(0xA0)
    struct.pack_into("<H", fs0, 0x1C, 512)   # bytes_per_sector = 512
    struct.pack_into("<I", fs0, 0x30, 100)   # data_start_lba = 100
    struct.pack_into("<H", fs0, 0x48, 64)    # sectors_per_cluster = 64
    fs0[0x4B] = 3                            # fs_type = 3 (exFAT)
    uc.mem_write(S3_FS_TABLE, bytes(fs0))

    sec_pair = bytes([i & 0xFF for i in range(512)]) + bytes([(0xA0 ^ (i & 0xFF)) for i in range(512)])
    s3_io = {"read2_calls": 0, "pool_calls": 0}

    def _s3_io_hook(uc_i, addr, size, _):
        if addr == 0x00E2_51C4:
            assert uc_i.reg_read(UC_ARM_REG_R0) == 0
            assert uc_i.reg_read(UC_ARM_REG_R1) == 103
            assert uc_i.reg_read(UC_ARM_REG_R2) == 2
            dst = uc_i.reg_read(UC_ARM_REG_R3)
            assert dst == S3_SCRATCH_2SEC
            uc_i.mem_write(dst, sec_pair)
            s3_io["read2_calls"] += 1
            uc_i.reg_write(UC_ARM_REG_R0, 0)
            uc_i.reg_write(UC_ARM_REG_PC, uc_i.reg_read(UC_ARM_REG_LR))
        elif addr == 0x00E4_1F34:
            s3_io["pool_calls"] += 1
            raise AssertionError("exFAT count=2 read fell back to single-block cache pool 0x00e41f34!")

    h_s3_a = uc.hook_add(UC_HOOK_CODE, _s3_io_hook, begin=0x00E2_51C4, end=0x00E2_51C4)
    h_s3_b = uc.hook_add(UC_HOOK_CODE, _s3_io_hook, begin=0x00E4_1F34, end=0x00E4_1F34)
    uc.ctl_flush_tb()

    # Site 1: 0x00e389d0..0x00e389ec (even when caller's [fp - 0x8c] == 0!)
    FP_S3 = SP - 0x100
    uc.mem_write(FP_S3 - 0x8C, struct.pack("<I", 0))
    uc.mem_write(FP_S3 - 0x58, struct.pack("<I", 0xDEAD_BEEF))
    uc.mem_write(S3_SCRATCH_2SEC, bytes(1024))
    uc.reg_write(UC_ARM_REG_FP, FP_S3); uc.reg_write(UC_ARM_REG_SP, FP_S3 - 0xC0)
    uc.reg_write(UC_ARM_REG_R5, 0); uc.reg_write(UC_ARM_REG_R0, 103)
    uc.emu_start(r7.SLOT3_EXFAT_SCAN_SCRATCH_VA, 0x00E3_89EC, count=5000)
    assert uc.reg_read(UC_ARM_REG_R0) == S3_SCRATCH_2SEC
    assert struct.unpack("<I", uc.mem_read(FP_S3 - 0x58, 4))[0] == 0
    assert bytes(uc.mem_read(S3_SCRATCH_2SEC, 1024)) == sec_pair
    assert s3_io == {"read2_calls": 1, "pool_calls": 0}
    assert struct.unpack("<I", uc.mem_read(0x00E8_2DE0, 4))[0] == 103

    # Site 2: 0x00e3af48..0x00e3af64 on same LBA hits [0x00e82de0] tag with 0 extra reads, and re-reads on new LBA
    uc.mem_write(FP_S3 - 0x28, struct.pack("<I", 0xDEAD_BEEF))
    uc.reg_write(UC_ARM_REG_FP, FP_S3); uc.reg_write(UC_ARM_REG_SP, FP_S3 - 0xC0)
    uc.reg_write(UC_ARM_REG_R6, 0); uc.reg_write(UC_ARM_REG_R0, 103)
    uc.emu_start(r7.SLOT3_EXFAT_ATTR_SCRATCH_VA, 0x00E3_AF64, count=5000)
    assert uc.reg_read(UC_ARM_REG_R0) == S3_SCRATCH_2SEC
    assert s3_io == {"read2_calls": 1, "pool_calls": 0}
    uc.mem_write(0x00E8_2DE0, bytes(4))  # invalidate tag to force physical read from 0x00e3af48 too
    uc.mem_write(S3_SCRATCH_2SEC, bytes(1024))
    uc.reg_write(UC_ARM_REG_FP, FP_S3); uc.reg_write(UC_ARM_REG_SP, FP_S3 - 0xC0)
    uc.reg_write(UC_ARM_REG_R6, 0); uc.reg_write(UC_ARM_REG_R0, 103)
    uc.emu_start(r7.SLOT3_EXFAT_ATTR_SCRATCH_VA, 0x00E3_AF64, count=5000)
    assert uc.reg_read(UC_ARM_REG_R0) == S3_SCRATCH_2SEC
    assert bytes(uc.mem_read(S3_SCRATCH_2SEC, 1024)) == sec_pair
    assert s3_io == {"read2_calls": 2, "pool_calls": 0}
    uc.hook_del(h_s3_a); uc.hook_del(h_s3_b)

    # 19b: Emulate real Slot 3 0x00e35c90 on 10 numbered exFAT .cube files + edge cases -> feed into sd_cube_loader
    def _s3_short_name(fname: str) -> tuple[str, bytes]:
        u16 = fname.encode("utf-16le")
        nchars = len(fname)
        nents = (nchars + 14) // 15
        ebuf = bytearray(nents * 32)
        for ei in range(nents):
            ebuf[ei * 32] = 0xC1
            ch = u16[ei * 30 : (ei + 1) * 30]
            ebuf[ei * 32 + 2 : ei * 32 + 2 + len(ch)] = ch
        uc.mem_write(0x0800_6000, bytes(ebuf))
        desc = bytearray(0x20)
        struct.pack_into("<II", desc, 0, 0x0800_6000, nchars)
        struct.pack_into("<I", desc, 0x10, 0)
        uc.mem_write(0x0800_5F00, bytes(desc))
        uc.mem_write(0x0800_5F80, b" " * 16)
        uc.reg_write(UC_ARM_REG_R0, 0x0800_5F00)
        uc.reg_write(UC_ARM_REG_R1, 0x0800_5F80)
        uc.reg_write(UC_ARM_REG_R2, 0x0800_5F88)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(0x00E3_5C90, RET, count=50_000)
        raw11 = bytes(uc.mem_read(0x0800_5F80, 11))
        stem = raw11[:8].decode("latin1").rstrip(" ")
        ext = raw11[8:11].decode("latin1").rstrip(" ")
        return (f"{stem}.{ext}" if ext else stem), raw11

    real_10_specs = [
        ("01_KodaK64.cube",    "01 Kodachrome 64"),
        ("02_Portra400.cube",  "02 Portra 400"),
        ("03_Amber.cube",      "03 Kodak Amber"),
        ("04_Cine800T.cube",   "04 CineStill 800T"),
        ("05_Pro400H.cube",    "05 Fuji Pro 400H"),
        ("06_RicohPos.cube",   "06 Ricoh GR Pos"),
        ("07_RicohNeg.cube",   "07 Ricoh GR Neg"),
        ("08_ClassicNeg.cube", "08 Classic Neg"),
        ("09_Gold200.cube",    "09 Kodak Gold 200"),
        ("10_V3_500T.cube",    "10 Vision3 500T"),
    ]
    short_10 = []
    for fn, title in real_10_specs:
        sh, raw11 = _s3_short_name(fn)
        assert " " not in sh and sh.lower().endswith(".ub~"), (fn, sh)
        if fn == "03_Amber.cube":
            assert sh == "03_Amber.ub~"
        else:
            assert sh.startswith(fn[:3] + "~") and len(sh.split(".")[0]) == 8, (fn, sh)
        short_10.append((sh, title, raw11))
    assert [s.lower() for s, _, _ in short_10] == sorted(s.lower() for s, _, _ in short_10), short_10

    # Edge cases: AppleDouble dot-file, space/symbol/dot/Unicode in first 3 chars
    assert _s3_short_name("._01_KodaK64.cube")[0] == ".ub~"
    sh_sp, _ = _s3_short_name("01 Longer Space.cube")
    assert sh_sp.startswith("0~") and " " not in sh_sp, sh_sp
    sh_sym, _ = _s3_short_name("a+b+cdefgh.cube")
    assert sh_sym.startswith("a~") and "+" not in sh_sym, sh_sym
    assert _s3_short_name("a.b.cdefgh.cube")[0] == "a.ub~"
    sh_uni, _ = _s3_short_name("0胶片模拟12345.cube")
    assert sh_uni.startswith("0~"), sh_uni
    assert _s3_short_name("LUT1.cube")[0] == "LUT1.c~b"

    # Scramble directory order + inject non-hidden AppleDouble ".ub~" & "._05_Pro400H.cube", then run sd_cube_loader
    scrambled_idx = [4, 2, 9, 0, 7, 1, 8, 5, 3, 6]
    exfat_dir = [(f"A:\\LUTS\\.ub~", 0x20, b"\x00\x05\x16\x07appledouble")]
    for idx in scrambled_idx:
        sh, title, _ = short_10[idx]
        v = (idx + 1) / 16.0
        exfat_dir.append((f"A:\\LUTS\\{sh}", 0x20, _make_cube(2, lambda r, g, b, v=v: (v, g, b), title=title)))
    exfat_dir.append(("A:\\LUTS\\.ub~", 0x20, b"\x00\x05\x16\x07appledouble2"))
    uc.mem_write(SD_LOAD_STATE_VA, bytes(4))
    assert _run_loader(exfat_dir, mounted=4) == (2, 10)
    for i, (sh, want_title, _) in enumerate(short_10):
        n_rid = r7.STR_NAME_BASE_RID + 2 + i
        d_rid = r7.STR_DESC_BASE_RID + 2 + i
        uc.reg_write(UC_ARM_REG_R0, n_rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == want_title, (i, sh, _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)))
        uc.reg_write(UC_ARM_REG_R0, d_rid); uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_SP, SP); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(sd.LANG_RESOLVE_FN_VA, RET, count=1000)
        assert _read_u16_str(uc, uc.reg_read(UC_ARM_REG_R0)) == f"SD /LUTS/{sh}"
    print("  [PASS] Test 19: Real Slot 3 exFAT cross-sector 2-sector scratch (0x00e389d0/0x00e3af48) & 01_..10_ short-name ordering")
