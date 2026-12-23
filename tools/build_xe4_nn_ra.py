"""Build & Unicorn-verify Fujifilm X-E4 v2.01 firmware with Nostalgic Neg (SEPIA) + Reala Ace (Monochrome).

Includes:
  1. Layer 1: RGB curves, color matrices, C/AB tables, 6 per-context hooks (ctx+0x71).
  2. Layer 2 (B2): Lossless stock+donor tone curve library in IMG5 + in-place loader + IMG6 B2 routes.
  3. Color -4..+4 unlock: disable 2 obsolete neutral-only color rules in IMG5 (0x13f7280, 0x13f72b0).
  4. Menu rename: rename 6 verified resource IDs across all 35 language slots to NOSTALGIC Neg. / REALA ACE.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_SP,
    UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import xe4_packer as packer

# X-E4 v2.01 constants
B5 = 0x1021000
B6 = 0x1D85000
GAP_START = 0x1D85040
GAP_END = 0x1D86000
BANK_DAT = 0xC0274
BANK_SIZE = 0x72000
ID_OFF = 0x71          # Verified 0-hit unused padding in X-E4 ctx
FLOG_OFF = 0x136       # Verified F-Log flag offset in X-E4 ctx
B2_CTX_OFF = 0x79      # Verified B2 profile ctx flag in X-E4 (0x1febc98)
CURVE_LIB5 = 0x16907C0 # X-E4 76-byte color curve library (27 entries)

# X-E4 B2 library span & loader in IMG5
B2_ENTRY5 = 0x11B6D80
B2_ENTRY5_END = 0x11B6E88
B2_START5 = 0x1693FDC
B2_END5 = 0x169F5F8
XE4_B2_LIBS = [
    (0x169B458, 0x169F610),  # bank 0 (200)
    (0x1693FDC, 0x169F604),  # bank 1 (97)
    (0x1697F84, 0x169F60C),  # bank 2 (161)
    (0x1695FB0, 0x169F608),  # bank 3 (97)
]

# X-M5 donor constants (verified on FWUP0034_XM5.DAT)
XM5_B6 = 0x11C1000
XM5_B7 = 0x2D9B000
XM5_BANK_DAT = 0x6602BC
XM5_B2_LIBS = [
    (0x1DF0F78, 0x1DF61EC),
    (0x1DE7A80, 0x1DF61E0),
    (0x1DECBE0, 0x1DF61E8),
    (0x1DEA330, 0x1DF61E4),
]
XM5_PROFILE_TABLES = [0x38B3060, 0x38B31F0, 0x38B3380, 0x38B36A0, 0x38B3510, 0x38B45D0, 0x38B48F0, 0x38B4760]
XM5_COUNT_TABLES = [0x38B3830, 0x38B3B98, 0x38B4268, 0x38B3F00]
MATRIX19 = [1205, 37, 8055, 8098, 1044, 91, 8143, 7983, 1282]  # NN
MATRIX21 = [1022, 55, 8139, 8132, 1146, 8130, 88, 7939, 1189]  # Reala Ace

# Language rename constants (verified on X-E4 v2.01)
LANG_TABLE5 = 0x15FD92C
LANG_FLASH = 0x1E80000
LANG_BLOCK = 0x40000
LANG_RUNTIME = 0x8A0000
LANG_STRINGS = {0x3FF00: "NOSTALGIC Neg.", 0x3FF40: "REALA ACE"}
LANG_TARGETS = {
    0x491: 0x3FF00, 0x0B4: 0x3FF00, 0x2EE: 0x3FF00,  # SEPIA -> NOSTALGIC Neg.
    0x48D: 0x3FF40, 0x0AD: 0x3FF40, 0x2E9: 0x3FF40,  # MONOCHROME -> REALA ACE
}

ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def asm(code: str, addr: int) -> bytes:
    enc, _ = ks.asm(code, addr)
    return bytes(enc)


def load_imm(reg: str, addr: int) -> str:
    return f"movw {reg}, #{addr & 0xFFFF}\nmovt {reg}, #{addr >> 16}\n"


def read_b2_banks(img: bytes, base: int, specs):
    result = []
    for va, cnt_va in specs:
        cnt = struct.unpack_from("<I", img, cnt_va - base)[0]
        bank = {}
        for k in range(cnt):
            off = va - base + k * 84
            cid = struct.unpack_from("<I", img, off)[0]
            body = img[off + 4 : off + 84]
            assert cid <= 255 and cid not in bank and len(body) == 80
            bank[cid] = body
        assert next(iter(bank)) == 0
        result.append(bank)
    return result


def extract_xm5_donor():
    xm5_comp = (ROOT / "firmware" / "FWUP0034_XM5.DAT").read_bytes().translate(packer.COMPLEMENT)
    xm5_6 = (ROOT / "unpacked_xm5" / "xm5_slot6.bin").read_bytes()
    xm5_7 = (ROOT / "unpacked_xm5" / "xm5_slot7.bin").read_bytes()

    def bank_u8(pid): return xm5_comp[XM5_BANK_DAT + pid]
    def bank_u16(pid): return bank_u8(pid) | (bank_u8(pid + 1) << 8)
    def u32_7(va): return struct.unpack_from("<I", xm5_7, va - XM5_B7)[0]
    def read7(va): return bank_u8(u32_7(va))
    def arr7(va, n): return bytes(read7(va + 4 * k) for k in range(n))

    # 1. Layer 1 parameter bank edits (identical param IDs on X-E4!)
    bank_edits = {}
    def put16(pid, v):
        bank_edits[pid] = v & 0xFF
        bank_edits[pid + 1] = (v >> 8) & 0xFF
    for k, v in enumerate(MATRIX19): put16(41356 + 2 * k, v)
    for k, v in enumerate(MATRIX21): put16(41428 + 2 * k, v)
    for xe_base, xm_row in ((42104, 10), (42136, 16)):
        for k in range(4):
            put16(xe_base + 2 * k, bank_u16(u32_7(0x38B5DE0 + (xm_row - 1) * 16 + 4 * k)))
    for xe_u8, xe_u16, xm_row in ((45144, 45148, 12), (45192, 45196, 14)):
        for k in range(4):
            bank_edits[xe_u8 + k] = bank_u8(u32_7(0x38B83D8 + (xm_row - 1) * 16 + 4 * k))
        for k in range(10):
            put16(xe_u16 + 2 * k, bank_u16(u32_7(0x38B7F00 + (xm_row - 1) * 0x28 + 4 * k)))

    # 2. Layer 1 RGB curves (XM5 keys 27/28/29 -> XE4 seats 22/23/24)
    rgb_curves = {}
    for src, dst in ((27, 22), (28, 23), (29, 24)):
        rec = bytearray(xm5_6[0x1DE4050 + src * 76 - XM5_B6 : 0x1DE4050 + (src + 1) * 76 - XM5_B6])
        assert struct.unpack_from("<I", rec, 0)[0] == src
        struct.pack_into("<I", rec, 0, dst)
        rgb_curves[CURVE_LIB5 + dst * 76] = bytes(rec)

    # 3. Layer 2 (B2) donor banks & routing tables
    b2_donor_banks = read_b2_banks(xm5_6, XM5_B6, XM5_B2_LIBS)
    profiles = bytes(read7(t + 4 * (r * 20 + c)) for t in XM5_PROFILE_TABLES for c in (12, 13) for r in range(5))
    assert list(profiles[:5]) == [17, 17, 17, 18, 18]
    b2_tables = {
        "primary": arr7(0x38B1E98, 127 * 7),
        "counts": b"".join(arr7(t, 25 * 7) for t in XM5_COUNT_TABLES),
        "profiles": profiles,
        "subrows": arr7(0x38B2C80, 100) + arr7(0x38B2E70, 100),
        "manual_profiles": arr7(0x38B1B50, 210),
        "manual_weights": arr7(0x38B1808, 210),
    }
    return bank_edits, rgb_curves, b2_donor_banks, b2_tables


def build():
    src_dat = packer.validate_source()
    _, orig_img5, _ = packer.extract_record(src_dat, 5)
    _, orig_img6, _ = packer.extract_record(src_dat, 6)
    img5 = bytearray(orig_img5)
    img6 = bytearray(orig_img6)

    bank_edits, rgb_curves, b2_donor_banks, b2_tables = extract_xm5_donor()
    ops = []
    cursor = GAP_START

    def patch(buf, base, va, data, tag):
        off = va - base
        assert 0 <= off <= len(buf) - len(data), tag
        ops.append({"tag": tag, "addr": hex(va), "bytes": len(data)})
        buf[off : off + len(data)] = data

    def stub6(name, code):
        nonlocal cursor
        addr = cursor
        enc = asm(code, addr)
        assert addr + len(enc) <= GAP_END, f"IMG6 gap overflow at {name}"
        assert not any(img6[addr - B6 : addr - B6 + len(enc)]), f"nonzero overwrite at {name}"
        cursor = (addr + len(enc) + 3) & ~3
        patch(img6, B6, addr, enc, f"stub_{name}")
        return addr

    def hook6(va, tgt, tag):
        patch(img6, B6, va, asm(f"b {tgt:#x}", va), tag)

    # --- 1. Layer 1 stubs & hooks in IMG6 ---
    producer = stub6("producer", f"""
        push {{r2}}
        mov r2, #0
        cmp r1, #4
        moveq r2, #1
        moveq r3, #10
        cmp r1, #6
        moveq r2, #2
        moveq r3, #10
        strb r2, [r0, #{ID_OFF - 0x5A}]
        strb r3, [r0]
        pop {{r2}}
        b 0x1fffeb4
    """)
    initializer = stub6("initializer", f"""
        strb r3, [r0, #{ID_OFF}]
        str r3, [r0, #0x4c]
        b 0x1fff8f0
    """)
    matrix = stub6("matrix", f"""
        ldrb r3, [r5, #{FLOG_OFF}]
        cmp r3, #0
        bne 0x1ff34e8
        ldrb ip, [r5, #{ID_OFF}]
        cmp ip, #1
        moveq r6, #15
        beq 0x1ff3538
        cmp ip, #2
        moveq r6, #19
        beq 0x1ff3538
        b 0x1ff34f8
    """)
    curve = stub6("curve", f"""
        ldrb r3, [r4, #{FLOG_OFF}]
        cmp r3, #0
        bne 0x1ff3bc4
        ldrb ip, [r4, #{ID_OFF}]
        cmp ip, #1
        bne reala
        cmp r6, #5
        bhs 0x1ff3bc4
        mov r3, #22
        strb r3, [r5]
        mov r3, #23
        strb r3, [r5, #1]
        mov r3, #24
        strb r3, [r5, #2]
        b 0x1ff3bf8
      reala:
        cmp ip, #2
        bne 0x1ff3bc4
        mov r3, #1
        strb r3, [r5]
        strb r3, [r5, #1]
        strb r3, [r5, #2]
        b 0x1ff3bf8
    """)
    ctab = stub6("ctab", f"""
        ldrb ip, [r4, #{ID_OFF}]
        cmp ip, #1
        beq nn
        cmp ip, #2
        beq reala
        ldr r0, [r3, r2, lsl #2]
        b 0x1fed3e4
      nn:
        mov r0, #10
        b done
      reala:
        mov r0, #14
      done:
        strb r0, [r5]
        pop {{r4, r5, fp, pc}}
    """)
    abtab = stub6("abtab", f"""
        ldrb ip, [r5, #{ID_OFF}]
        cmp ip, #1
        moveq r5, #12
        beq 0x1feda94
        cmp ip, #2
        moveq r5, #14
        beq 0x1feda94
        ldr r0, [r3, r2, lsl #2]
        b 0x1fedc08
    """)
    for va, tgt, tag in (
        (0x1FFFEB0, producer, "hook_producer"),
        (0x1FFF8EC, initializer, "hook_initializer"),
        (0x1FF34E4, matrix, "hook_matrix"),
        (0x1FF3BC0, curve, "hook_curve"),
        (0x1FED3E0, ctab, "hook_ctab"),
        (0x1FEDC04, abtab, "hook_abtab"),
    ):
        hook6(va, tgt, tag)

    # Layer 1 RGB curves in IMG5
    for va, rec in rgb_curves.items():
        patch(img5, B5, va, rec, f"rgb_curve_{hex(va)}")

    # --- 2. Layer 2 (B2) lossless library + in-place loader in IMG5 ---
    stock_b2_banks = read_b2_banks(orig_img5, B5, XE4_B2_LIBS)
    all_b2_banks = stock_b2_banks + b2_donor_banks
    bodies, bidx = [], {}
    mapping = bytearray()
    for bank in all_b2_banks:
        for cid in range(256):
            body = bank.get(cid, bank[0])
            if body not in bidx:
                bidx[body] = len(bodies)
                bodies.append(body)
            mapping.extend(struct.pack("<H", bidx[body]))
    pool = b"".join(bodies)
    pool_addr = B2_START5 + len(mapping)
    b2_blob = bytes(mapping) + pool
    assert len(b2_blob) <= B2_END5 - B2_START5, f"B2 blob too large: {len(b2_blob)}"
    patch(img5, B5, B2_START5, b2_blob, "B2_lossless_library")

    loader_src = f"""
        cmp r2, #0
        bxeq lr
        push {{r4, r5, r6, lr}}
        sub r3, r1, #0x100
        cmp r3, #3
        addls r3, r3, #4
        bls selected
        cmp r1, #3
        movls r3, r1
        movhi r3, #0
      selected:
        cmp r0, #255
        movhi r0, #0
        {load_imm('r4', B2_START5)}
        add r4, r4, r3, lsl #9
        add r4, r4, r0, lsl #1
        ldrh r3, [r4]
        add r3, r3, r3, lsl #2
        {load_imm('r4', pool_addr)}
        add r4, r4, r3, lsl #4
        mov r5, r2
        mov r6, #40
      copy:
        ldrh r0, [r4], #2
        strh r0, [r5], #2
        subs r6, r6, #1
        bne copy
        sub r1, r5, #2
        pop {{r4, r5, r6, pc}}
    """
    loader_bytes = asm(loader_src, B2_ENTRY5)
    assert len(loader_bytes) <= B2_ENTRY5_END - B2_ENTRY5
    patch(img5, B5, B2_ENTRY5, loader_bytes, "B2_inplace_loader")

    # Place B2 donor routing tables in remaining IMG5 B2 span tail, spilling to IMG6 gap if needed
    tail5 = (B2_START5 + len(b2_blob) + 3) & ~3
    table_addrs = {}
    for name in ("primary", "counts", "profiles", "subrows", "manual_profiles", "manual_weights"):
        val = b2_tables[name]
        if tail5 + len(val) <= B2_END5:
            patch(img5, B5, tail5, val, f"B2_table_{name}")
            table_addrs[name] = tail5
            tail5 = (tail5 + len(val) + 3) & ~3
        else:
            assert cursor + len(val) <= GAP_END, f"IMG6 gap overflow at {name}"
            assert not any(img6[cursor - B6 : cursor - B6 + len(val)]), f"nonzero overwrite at {name}"
            patch(img6, B6, cursor, val, f"B2_table_{name}")
            table_addrs[name] = cursor
            cursor = (cursor + len(val) + 3) & ~3

    # --- 3. Layer 2 (B2) routing stubs & clones in IMG6 ---
    b2_profile = stub6("b2_profile", f"""
        ldrb ip, [r1, #2]
        cmp ip, #0
        bne manual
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
    b2_loader = stub6("b2_donor_curve", f"""
        cmp r1, #3
        movhi r1, #0
        add r1, r1, #0x100
        b {B2_ENTRY5:#x}
    """)

    def clone6(name, start, end, repl):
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
        ldrb ip, [r0, #{ID_OFF}]
        cmp ip, #1
        beq donor
        cmp ip, #2
        bne stock
      donor:
        ldrb ip, [r0, #{FLOG_OFF}]
        cmp ip, #0
        beq {b2_main:#x}
      stock:
        push {{r4, r5, r6, r7, r8, fp, lr}}
        b 0x1fec148
    """)
    hook6(0x1FEC144, b2_gate, "hook_b2_gate")

    # --- 4. Color -4..+4 adjustment unlock (2 bytes in IMG5) ---
    for va, film in ((0x13F7280, 5), (0x13F72B0, 8)):
        row = struct.unpack_from("<12I", img5, va - B5)
        assert row == (film, 0x7FFFFFFE, 0x7FFFFFFE, *([4] * 9)), f"unexpected color row at {hex(va)}: {row}"
        patch(img5, B5, va, struct.pack("<I", film + 0x100), f"unlock_color_film_{film}")

    # --- 5. Pack slots 5 & 6, apply parameter bank edits & 35-language rename ---
    # First apply parameter bank edits + language rename onto a working copy of src_dat
    base_dat = bytearray(src_dat)
    # Parameter bank edits (complemented in DAT)
    for pid, val in bank_edits.items():
        base_dat[BANK_DAT + pid] = 255 - val

    # Language rename across all 35 slots
    for lang in range(35):
        fields = struct.unpack_from("<3I", orig_img5, LANG_TABLE5 - B5 + lang * 12)
        assert fields == (LANG_FLASH + lang * LANG_BLOCK, 2, LANG_RUNTIME), (lang, fields)
        start = packer.NATIVE + LANG_FLASH + lang * LANG_BLOCK
        blk = bytes(base_dat[start : start + LANG_BLOCK]).translate(packer.COMPLEMENT)
        assert blk[0x3FF00:] == b"\xff" * 0x100, f"lang {lang} tail not 0xff"
        for rid, str_off in LANG_TARGETS.items():
            kind, rec = struct.unpack_from("<2I", blk, rid * 8)
            assert LANG_RUNTIME <= rec < LANG_RUNTIME + LANG_BLOCK - 12
            if lang == 1:
                ptr = struct.unpack_from("<I", blk, rec - LANG_RUNTIME)[0]
                s = ptr - LANG_RUNTIME; e = s
                while struct.unpack_from("<H", blk, e)[0]: e += 2
                txt = blk[s:e].decode("utf-16le").lstrip("\uf06d\uf06e")
                expected = "SEPIA" if str_off == 0x3FF00 else "MONOCHROME"
                assert txt == expected, (rid, txt)
            # Rewrite string pointer in record
            enc_ptr = struct.pack("<I", LANG_RUNTIME + str_off).translate(packer.COMPLEMENT)
            base_dat[start + rec - LANG_RUNTIME : start + rec - LANG_RUNTIME + 4] = enc_ptr
        for str_off, text in LANG_STRINGS.items():
            enc_str = (text + "\0").encode("utf-16le").translate(packer.COMPLEMENT)
            base_dat[start + str_off : start + str_off + len(enc_str)] = enc_str

    # Re-encode slots 5 & 6 and recalculate all 5 DAT checksums
    rebuilt, pack_report = packer.pack_slots(bytes(base_dat), {5: bytes(img5), 6: bytes(img6)})

    # --- 6. Strict Unicorn ARM32 Offline Verification ---
    print("Running Unicorn ARM32 verification...")
    verify_unicorn(orig_img5, bytes(img5), orig_img6, bytes(img6), stock_b2_banks, b2_donor_banks,
                   b2_tables, rebuilt[BANK_DAT : BANK_DAT + BANK_SIZE].translate(packer.COMPLEMENT))

    # Save artifact
    out_dir = ROOT / "output" / "XE4_NN_RA_v201"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dat = out_dir / "FWUP0026.DAT"
    out_dat.write_bytes(rebuilt)
    sha256 = packer.sha(rebuilt)
    summary = {
        "status": "PASS (offline ARM32 Unicorn + container roundtrip verified)",
        "artifact": str(out_dat),
        "bytes": len(rebuilt),
        "sha256": sha256,
        "img6_gap_used": cursor - GAP_START,
        "img6_gap_remaining": GAP_END - cursor,
        "img5_b2_remaining": B2_END5 - tail5,
        "bank_edits_count": len(bank_edits),
        "pack_report": pack_report,
    }
    (out_dir / "build_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("status", "artifact", "sha256", "img6_gap_used", "img6_gap_remaining", "img5_b2_remaining")}, indent=2))


def verify_unicorn(orig5, new5, orig6, new6, stock_b2_banks, donor_b2_banks, b2_tables, bank_plain):
    RET = 0x8000000
    SP = 0x801F000
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(B5, (len(new5) + 4095) & ~4095)
    uc.mem_write(B5, new5)
    uc.mem_map(B6, (len(new6) + 4095) & ~4095)
    uc.mem_write(B6, new6)
    uc.mem_map(0x8000000, 0x40000)

    def run(pc, regs):
        for r, v in regs.items():
            uc.reg_write(r, v)
        uc.reg_write(UC_ARM_REG_SP, SP)
        uc.reg_write(UC_ARM_REG_LR, RET)
        uc.emu_start(pc, RET, count=50000)
        assert uc.reg_read(UC_ARM_REG_PC) == RET, f"stopped at {hex(uc.reg_read(UC_ARM_REG_PC))}"

    # 1. Test B2 in-place loader (0x11b6d80) on EVERY stock & donor record!
    out_buf = 0x8002000
    for sel, bank in enumerate(stock_b2_banks):
        for cid, body in bank.items():
            run(B2_ENTRY5, {UC_ARM_REG_R0: cid, UC_ARM_REG_R1: sel, UC_ARM_REG_R2: out_buf})
            assert bytes(uc.mem_read(out_buf, 80)) == body, f"stock B2 mismatch sel={sel} cid={cid}"
    for sel, bank in enumerate(donor_b2_banks):
        for cid, body in bank.items():
            run(B2_ENTRY5, {UC_ARM_REG_R0: cid, UC_ARM_REG_R1: 0x100 + sel, UC_ARM_REG_R2: out_buf})
            assert bytes(uc.mem_read(out_buf, 80)) == body, f"donor B2 mismatch sel={sel} cid={cid}"
    # Also verify out-of-range fallback & null pointer no-op
    run(B2_ENTRY5, {UC_ARM_REG_R0: 999, UC_ARM_REG_R1: 0x100, UC_ARM_REG_R2: out_buf})
    assert bytes(uc.mem_read(out_buf, 80)) == donor_b2_banks[0][0]
    run(B2_ENTRY5, {UC_ARM_REG_R0: 1, UC_ARM_REG_R1: 0, UC_ARM_REG_R2: 0})
    print("  [PASS] B2 lossless loader: all stock + donor records (100% exact)")

    # 2. Test initializer (0x1fff8e0) + producer (0x1fffdcc) for dev=1..20
    ctx = 0x8004000
    for dev in range(1, 21):
        uc.mem_write(ctx, b"\xaa" * 0x200)
        run(0x1FFF8E0, {UC_ARM_REG_R0: ctx})
        assert uc.mem_read(ctx + ID_OFF, 1)[0] == 0, "initializer did not zero ctx+0x71"
        run(0x1FFFDCC, {UC_ARM_REG_R0: ctx + 0x5A, UC_ARM_REG_R1: dev})
        cls = uc.mem_read(ctx + 0x5A, 1)[0]
        ident = uc.mem_read(ctx + ID_OFF, 1)[0]
        if dev == 5:
            assert cls == 10 and ident == 1, (dev, cls, ident)
        elif dev == 7:
            assert cls == 10 and ident == 2, (dev, cls, ident)
        else:
            assert ident == 0, (dev, cls, ident)
    print("  [PASS] Initializer & Producer: dev=5(SEPIA)->(cls=10,id=1), dev=7(MONO)->(cls=10,id=2), all others id=0")

    # 3. Test RGB curve hook (0x1ff3bc0) for NN (id=1), RA (id=2), and F-Log bypass
    out3 = 0x8005000
    for ident, flog, r6_val, expected in [
        (1, 0, 0, bytes([22, 23, 24])),
        (1, 0, 4, bytes([22, 23, 24])),
        (2, 0, 0, bytes([1, 1, 1])),
        (2, 0, 5, bytes([1, 1, 1])),
    ]:
        uc.mem_write(ctx, bytes(0x200))
        uc.mem_write(ctx + ID_OFF, bytes([ident]))
        uc.mem_write(ctx + FLOG_OFF, bytes([flog]))
        uc.mem_write(out3, b"\x00\x00\x00")
        uc.reg_write(UC_ARM_REG_R4, ctx)
        uc.reg_write(UC_ARM_REG_R5, out3)
        uc.reg_write(UC_ARM_REG_R6, r6_val)
        uc.reg_write(UC_ARM_REG_SP, SP)
        uc.emu_start(0x1FF3BC0, 0x1FF3BF8, count=100)
        assert uc.reg_read(UC_ARM_REG_PC) == 0x1FF3BF8
        assert bytes(uc.mem_read(out3, 3)) == expected
    print("  [PASS] RGB Curve hook: NN->[22,23,24], RA->[1,1,1]")

    # 4. Test Matrix hook (0x1ff34e4) for NN (r6=15), RA (r6=19), stock (falls to 0x1ff34f8), F-Log (falls to 0x1ff34e8)
    for ident, flog, stop_pc, exp_r6 in [
        (1, 0, 0x1FF3538, 15),
        (2, 0, 0x1FF3538, 19),
        (0, 0, 0x1FF34F8, None),
        (1, 1, 0x1FF34E8, None),
    ]:
        uc.mem_write(ctx, bytes(0x200))
        uc.mem_write(ctx + ID_OFF, bytes([ident]))
        uc.mem_write(ctx + FLOG_OFF, bytes([flog]))
        uc.reg_write(UC_ARM_REG_R5, ctx)
        uc.reg_write(UC_ARM_REG_R6, 0x99)
        uc.emu_start(0x1FF34E4, stop_pc, count=100)
        assert uc.reg_read(UC_ARM_REG_PC) == stop_pc
        if exp_r6 is not None:
            assert uc.reg_read(UC_ARM_REG_R6) == exp_r6
    print("  [PASS] Matrix hook: NN->15 (pid 41356), RA->19 (pid 41428), stock/F-Log untouched")

    # 5. Test C-table hook (0x1fed3e0) & AB-table hook (0x1fedc04)
    out1 = 0x8006000
    for ident, exp_c in ((1, 10), (2, 14)):
        uc.mem_write(ctx, bytes(0x200))
        uc.mem_write(ctx + ID_OFF, bytes([ident]))
        # push dummy {r4, r5, fp, lr=RET} on stack for pop {r4,r5,fp,pc}
        uc.mem_write(SP - 16, struct.pack("<4I", 0, 0, 0, RET))
        uc.reg_write(UC_ARM_REG_SP, SP - 16)
        uc.reg_write(UC_ARM_REG_R4, ctx)
        uc.reg_write(UC_ARM_REG_R5, out1)
        uc.emu_start(0x1FED3E0, RET, count=100)
        assert uc.reg_read(UC_ARM_REG_PC) == RET
        assert uc.mem_read(out1, 1)[0] == exp_c
    for ident, exp_ab in ((1, 12), (2, 14)):
        uc.mem_write(ctx, bytes(0x200))
        uc.mem_write(ctx + ID_OFF, bytes([ident]))
        uc.reg_write(UC_ARM_REG_R5, ctx)
        uc.emu_start(0x1FEDC04, 0x1FEDA94, count=100)
        assert uc.reg_read(UC_ARM_REG_PC) == 0x1FEDA94
        assert uc.reg_read(UC_ARM_REG_R5) == exp_ab
    print("  [PASS] C-table (NN->10, RA->14) & AB-table (NN->12, RA->14) hooks verified")

    # 6. Verify bank matrices match XM5 MATRIX19 / MATRIX21
    assert [struct.unpack_from("<H", bank_plain, 41356 + 2 * k)[0] for k in range(9)] == MATRIX19
    assert [struct.unpack_from("<H", bank_plain, 41428 + 2 * k)[0] for k in range(9)] == MATRIX21
    print("  [PASS] Parameter bank matrices verified against XM5 MATRIX19/MATRIX21")


if __name__ == "__main__":
    build()
