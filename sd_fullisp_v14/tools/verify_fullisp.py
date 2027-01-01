"""Independent replay for X-E4 v2.01 HYB2 r7 against X-M5 ARM64 donor & stock baseline."""
from __future__ import annotations

import hashlib
import struct
import zlib
from collections import Counter
from itertools import product

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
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
    UC_ARM_REG_SP,
)

import isp_overlay as ov
import r7_layout as r7
from isp_overlay import (
    ACTIVE_MOVIE_SLOT_VA,
    ACTIVE_RAW_SLOT_VA,
    ACTIVE_STILL_SLOT_VA,
    B5,
    B6,
    B7,
    B2_REF,
    CUSTOM_LUT_COUNT_VA,
    FLOG_OFF,
    HYB2_STUB_BASE,
    ID_OFF,
    LAST_LV_SLOT_VA,
    M1_SHA,
    ROOT,
    SD_LUT_POOL_VA,
    SLOT_A_BASE,
    old,
    packer,
    sd,
    sdb,
    sha,
)

RET = 0x0800_0000
SP = RET + 0x1F000
ctx = RET + 0x4000
inp = RET + 0x6000
out = RET + 0x8000
P = RET + 0x20000


def word(b: bytes) -> int:
    return struct.unpack("<I", b)[0]


def _make_sd_test_luts() -> tuple[bytes, bytes]:
    l1 = ov.lut_tools.make_rb_swap_test_lut16()
    l2 = bytearray(ov.lut_tools.make_identity_lut16())
    # Make L2 distinct from identity & L1
    struct.pack_into("<H", l2, 0, 123)
    return l1, bytes(l2)


class Replay:
    def __init__(self, images: dict[int, bytes], bank: bytes, block: bytes = b"", sd_count: int = 0):
        self.u = u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(RET, 0xA0000)
        for slot, addr in [(5, B5), (6, B6)]:
            v = images[slot]
            u.mem_map(addr, (len(v) + 4095) & ~4095)
            u.mem_write(addr, v)
        u.mem_map(0x00E8_0000, 0x000A_0000)  # CTRL + SLOT_A + SD_LUT_POOL + SD_SCRATCH
        u.mem_map(0x01A7_0000, 0x0000_1000)  # MODE_FLAG_VA (0x01a70054)
        u.mem_map(0x01AE_E000, 0x0000_1000)  # PLAYBACK_STATE_VA (0x01aeea58)
        u.mem_map(0x01A4_E000, 0x0000_3000)  # C1..C7 library record blocks (LUT-slot shadow tail)
        u.mem_map(0x01AF_3000, 0x0000_1000)  # custom-setting manager (cur lib 0x01AF3DA1 = 0 -> C1)
        u.mem_write(r7.PLAYBACK_STATE_VA, struct.pack("<H", 0x02DF))  # Still mode
        u.mem_write(r7.CTRL_BASE_VA, bytes(r7.CTRL_SIZE))
        if block:
            u.mem_write(SLOT_A_BASE, block)
        if sd_count:
            u.mem_write(CUSTOM_LUT_COUNT_VA, struct.pack("<I", sd_count))
            l1, l2 = _make_sd_test_luts()
            u.mem_write(SD_LUT_POOL_VA, l1)
            u.mem_write(SD_LUT_POOL_VA + 0x8000, l2)
        u.mem_map(0x0170_0000, 0x0005_0000)
        u.mem_write(0x0173_A9A0, struct.pack("<I", P))
        u.mem_write(P, bank)
        u.mem_map(0x026A_0000, 0x0002_0000)

    def run(self, va: int, *args: int, stop: int = RET) -> int:
        u = self.u
        for r, x in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            u.reg_write(r, x)
        u.reg_write(UC_ARM_REG_SP, SP)
        u.reg_write(UC_ARM_REG_LR, RET)
        try:
            u.emu_start(va, stop, count=50000)
        except Exception:
            print("Unicorn at", hex(u.reg_read(UC_ARM_REG_PC)), "from", hex(va), args)
            raise
        assert u.reg_read(UC_ARM_REG_PC) == stop, (hex(va), hex(u.reg_read(UC_ARM_REG_PC)))
        return u.reg_read(UC_ARM_REG_R0)

    def event(self, key: int, sid: int = 0x42D) -> int:
        self.run(sd.SEND_EVENT_VA, 0x31, sid, key, stop=sd.SEND_EVENT_VA + 4)
        val = self.u.reg_read(UC_ARM_REG_R2)
        slot_va = ACTIVE_MOVIE_SLOT_VA if sid in (0x430, 0x433) else ACTIVE_STILL_SLOT_VA
        active = word(self.u.mem_read(slot_va, 4))
        assert (val, active) == ((12, key - 24) if 25 <= key <= 28 else (key, 0)), (sid, key, val, active)
        return val

    def init(self, dev: int, c: int = ctx, ident: int = 0, flog: int = 0) -> None:
        u = self.u
        u.mem_write(c, bytes(0x400))
        u.mem_write(c + ID_OFF, b"\x9b")
        self.run(0x1FFF8E0, c)
        assert u.mem_read(c + ID_OFF, 1) == b"\0"
        u.mem_write(c + 0x59, b"\x01")
        self.run(0x2000300, c, dev)
        assert u.mem_read(c + ID_OFF, 1)[0] == ident, (dev, ident, u.mem_read(c + ID_OFF, 1))
        if ident:
            assert u.mem_read(c + 0x5A, 1)[0] == (10 if ident <= 2 else 6)
        u.mem_write(c + FLOG_OFF, bytes([flog]))

    def choose(self, key: int, c: int = ctx, sid: int = 0x42D) -> None:
        translated = self.event(key, sid)
        dev = self.run(0x1142AE4, sid, translated, 0, 3)
        assert dev == 11
        self.u.mem_write(r7.MODE_FLAG_VA, bytes([0x2D if sid in (0x430, 0x433) else 0x00]))
        self.init(dev, c, key - 24 if 25 <= key <= 28 else 0)

    def route(self, sel: int, c: int = ctx, orig: int = 1) -> bytes:
        u = self.u
        u.reg_write(UC_ARM_REG_R4, c)
        u.reg_write(UC_ARM_REG_R5, orig)
        u.reg_write(UC_ARM_REG_R6, 99)
        u.reg_write(UC_ARM_REG_FP, SP + 0x80)
        u.mem_write(SP + 0x10, bytes(4))
        u.mem_write(SP + 0xC, struct.pack("<I", out))
        self.run(0x1FF2010, stop=0x1FF2058)
        assert u.reg_read(UC_ARM_REG_R6) == sel, (sel, u.reg_read(UC_ARM_REG_R6))
        address = word(u.mem_read(0x26BE2C8, 4))
        if sel < 2:
            expected = sd.STOCK_LUT0_VA + sel * 32768
        elif sel < 4:
            expected = SLOT_A_BASE + (sel - 2) * 32768
        else:
            expected = SD_LUT_POOL_VA + (sel - 4) * 32768
        assert address == expected, (hex(address), hex(expected))
        return bytes(u.mem_read(address, 32768))

    def read_result(self, va: int, size: int, *args: int) -> bytes:
        u = self.u
        u.mem_write(out - 16, b"\xa5" * (size + 32))
        self.run(va, *args)
        data = bytes(u.mem_read(out - 16, size + 32))
        assert data[:16] == data[-16:] == b"\xa5" * 16, hex(va)
        return data[16:-16]

    def first(self, c: int = ctx, row: int = 0, col: int = 0):
        return (
            self.read_result(0x1FF34B0, 20, out, c),
            self.read_result(0x1FED504, 0x100, c, out),
            self.read_result(0x1FEDA0C, 0x80, c, out),
            self.read_result(0x1FF4028, 196, c, row, col, out),
        )

    def tone(self, row: int, col: int, manual: int, sel: int, c: int = ctx) -> bytes:
        self.u.mem_write(inp, bytes((row, col, manual, sel)))
        return self.read_result(0x1FEC144, 80, c, inp, out)


def verify_lut_copies(q: Replay, slot: bytes, counts: Counter) -> None:
    u = q.u
    l1, l2 = _make_sd_test_luts()
    expected_map = {
        25: slot[0:32768],
        26: slot[32768:65536],
        27: l1,
        28: l2,
    }
    for key in (25, 26, 27, 28):
        q.choose(key)
        expect = expected_map[key]
        q.choose(12, ctx + 0x500)
        for still in (False, True):
            buf = 0x26AE2C8 + 32768 * int(still)
            tag = out + 0x800
            desc = tag + (0x1800 if still else 0x3AC)
            u.mem_write(tag, bytes(0x2000))
            u.mem_write(buf, b"\xa5" * 32768)
            u.mem_write(ctx + (0x42 if still else 0x20), b"\0")
            u.reg_write(UC_ARM_REG_R4, ctx)
            u.reg_write(UC_ARM_REG_R5, tag)
            u.reg_write(UC_ARM_REG_R6, desc)
            u.reg_write(UC_ARM_REG_R7, desc)
            q.run(0x1FE73F8 if still else 0x1FE70A0, stop=0x1FE741C if still else 0x1FE70D8)
            assert u.mem_read(tag + (0x152F if still else 0x3AC), 1) == b"\1"
            assert word(u.mem_read(desc + (0x24 if still else 0x28), 4)) == buf
            assert bytes(u.mem_read(buf, 32768)) == expect, (key, still)
            counts["full_lv_still_lut_copy"] += 1
    print("[PASS] NN/RA (SLOT_A) and L1/L2 (SD_LUT_POOL) copied byte-exact into both 32 KiB ISP buffers")


def verify_modes(q: Replay, z, counts: Counter, syms: dict[str, int]) -> str:
    def set_pair(a: int, b: int, n: int) -> None:
        u.mem_write(ctx + a, bytes([n]))
        z.u.mem_write(z.ctx + b, struct.pack("<I", n))

    def start(key: int) -> None:
        q.choose(key)
        z.context(0, 0, 0)
        z.run(0x338059C, z.ctx, key - 4)
        for a, b, n in ((0x48, 0xF4, 1), (0x51, 0x10C, 2), (0x53, 0x114, 8), (0x54, 0x118, 8), (0x5D, 0x13C, 4)):
            set_pair(a, b, n)
        z.u.mem_write(z.ctx + 0x124, struct.pack("<II", 18, 18))

    def forced(name: str, offset: int) -> int:
        u.mem_write(ctx + offset, b"\0")
        u.reg_write(UC_ARM_REG_R4, ctx)
        q.run(syms[name])
        return u.mem_read(ctx + offset, 1)[0]

    u = q.u
    digest = hashlib.sha256()
    for key in (25, 26):
        for scene, effect in product(range(52), range(19)):
            start(key)
            set_pair(0x4A, 0xFC, scene)
            set_pair(0x4B, 0x100, effect)
            tag = (key, scene, effect)
            sel = z.lut(0)[0]
            assert z.lut(1)[0] == sel, tag
            q.route(sel)
            assert q.run(0x1FF2580, ctx, 0) == q.run(0x1FF2580, ctx, 1) == int(bool(sel)), tag
            assert forced("force_lv_lut_en", 0x20) == forced("force_still_lut_en", 0x42) == int(bool(sel)), tag
            mat, c, ab, rgb = q.first()
            cm = z.render(0x336B228, 0x48)
            am = z.render(0x336B57C, 0x78)
            assert mat == z.callout(0x3371F28, 20, z.out, z.ctx), ("matrix", tag)
            assert c[2] == cm[2] and c[0x3C:0x44] == cm[0x3C:0x44], ("C", tag)
            assert ab[4] == am[4] and ab[0x5C:0x74] == am[0x60:0x78], ("AB", tag)
            assert rgb == z.callout(0x3372C00, 196, z.ctx, 0, 0, z.out), ("rgb", tag)
            t = q.read_result(0x1FEC274, 80, ctx, 1, out)
            assert t == z.callout(0x3369768, 80, z.ctx, 1, z.out), ("B2 wrapper", tag)
            pair = q.read_result(0x1FEDD70, 0xD8, ctx, out)
            ext = z.render(0x336B9BC, 0xDE)
            assert (pair[6], pair[9], pair[0x78:]) == (ext[6], ext[9], ext[0x7E:]), ("pair", tag)
            digest.update(bytes((*tag, sel)) + mat + c[60:68] + ab[92:116] + rgb + t + pair[120:])
            counts["xm5_scene_effect"] += 1
        for mode, a, b in product(range(7), range(3), range(3)):
            start(key)
            set_pair(0x6F, 0x170, mode)
            set_pair(0x55, 0x11C, a)
            set_pair(0x56, 0x120, b)
            gate = q.run(0x1FF3080, ctx)
            assert gate == z.run(0x33717A4, z.ctx), (key, mode, a, b)
            desc = q.read_result(0x1FF303C, 156, ctx, out)
            assert desc == z.render(0x3371618, 156)
            digest.update(bytes((mode, a, b, gate)) + desc)
            counts["xm5_chrome_modes"] += 1
    for key, other in product((12, 25, 26, 27, 28), repeat=2):
        q.choose(key)
        first = q.first()
        q.choose(other, ctx + 0x500)
        idx = key - 23 if key != 12 else 0
        q.route(idx, orig=0)
        assert first == q.first()
        for name, off in (("force_lv_lut_en", 32), ("force_still_lut_en", 66)):
            assert forced(name, off) == int(key != 12), (key, other, name)
        counts["snapshot_routes"] += 1
    print("[PASS] ARM64 vs ARM32 scene/effect, CC modes, B2 caller, sampled L1/L2 routes")
    return digest.hexdigest()


def verify_native(q: Replay, s: Replay, counts: Counter) -> dict:
    from xm5_native import Native, read_bank
    z = Native(ROOT, read_bank(ROOT))
    u = q.u

    def color(r: Replay):
        return (
            r.run(0x1FF3080, ctx),
            r.read_result(0x1FF303C, 156, ctx, out),
            r.read_result(0x1FEDD70, 0xD8, ctx, out),
        )

    def path(r: Replay, still: bool, cached: int):
        v = r.u
        base = out + 0x800
        where = base + (0x18E6 if still else 0x3DC)
        flag = base + (0x152E if still else 0x3DC)
        v.mem_write(base, b"\xa5" * 0x2000)
        v.mem_write(ctx + (0x41 if still else 0x21), bytes([cached]))
        v.reg_write(UC_ARM_REG_R4, ctx)
        v.reg_write(UC_ARM_REG_R5, base)
        r.run(0x1FE73D0 if still else 0x1FE70D8, stop=0x1FE73E8 if still else 0x1FE70EC)
        assert v.mem_read(ctx + (0x41 if still else 0x21), 1) == bytes([cached])
        assert v.mem_read(where - 16, 16) == v.mem_read(where + 156, 16) == b"\xa5" * 16
        return v.mem_read(flag, 1)[0], bytes(v.mem_read(where + 1, 155))

    dig = hashlib.sha256()
    for key, dev, cl, idx, addr in ((25, 21, 12, 2, 0x1E0CE88), (26, 22, 13, 3, 0x1E184C8)):
        for a, b in product(range(3), repeat=2):
            z.context(0, a, b)
            z.run(0x338059C, z.ctx, dev)
            z.u.mem_write(z.ctx + 0x13C, struct.pack("<I", 4))
            z.u.mem_write(z.ctx + 0x10C, struct.pack("<I", 2))
            assert word(z.u.mem_read(z.ctx + 0x130, 4)) == cl
            for mode in range(2):
                assert z.lut(mode) == (idx, addr)
                counts["xm5_native_selectors"] += 1
            q.choose(key)
            u.mem_write(ctx + 0x55, bytes((a, b)))
            gate, desc, pair = color(q)
            expected = z.render(0x3371618, 156)
            flags = z.run(0x33717A4, z.ctx)
            ext = z.render(0x336B9BC, 0xDE)
            assert gate == flags and desc == expected, (key, a, b, gate, flags)
            assert (pair[6], pair[9], pair[0x78:]) == (ext[6], ext[9], ext[0x7E:])
            dig.update(bytes((dev, a, b, gate, pair[6], pair[9])) + desc[1:] + pair[0x78:])
            counts["xm5_native_chrome_and_pair"] += 1
            for still in (False, True):
                for cached in sorted({gate, 0} if key == 26 else {gate}):
                    actual = path(q, still, cached)
                    assert actual == (gate, desc[1:] if gate else b"\xa5" * 155)
                    counts["chrome_lv_still"] += 1
            q.choose(51 - key, ctx + 0x500)
            assert color(q) == (gate, desc, pair)
            counts["chrome_isolation"] += 1
    print("[PASS] X-M5 ARM64 enum, selector, pointer, 18 CC/blue settings and paired parameters")

    def compare() -> None:
        s.u.mem_write(ctx, bytes(u.mem_read(ctx, 0x400)))
        s.u.mem_write(ctx + ID_OFF, b"\0")
        assert color(q) == color(s)
        for still in (False, True):
            assert path(q, still, 0) == path(s, still, 0)
        counts["chrome_stock_regression"] += 1

    for dev in range(23):
        if dev < 21:
            q.event(12)
            q.init(dev)
        else:
            q.choose(dev + 6)
        for a, b in product(range(3), repeat=2):
            u.mem_write(ctx + 0x55, bytes((a, b)))
            compare()
    for key in (25, 26):
        for flog in (1, 2):
            q.choose(key)
            u.mem_write(ctx + FLOG_OFF, bytes([flog]))
            for a, b in product(range(3), repeat=2):
                u.mem_write(ctx + 0x55, bytes((a, b)))
                compare()
    for off, value in ((0x59, 0), (0x144, 7), (ID_OFF, 0), (0x5A, 6)):
        q.choose(26)
        u.mem_write(ctx + off, bytes([value]))
        compare()
    assert counts["xm5_native_chrome_and_pair"] == 18
    assert counts["chrome_stock_regression"] == 247
    print("[PASS] RA off/off live view and still, stock, L1/L2, excluded modes and context isolation")
    return dict(xm5_output_digest=dig.hexdigest(), scope="normal enabled color, 3x3 CC/FX Blue")


def check_sd_start(ffinit: bytes, ffboot: bytes) -> dict:
    cfg = 0x4000 + sdb._load_asset_pair("sd-boot-v1-xp4-loader")[1]["ffinit"]["symbols"]["ffinit_config"]
    assert cfg == 0x4780
    assert struct.unpack_from("<II", ffinit, cfg + 4) == (len(ffboot), zlib.crc32(ffboot))
    assert word(ffinit[cfg + 24 : cfg + 28]) == sdb.ROM_API_READ
    stub = ffboot[HYB2_STUB_BASE : HYB2_STUB_BASE + 0x700]
    assert not any(
        i.mnemonic.startswith("v")
        for k in range(0, len(stub), 4)
        for i in ov.cs.disasm(stub[k : k + 4], HYB2_STUB_BASE + k)
    )
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(0, 0x40000)
    u.mem_write(0, ffboot[:0x40000])
    u.mem_map(0x00E2_0000, 0x1000)
    u.mem_map(RET, 0x20000)
    u.reg_write(UC_ARM_REG_SP, SP)
    u.reg_write(UC_ARM_REG_LR, RET)
    log = []
    writes = []

    def observe(uc, addr, size, opaque):
        log.append((addr, uc.reg_read(UC_ARM_REG_R0)))
        uc.reg_write(UC_ARM_REG_R0, 1)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    for pc in (0xD24, 0x22D4, 0x2328, 0x8144, 0x6E00, 0x2410, 0x2430, 0x22F4):
        u.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc)
    u.hook_add(UC_HOOK_MEM_WRITE, lambda u, k, a, n, v, x: writes.append((a, n)))
    u.emu_start(HYB2_STUB_BASE + 0x100, RET, count=20000)
    assert u.reg_read(UC_ARM_REG_PC) == RET and log[0][0] == 0xD24
    assert [arg for pc, arg in log if pc == 0x2328] == [B6, B7]
    assert word(u.mem_read(0x00E2_0008, 4)) == 0 and all(RET <= a <= SP - n for a, n in writes)
    print("[PASS] ROM read, ffinit CRC/len, slot 5/6/7 dispatch, 0 NEON/VFP, zero preloader flag")
    return dict(
        rom_read=hex(sdb.ROM_API_READ),
        dispatcher_slots=[5, 6, 7],
        writes_outside_stack=0,
        stub_vector_instructions=0,
        preloader_flag_e20008=0,
    )


def compare_ns(q: Replay) -> dict:
    samples = {}
    for name, key, idx in (("NS", 12, 0), ("NN", 25, 2), ("RA", 26, 3)):
        q.choose(key)
        lut = q.route(idx, orig=0)
        m, c, ab, rgb = q.first()
        tone = q.tone(2, 3, 0, 0)
        samples[name] = dict(
            matrix=list(struct.unpack_from("<9h", m, 2)),
            C=list(struct.unpack_from("<4h", c, 0x3C)),
            AB=ab[0x5C:0x74].hex(),
            RGB_sha256=sha(rgb),
            B2_r2c3_sha256=sha(tone),
            LUT_sha256=sha(lut),
            chrome_off_off=q.run(0x1FF3080, ctx),
        )
    for k in ("matrix", "C", "AB", "RGB_sha256", "B2_r2c3_sha256", "LUT_sha256"):
        assert len({str(v[k]) for v in samples.values()}) == 3, k
    print("[PASS] NS, NN and RA distinct matrix, C, AB, RGB, B2 and 3D LUT at default settings")
    return samples


def verify_dr(q: Replay, s: Replay, z, counts: Counter) -> dict:
    def put(off: int, v: int) -> None:
        z.u.mem_write(z.ctx + off, struct.pack("<I", v))

    def check_pair(a: int, b: int):
        pair = tuple(q.u.mem_read(ctx + a, 2))
        assert pair == struct.unpack("<II", z.u.mem_read(z.ctx + b, 8)), (hex(a), pair)
        return pair

    def setup(key: int) -> None:
        q.choose(key)
        z.context(0, 0, 0)
        z.run(0x338059C, z.ctx, key - 4)
        for i, k in ((0x10C, 2), (0x114, 8), (0x118, 8), (0x13C, 4), (0xF4, 1), (0x124, 18), (0x128, 18)):
            put(i, k)

    def dr(w: int, d: int):
        q.run(0x1FFF748, ctx, w); z.run(0x337FC28, z.ctx, w)
        q.run(0x20002EC, ctx, d); z.run(0x3380584, z.ctx, d)
        return check_pair(0x78, 0x17C)

    def tone(h: int, l: int):
        q.run(0x1FFF7B4, ctx, h, 1, 0); z.run(0x337FC88, z.ctx, h, 1, 0)
        q.run(0x1FFF8CC, ctx, l, 1, 0); z.run(0x337FD8C, z.ctx, l, 1, 0)
        return check_pair(0x53, 0x114)

    def tails(r: Replay):
        return (r.read_result(0x1FEC6E0, 24, ctx, out), r.read_result(0x1FF01F8, 0x9C, ctx, out)[0x86:])

    def donor():
        return (z.render(0x3369C58, 24), z.render(0x336E068, 0x98)[0x82:])

    def baseline():
        s.u.mem_write(ctx, bytes(q.u.mem_read(ctx, 0x400)))
        return tails(s)

    def live() -> int:
        buf = b"\xa5" * 16 + b"\x01" + bytes(255) + b"\xa5" * 16
        q.u.mem_write(out - 16, buf)
        z.u.mem_write(z.out - 16, buf)
        q.run(0x1FEC744, ctx, out)
        z.run(0x3369E24, z.ctx, 0, z.out)
        a = bytes(q.u.mem_read(out - 16, len(buf)))
        assert a[:16] == a[-16:] == buf[:16]
        assert a == bytes(z.u.mem_read(z.out - 16, len(buf)))
        return struct.unpack_from("<H", a, 16 + 0x90)[0]

    for k in range(4):
        for xe, xm in ((10, 12), (0, 13)):
            assert q.run(0x1FEC610, 1, xe, 0, k) == z.run(0x3369B7C, 1, xm, 0, k)
    samples = {}
    for key in (25, 26):
        setup(key)
        for h, l in product(range(17), repeat=2):
            tone(h, l)
            for row, col in product(range(5), range(7)):
                z.u.mem_write(z.ctx + 0x1000, struct.pack("<BBBxI", row, col, 0, 0))
                assert q.tone(row, col, 0, 0) == z.callout(0x3369648, 80, z.ctx, z.ctx + 0x1000, z.out)
                counts["independent_B2"] += 1
        for w, d in product(range(6), repeat=2):
            dr(w, d)
            seen = set()
            for h, l in product(range(17), repeat=2):
                q.u.mem_write(out, bytes([h, l]))
                z.u.mem_write(z.out, struct.pack("<II", h, l))
                q.run(0x1FFF59C, w, d, out, out + 1)
                z.run(0x337FA34, w, d, z.out, z.out + 4)
                pair = tuple(q.u.mem_read(out, 2))
                assert pair == struct.unpack("<II", z.u.mem_read(z.out, 8))
                counts["DR_preprocess"] += 1
                if pair in seen:
                    continue
                seen.add(pair)
                tone(*pair)
                assert tails(q) == donor()
                assert q.read_result(0x1FEF420, 80, ctx, out) == z.render(0x336D3AC, 80)
                val = live()
                samples.setdefault(str(key), {}).setdefault(str(val), [w, d, *pair])
                counts["DR_live_still"] += 1
        for w, d in product((1, 2), (0, 2, 3)):
            setup(key)
            dr(w, d)
            q.choose(51 - key, ctx + 0x500)
            assert tails(q) == donor()
            for a, b, values in ((0x4A, 0xFC, (0, 24)), (0x6F, 0x170, range(7)), (0x144, 0x2C0, range(11))):
                for v in values:
                    q.u.mem_write(ctx + a, bytes([v]))
                    put(b, v)
                    assert tails(q) == donor()
                    counts["DR_context"] += 1
                q.u.mem_write(ctx + a, bytes(1))
                put(b, 0)
            for flag in (1, 2):
                q.u.mem_write(ctx + FLOG_OFF, bytes([flag]))
                assert tails(q) == baseline()
                counts["DR_FLog"] += 1
    for dev in [*range(21), 27, 28]:
        if dev >= 27:
            q.choose(dev)
        else:
            q.event(12)
            q.init(dev)
        for w, d in product(range(6), repeat=2):
            dr(w, d)
            assert tails(q) == baseline()
            counts["DR_stock_custom"] += 1
    assert counts["DR_preprocess"] == 20808 and counts["independent_B2"] == 20230
    return dict(live_0x90_examples=samples)


def verify_playback_filmmode(orig7: bytes, patched7: bytes, counts: Counter) -> None:
    """IMG7 0x0417cbbc playback FilmMode decoder: custom EXIF codes map to virtual indices 16..27."""
    buf = 0x0500_0000
    ret = buf + 0xF000

    class Dec:
        def __init__(self, img: bytes):
            self.u = u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            u.mem_map(B7, (len(img) + 0xFFF) & ~0xFFF)
            u.mem_write(B7, img)
            u.mem_map(buf, 0x10000)

        def run(self, fmode: int, sat: int = 0) -> int:
            u = self.u
            u.mem_write(buf, bytes(0x400))
            u.reg_write(UC_ARM_REG_R0, buf)
            u.reg_write(UC_ARM_REG_R1, fmode)
            u.reg_write(UC_ARM_REG_R2, sat)
            u.reg_write(UC_ARM_REG_SP, buf + 0x8000)
            u.reg_write(UC_ARM_REG_LR, ret)
            u.emu_start(0x0417CBBC, ret, count=4000)
            assert u.reg_read(UC_ARM_REG_PC) == ret
            return u.mem_read(buf + 0x3A3, 1)[0]

    stock = Dec(orig7)
    ours = Dec(patched7)
    for fmode in (0x0, 0x100, 0x110, 0x120, 0x130, 0x200, 0x300, 0x400, 0x500, 0x501,
                  0x600, 0x700, 0x800, 0x900, 0x90B, 0x1000, 0x8000):
        for sat in (0, 0x300, 0x500, 0x502, 0x8000):
            got, exp = ours.run(fmode, sat), stock.run(fmode, sat)
            assert got == exp, (hex(fmode), hex(sat), hex(got), hex(exp))
            counts["playback_filmmode_stock"] += 1
    expect = {0xA00: 16, 0xB00: 17, **{0x901 + i: 18 + i for i in range(10)}}
    for code, idx in expect.items():
        for sat in (0, 0x300):
            assert stock.run(code, sat) == 0xFF, (hex(code), hex(stock.run(code, sat)))
            got = ours.run(code, sat)
            assert got == idx, (hex(code), sat, hex(got), hex(idx))
            counts["playback_filmmode_custom"] += 1
    assert ours.run(0x900) == 0xF == stock.run(0x900)
    print("[PASS] Playback FilmMode decoder: stock parity (85), NN/RA/L1..L10 -> virtual indices 16..27")


def verify_isp(
    orig: dict[int, bytes],
    previous: dict[int, bytes],
    patched: dict[int, bytes],
    stock_data: bytes,
    slot: bytes,
    syms: dict[str, int],
    ffboot: bytes,
) -> dict:
    counts: Counter = Counter()

    def params(dat: bytes) -> bytes:
        return dat[old.BANK_DAT : old.BANK_DAT + old.BANK_SIZE].translate(packer.COMPLEMENT)

    legacy_path = ROOT / "output/XE4_NN_RA_v201/FWUP0026.DAT"
    if legacy_path.exists():
        data = legacy_path.read_bytes()
        assert sha(data) == M1_SHA
        legacy = Replay({i: packer.extract_record(data, i)[1] for i in (5, 6)}, params(data), sd_count=0)
    else:
        legacy = None
        print("[INFO] Skipping optional legacy M1 baseline check (output/XE4_NN_RA_v201/FWUP0026.DAT not present)")
    s = Replay(previous, params(stock_data), slot, sd_count=0)
    q = Replay(patched, params(stock_data), slot, sd_count=2)
    u = q.u

    f = ffboot[0x40000:]
    h = struct.unpack_from("<16I", f)
    assert h[1] == len(f) and h[2] == zlib.crc32(f[12:])
    assert h[13] == h[14] and f[h[14] :] == slot and h[15] == len(slot)
    assert patched[1] == orig[1]
    assert previous[5][0x12AC1C8 - B5 : 0x12AC248 - B5] == patched[5][0x12AC1C8 - B5 : 0x12AC248 - B5]
    print("[PASS] HYB2 payload CRC/layout, stock IMG1, stock IMG5 dims table preserved")

    l1, l2 = _make_sd_test_luts()
    for sid in (0x42D, 0x42F, 0x430, 0x433):
        for key in (25, 26, 27, 28, 12, 26, 25, 12):
            q.choose(key, sid=sid)
            for initial in (0, 1):
                sel = key - 23 if key != 12 else initial
                lut = q.route(sel, orig=initial)
                if sel in (2, 3):
                    assert lut == slot[(sel - 2) * 32768 : (sel - 1) * 32768]
                elif sel == 4:
                    assert lut == l1
                elif sel == 5:
                    assert lut == l2
                counts["event_to_lut"] += 1
    assert q.event(5) == 5
    q.init(5)
    q.route(0)
    print("[PASS] Still (0x42d/0x42f) & Movie (0x430/0x433) event->ISP LUT routing exact")

    edits, rgb, banks, tables = old.extract_xm5_donor()
    for sel, bank in enumerate(banks):
        for cid, body in bank.items():
            assert q.read_result(syms["isp_b2_donor_curve"], 80, cid, sel, out) == body
            counts["B2_records"] += 1
    if legacy is not None:
        for key, dev in [(25, 5), (26, 7)]:
            q.choose(key)
            legacy.init(dev, ident=key - 24)
            for row in range(5):
                for col in range(7):
                    assert q.first(row=row, col=col) == legacy.first(row=row, col=col)
                    counts["layer1_vs_legacy"] += 1

    from xm5_native import Native, read_bank, tones
    z = Native(ROOT, read_bank(ROOT))
    digest = hashlib.sha256()
    for key in (25, 26):
        q.choose(key)
        z.context(0, 0, 0)
        z.run(0x338059C, z.ctx, key - 4)
        z.u.mem_write(z.ctx + 0x10C, struct.pack("<I", 2))
        for level in range(9):
            u.mem_write(ctx + 0x5D, bytes([level]))
            z.u.mem_write(z.ctx + 0x13C, struct.pack("<I", level))
            matrix, cc, ab, _ = q.first()
            assert matrix == z.callout(0x3371F28, 20, z.out, z.ctx)
            cm = z.render(0x336B228, 0x48)
            am = z.render(0x336B57C, 0x78)
            assert cc[2] == cm[2] and cc[0x3C:0x44] == cm[0x3C:0x44] and cm[0x44:] == bytes(4)
            assert ab[4] == am[4] and ab[0x5C:0x74] == am[0x60:0x78]
            counts["xm5_native_matrix_C_AB"] += 1
        u.mem_write(ctx + 0x5D, bytes([4]))
        z.u.mem_write(z.ctx + 0x13C, struct.pack("<I", 4))
        for row in range(5):
            for col in range(7):
                assert q.read_result(0x1FF4028, 196, ctx, row, col, out) == z.callout(0x3372C00, 196, z.ctx, row, col, z.out)
                counts["xm5_native_RGB"] += 1
        for t in tones():
            row, col, manual, sel, mode, w = t
            u.mem_write(ctx + old.B2_CTX_OFF, bytes([mode]))
            u.mem_write(ctx + 0x53, bytes((16 - w, w)))
            expected = z.tone(*t)
            actual = q.tone(row, col, manual, sel)
            assert actual == expected
            digest.update(actual)
            counts["B2_manual" if manual else "B2_default"] += 1
    assert digest.hexdigest() == B2_REF, digest.hexdigest()
    print("[PASS] native X-M5 ARM64 matrix, C, AB, RGB and B2 9520 default + 23520 indexed")

    # Stock regression
    for dev in range(21):
        q.event(12)
        q.init(dev)
        s.u.mem_write(ctx, bytes(0x400))
        s.run(0x1FFF8E0, ctx)
        s.u.mem_write(ctx + 0x59, b"\1")
        s.run(0x2000300, ctx, dev)
        assert s.u.mem_read(ctx, 0x200) == u.mem_read(ctx, 0x200)
        assert q.first() == s.first()
        counts["stock_contexts"] += 1

    verify_lut_copies(q, slot, counts)
    u.ctl_flush_tb()
    native = verify_native(q, s, counts)
    native["expanded_digest"] = verify_modes(q, z, counts, syms)
    assert counts["xm5_scene_effect"] == 1976 and counts["xm5_chrome_modes"] == 126 and counts["snapshot_routes"] == 25
    native["vs_NS"] = compare_ns(q)
    native["dr_wb"] = verify_dr(q, s, z, counts)

    # Stock context LUT isolation (84 cases)
    for active_key in (25, 26, 27, 28):
        for dev in range(21):
            if dev == 11:
                q.event(12); q.init(11); q.event(active_key)
            else:
                q.event(active_key); q.init(dev)
            assert u.mem_read(ctx + ID_OFF, 1) == b"\0"
            s.u.mem_write(ctx, bytes(u.mem_read(ctx, 0x400)))
            s.u.mem_write(ctx + ID_OFF, b"\0")
            assert q.run(0x1FF2580, ctx, 0) == s.run(0x1FF2580, ctx, 0)
            assert q.run(0x1FF2580, ctx, 1) == s.run(0x1FF2580, ctx, 1)
            for name, off in (("force_lv_lut_en", 0x20), ("force_still_lut_en", 0x42)):
                u.mem_write(ctx + off, b"\0"); u.reg_write(UC_ARM_REG_R4, ctx); q.run(syms[name])
                assert u.mem_read(ctx + off, 1) == b"\0"
            is_mono = q.run(0x1FF1C9C, ctx)
            for initial in (0, 1):
                q.route(0 if is_mono else initial, orig=initial)
            counts["stock_lut_isolation"] += 1

    # L1/L2 F-Log / color_en=0 bypass (6 cases)
    for key in (27, 28):
        for flog, c59 in ((1, 1), (2, 1), (0, 0)):
            q.choose(key)
            u.mem_write(ctx + FLOG_OFF, bytes([flog]))
            u.mem_write(ctx + 0x59, bytes([c59]))
            s.u.mem_write(ctx, bytes(u.mem_read(ctx, 0x400)))
            s.u.mem_write(ctx + 0x5A, b"\x06")
            s.u.mem_write(ctx + ID_OFF, b"\0")
            assert q.run(0x1FF2580, ctx, 0) == s.run(0x1FF2580, ctx, 0)
            assert q.run(0x1FF2580, ctx, 1) == s.run(0x1FF2580, ctx, 1)
            for name, off in (("force_lv_lut_en", 0x20), ("force_still_lut_en", 0x42)):
                u.mem_write(ctx + off, b"\0"); u.reg_write(UC_ARM_REG_R4, ctx); q.run(syms[name])
                assert u.mem_read(ctx + off, 1) == b"\0"
            for initial in (0, 1):
                q.route(initial, orig=initial)
            counts["custom_flog_c59_bypass"] += 1

    # EXIF FilmMode (0x1401) getter 0x02167ebc: extended keys clamp to index 11 -> 0x500 (NS);
    # the hook at 0x02167ff8 reports the active custom slot instead.
    def film_mode(rep, mode_byte: int, idx: int, ctrl: tuple[int, ...]) -> int:
        rep.u.mem_write(r7.CTRL_BASE_VA, struct.pack("<9I", *ctrl))
        rep.u.mem_write(ctx, bytes(0x700))
        rep.u.mem_write(ctx + 0x5B0, bytes([mode_byte]))
        rep.u.mem_write(ctx + 0x5C4, bytes([idx]))
        return rep.run(0x02167EBC, ctx)

    zero = (0, 0, 0, 10, 0, 0, 0, 0, 0)
    stock = (0, 0, 0, 10, 0, 0, 0, 0, 0)
    for mode_byte in (2, 3, 0x21, 0x22, 0x2D):
        for idx in range(32):
            assert film_mode(q, mode_byte, idx, zero) == film_mode(s, mode_byte, idx, stock), (mode_byte, idx)
            counts["exif_filmmode_stock"] += 1
    expect = {1: 0xA00, 2: 0xB00, **{i: 0x901 + i - 3 for i in range(3, 13)}}
    for slot_i, code in expect.items():
        assert film_mode(q, 2, 11, (slot_i, 0, 0, 10, 0, 0, 0, 0, 0)) == code, (slot_i, hex(code))
        counts["exif_filmmode_custom"] += 1
    assert film_mode(q, 2, 11, zero) == 0x500  # stock index 11 with slot 0
    # Movie uses CTRL[4]; RAW Conversion (CTRL[32] != 0) uses CTRL[8]
    assert film_mode(q, 0x2D, 11, (1, 3, 0, 10, 0, 0, 0, 0, 0)) == 0x901
    assert film_mode(q, 0x2D, 11, (3, 0, 0, 10, 0, 0, 0, 0, 0)) == 0x500
    assert film_mode(q, 2, 11, (1, 0, 2, 10, 0, 0, 0, 0, 1)) == 0xB00
    assert film_mode(q, 2, 11, (1, 0, 2, 10, 0, 0, 0, 0, 0)) == 0xA00
    # Slot count clamp (count+2): slot 9 with only 1 SD LUT -> clamped 0 -> stock 0x500
    assert film_mode(q, 2, 11, (9, 0, 0, 1, 0, 0, 0, 0, 0)) == 0x500
    counts["exif_filmmode_custom"] += 4
    print("[PASS] EXIF FilmMode getter: stock parity (160), NN/RA/L1..L10 codes, movie/RAW/clamp")

    verify_playback_filmmode(orig[7], patched[7], counts)

    assert counts["stock_lut_isolation"] == 84 and counts["custom_flog_c59_bypass"] == 6
    assert counts["playback_filmmode_stock"] == 85 and counts["playback_filmmode_custom"] == 24
    assert bytes(u.mem_read(SLOT_A_BASE, len(slot))) == slot
    assert bytes(u.mem_read(P, old.BANK_SIZE)) == params(stock_data)
    print("[PASS] stock LUT isolation (84), L1/L2 F-Log/color_en=0 bypass (6), SLOT_A & param bank preserved")
    return dict(
        status="PASS",
        native=native,
        cases=dict(counts),
        b2_outputs_sha256=digest.hexdigest(),
        legacy_sha256=M1_SHA if legacy is not None else "skipped",
        stock_param_bank_unchanged=True,
    )
