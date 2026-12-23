"""16x16x16 12-bit hardware 3D LUT generation, X-M5 extraction, and .cube resampling helpers."""
from __future__ import annotations

import struct
from pathlib import Path

LUT16_SIZE = 16
LUT16_ENTRIES = LUT16_SIZE ** 3  # 4096
LUT16_BYTES = LUT16_ENTRIES * 8  # 32,768 (0x8000)

XM5_B6 = 0x011C_1000
XM5_STRIDE = 18
XM5_ACTIVE = 17
XM5_LUT_BYTES = (XM5_STRIDE ** 3) * 8  # 46,656 (0xb640)


def _clamp12(val: float) -> int:
    iv = int(round(val))
    if iv < 0:
        return 0
    if iv > 4095:
        return 4095
    return iv


def _trilinear_resample(
    src: list[tuple[float, float, float]],
    src_n: int,
    dst_n: int = LUT16_SIZE,
    scale_to_12bit: float = 1.0,
) -> bytes:
    """Trilinearly resample an src_n^3 RGB LUT (R innermost) to dst_n^3 <4H 12-bit hardware format."""
    assert len(src) == src_n ** 3
    max_src = src_n - 1
    out = bytearray(dst_n ** 3 * 8)
    off = 0
    for b_i in range(dst_n):
        fb = b_i * max_src / (dst_n - 1)
        b0 = int(fb)
        b1 = min(b0 + 1, max_src)
        tb = fb - b0
        for g_i in range(dst_n):
            fg = g_i * max_src / (dst_n - 1)
            g0 = int(fg)
            g1 = min(g0 + 1, max_src)
            tg = fg - g0
            for r_i in range(dst_n):
                fr = r_i * max_src / (dst_n - 1)
                r0 = int(fr)
                r1 = min(r0 + 1, max_src)
                tr = fr - r0

                def _at(ri: int, gi: int, bi: int) -> tuple[float, float, float]:
                    return src[(bi * src_n + gi) * src_n + ri]

                c000 = _at(r0, g0, b0)
                c100 = _at(r1, g0, b0)
                c010 = _at(r0, g1, b0)
                c110 = _at(r1, g1, b0)
                c001 = _at(r0, g0, b1)
                c101 = _at(r1, g0, b1)
                c011 = _at(r0, g1, b1)
                c111 = _at(r1, g1, b1)

                rgb = []
                for ch in range(3):
                    c00 = c000[ch] * (1.0 - tr) + c100[ch] * tr
                    c10 = c010[ch] * (1.0 - tr) + c110[ch] * tr
                    c01 = c001[ch] * (1.0 - tr) + c101[ch] * tr
                    c11 = c011[ch] * (1.0 - tr) + c111[ch] * tr
                    c0 = c00 * (1.0 - tg) + c10 * tg
                    c1 = c01 * (1.0 - tg) + c11 * tg
                    val = c0 * (1.0 - tb) + c1 * tb
                    rgb.append(_clamp12(val * scale_to_12bit))

                struct.pack_into("<4H", out, off, rgb[0], rgb[1], rgb[2], 0)
                off += 8
    assert off == len(out)
    return bytes(out)


def make_identity_lut16() -> bytes:
    """Build exact 16x16x16 12-bit identity LUT matching X-E4 stock IMG5 0x016a0f10."""
    out = bytearray(LUT16_BYTES)
    off = 0
    for b in range(LUT16_SIZE):
        bv = b * 273  # 15 * 273 = 4095
        for g in range(LUT16_SIZE):
            gv = g * 273
            for r in range(LUT16_SIZE):
                struct.pack_into("<4H", out, off, r * 273, gv, bv, 0)
                off += 8
    return bytes(out)


def make_rb_swap_test_lut16() -> bytes:
    """Build an unmistakable 16^3 12-bit R<->B channel-swap diagnostic LUT."""
    out = bytearray(LUT16_BYTES)
    off = 0
    for b in range(LUT16_SIZE):
        bv = b * 273
        for g in range(LUT16_SIZE):
            gv = g * 273
            for r in range(LUT16_SIZE):
                struct.pack_into("<4H", out, off, bv, gv, r * 273, 0)
                off += 8
    return bytes(out)


def _filmic_tone_q12(x: int, s_gain: int) -> int:
    t = x - 2048
    q = (t * t) >> 12
    s = ((1024 - q) * t) >> 12
    return _clamp12(x + ((s * s_gain) >> 10))


def _build_look_lut16_q10(s_gain: int, m: tuple[int, ...]) -> bytes:
    """Build a 16^3 12-bit <4H LUT with Q12 filmic S-curve + D65-balanced Q10 3x3 matrix."""
    assert len(m) == 9
    out = bytearray(LUT16_BYTES)
    off = 0
    for b in range(LUT16_SIZE):
        bt = _filmic_tone_q12(b * 273, s_gain)
        for g in range(LUT16_SIZE):
            gt = _filmic_tone_q12(g * 273, s_gain)
            for r in range(LUT16_SIZE):
                rt = _filmic_tone_q12(r * 273, s_gain)
                ro = _clamp12((rt * m[0] + gt * m[1] + bt * m[2] + 512) >> 10)
                go = _clamp12((rt * m[3] + gt * m[4] + bt * m[5] + 512) >> 10)
                bo = _clamp12((rt * m[6] + gt * m[7] + bt * m[8] + 512) >> 10)
                struct.pack_into("<4H", out, off, ro, go, bo, 0)
                off += 8
    return bytes(out)


def build_nostalgic_neg_lut16() -> bytes:
    """Build Q10 D65-balanced NOSTALGIC Neg. look LUT (GFX100SFirmwarePatch formula)."""
    return _build_look_lut16_q10(160, (1068, -12, -32, 26, 1006, -8, 18, 72, 934))


def build_reala_ace_lut16() -> bytes:
    """Build Q10 D65-balanced REALA ACE look LUT (GFX100SFirmwarePatch formula)."""
    return _build_look_lut16_q10(220, (1054, -18, -12, 14, 1020, -10, 8, 42, 974))


def extract_xm5_lut16(xm5_slot6: bytes, xm5_va: int) -> bytes:
    """Extract an 18x18x18-padded 17x17x17 12-bit <4H LUT from X-M5 slot 6 and resample to 16^3."""
    base_off = xm5_va - XM5_B6
    assert 0 <= base_off and base_off + XM5_LUT_BYTES <= len(xm5_slot6), (hex(xm5_va), hex(base_off))
    src: list[tuple[float, float, float]] = []
    for b in range(XM5_ACTIVE):
        for g in range(XM5_ACTIVE):
            for r in range(XM5_ACTIVE):
                idx = b * (XM5_STRIDE * XM5_STRIDE) + g * XM5_STRIDE + r
                rv, gv, bv, _ = struct.unpack_from("<4H", xm5_slot6, base_off + idx * 8)
                src.append((float(rv), float(gv), float(bv)))
    return _trilinear_resample(src, XM5_ACTIVE, LUT16_SIZE, scale_to_12bit=1.0)


def load_cube_lut16(cube_path: Path) -> bytes:
    """Parse an Adobe/Iridas .cube 3D LUT file and trilinearly resample it to 16^3 12-bit <4H."""
    size = 0
    dmin = [0.0, 0.0, 0.0]
    dmax = [1.0, 1.0, 1.0]
    data: list[tuple[float, float, float]] = []

    for raw_line in cube_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key = parts[0].upper()
        if key == "TITLE":
            continue
        if key == "LUT_3D_SIZE":
            size = int(parts[1])
            continue
        if key == "DOMAIN_MIN":
            dmin = [float(parts[1]), float(parts[2]), float(parts[3])]
            continue
        if key == "DOMAIN_MAX":
            dmax = [float(parts[1]), float(parts[2]), float(parts[3])]
            continue
        if key == "LUT_1D_SIZE":
            raise ValueError(f"{cube_path}: 1D LUTs are not supported; provide a 3D .cube LUT")
        if len(parts) == 3:
            r, g, b = float(parts[0]), float(parts[1]), float(parts[2])
            # Normalize DOMAIN_MIN..DOMAIN_MAX -> 0..1
            nr = (r - dmin[0]) / (dmax[0] - dmin[0]) if dmax[0] != dmin[0] else r
            ng = (g - dmin[1]) / (dmax[1] - dmin[1]) if dmax[1] != dmin[1] else g
            nb = (b - dmin[2]) / (dmax[2] - dmin[2]) if dmax[2] != dmin[2] else b
            data.append((nr, ng, nb))

    if size < 2:
        raise ValueError(f"{cube_path}: missing or invalid LUT_3D_SIZE ({size})")
    if len(data) != size ** 3:
        raise ValueError(f"{cube_path}: expected {size ** 3} RGB entries, got {len(data)}")
    return _trilinear_resample(data, size, LUT16_SIZE, scale_to_12bit=4095.0)
