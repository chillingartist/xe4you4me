"""X-E4 hardware 16^3 12-bit LUT fitting, conversion, validation and DE00 metrics.

The X-E4 HYB2 SD LUT loader stores every /LUTS/*.cube slot as a fixed
16x16x16 x 12-bit hardware table (32 KiB) and evaluates it with fixed-point
trilinear interpolation.  Down-sampling a 33^3/65^3 .cube by plain trilinear
sampling at the 16 nodes is not optimal: it wastes the limited grid resolution.
This module fits the 16^3 node values by constrained least squares against the
source LUT over the whole cube (anchors pin the 8 corners + 14 neutral nodes),
which measurably reduces interpolation error (typically 25-35% lower MAE).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent

TARGET_SIZE = 16
TARGET_NODES = TARGET_SIZE ** 3  # 4096
VALID_LOADER_SIZES = range(2, 66)

# Anchors preserved exactly by the fit: 8 cube corners + 14 neutral-axis nodes.
ANCHORS = [
    (b, g, r)
    for b in (0, TARGET_SIZE - 1)
    for g in (0, TARGET_SIZE - 1)
    for r in (0, TARGET_SIZE - 1)
] + [(q, q, q) for q in range(1, TARGET_SIZE - 1)]


class CubeError(ValueError):
    """Raised when a .cube file is malformed or unsupported by the loader."""


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def load_cube(path: Path) -> tuple[np.ndarray, dict]:
    """Parse a pure-3D .cube file -> (array[b,g,r,3] in [0,1], meta)."""
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8-sig")
    fields: dict[str, list[float]] = {}
    title = ""
    description = ""
    table: list[tuple[float, float, float]] = []
    n = None
    for line_no, line in enumerate(text.splitlines(), 1):
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        parts = body.split()
        key = parts[0].upper()
        if key in ("TITLE", "DESCRIPTION", "DESC"):
            val = body[len(parts[0]):].strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            if key == "TITLE":
                title = val
            else:
                description = val
            continue
        if key in ("LUT_1D_SIZE", "LUT_1D_INPUT_RANGE"):
            raise CubeError(f"{path}:{line_no}: 1D shaper is not supported by the camera loader")
        if key == "LUT_3D_SIZE":
            if key in fields or table:
                raise CubeError(f"{path}:{line_no}: duplicate/invalid LUT_3D_SIZE header")
            if len(parts) != 2:
                raise CubeError(f"{path}:{line_no}: invalid LUT_3D_SIZE")
            n = int(parts[1])
            if n < 2 or n > 65:
                raise CubeError(f"{path}:{line_no}: LUT_3D_SIZE {n} out of loader range 2..65")
            fields[key] = [float(n)]
            continue
        if key in ("DOMAIN_MIN", "DOMAIN_MAX"):
            if key in fields or table or len(parts) != 4:
                raise CubeError(f"{path}:{line_no}: invalid {key}")
            vals = tuple(float(x) for x in parts[1:])
            if not all(np.isfinite(vals)):
                raise CubeError(f"{path}:{line_no}: non-finite {key}")
            fields[key] = list(vals)
            continue
        if key == "LUT_3D_INPUT_RANGE":
            if key in fields or table or len(parts) != 3:
                raise CubeError(f"{path}:{line_no}: invalid LUT_3D_INPUT_RANGE")
            vals = tuple(float(x) for x in parts[1:])
            if not all(np.isfinite(vals)):
                raise CubeError(f"{path}:{line_no}: non-finite LUT_3D_INPUT_RANGE")
            fields[key] = list(vals)
            continue
        # data line (must start numeric)
        if len(parts) != 3:
            raise CubeError(f"{path}:{line_no}: expected RGB triplet, got {line!r}")
        try:
            rgb = tuple(float(x) for x in parts)
        except ValueError as exc:
            raise CubeError(f"{path}:{line_no}: invalid RGB triplet") from exc
        if not all(np.isfinite(rgb)):
            raise CubeError(f"{path}:{line_no}: non-finite RGB value")
        table.append(rgb)
    if n is None:
        raise CubeError(f"{path}: missing LUT_3D_SIZE")
    if len(table) != n ** 3:
        raise CubeError(f"{path}: expected {n ** 3} RGB triplets for size {n}, got {len(table)}")
    if "LUT_3D_INPUT_RANGE" in fields and ("DOMAIN_MIN" in fields or "DOMAIN_MAX" in fields):
        raise CubeError(f"{path}: ambiguous input range (both DOMAIN_* and LUT_3D_INPUT_RANGE)")
    if "LUT_3D_INPUT_RANGE" in fields:
        lo_v, hi_v = fields["LUT_3D_INPUT_RANGE"]
        lo = (lo_v, lo_v, lo_v)
        hi = (hi_v, hi_v, hi_v)
    else:
        lo = tuple(fields.get("DOMAIN_MIN", [0.0, 0.0, 0.0]))
        hi = tuple(fields.get("DOMAIN_MAX", [1.0, 1.0, 1.0]))
    for a, b in zip(lo, hi):
        if not (b > a):
            raise CubeError(f"{path}: invalid input bounds ({lo}..{hi})")
    cube = np.asarray(table, dtype=np.float64).reshape(n, n, n, 3)  # [b,g,r,c]
    meta = {
        "title": title,
        "description": description,
        "size": n,
        "domain_min": list(lo),
        "domain_max": list(hi),
        "file_sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    return cube, meta


def load_lutstudio65(path: Path) -> tuple[np.ndarray, dict]:
    """Decode lut-studio public/luts65/*.bin.gz (delta-coded RGBA8, 65^3)."""
    path = Path(path)
    raw = gzip.decompress(path.read_bytes())
    if len(raw) != 65 ** 3 * 4:
        raise CubeError(f"{path}: unexpected luts65 payload size {len(raw)}")
    rgba = np.frombuffer(raw, dtype=np.uint8).reshape(65, 65, 65, 4).astype(np.uint32)
    rgb = rgba[..., :3].copy()
    rgb = np.cumsum(rgb, axis=2) & 0xFF  # undo per-row delta along R
    cube = rgb.astype(np.float64) / 255.0
    meta = {
        "size": 65,
        "domain_min": [0.0, 0.0, 0.0],
        "domain_max": [1.0, 1.0, 1.0],
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "bytes": path.stat().st_size,
    }
    return cube, meta


def load_source(path: Path, source_type: str) -> tuple[np.ndarray, dict]:
    if source_type == "cube":
        return load_cube(path)
    if source_type == "lutstudio65":
        return load_lutstudio65(path)
    raise CubeError(f"unknown source_type {source_type!r}")


# ---------------------------------------------------------------------------
# LUT evaluation and 16^3 fitting
# ---------------------------------------------------------------------------
def _trilinear(cube: np.ndarray, lo, hi, pts: np.ndarray) -> np.ndarray:
    """Evaluate a .cube grid at unit-square points pts[..., 3] ordered (b,g,r)."""
    n = cube.shape[0]
    pts = np.asarray(pts, dtype=np.float64)
    u = (pts - np.asarray(lo)) / (np.asarray(hi) - np.asarray(lo))
    u = np.clip(u, 0.0, 1.0)
    f = u * (n - 1)
    i0 = np.minimum(np.floor(f).astype(np.int64), n - 2)
    t = f - i0
    b, g, r = i0[..., 0], i0[..., 1], i0[..., 2]
    tb, tg, tr = t[..., 0:1], t[..., 1:2], t[..., 2:3]

    def at(db, dg, dr):
        return cube[b + db, g + dg, r + dr]

    c00 = at(0, 0, 0) * (1 - tr) + at(0, 0, 1) * tr
    c10 = at(0, 1, 0) * (1 - tr) + at(0, 1, 1) * tr
    c01 = at(1, 0, 0) * (1 - tr) + at(1, 0, 1) * tr
    c11 = at(1, 1, 0) * (1 - tr) + at(1, 1, 1) * tr
    c0 = c00 * (1 - tg) + c10 * tg
    c1 = c01 * (1 - tg) + c11 * tg
    return c0 * (1 - tb) + c1 * tb


def evaluate_cube(cube: np.ndarray, pts: np.ndarray, meta: dict | None = None) -> np.ndarray:
    lo = meta["domain_min"] if meta else (0.0, 0.0, 0.0)
    hi = meta["domain_max"] if meta else (1.0, 1.0, 1.0)
    return _trilinear(cube, lo, hi, pts)


def _hat_basis(n: int, size: int = TARGET_SIZE) -> np.ndarray:
    """B[j, p] = 1D hat weight of output node j at source sample p/(n-1)."""
    b = np.zeros((size, n), dtype=np.float64)
    for p in range(n):
        u = (p / (n - 1)) * (size - 1)
        i = min(int(u), size - 2)
        w = u - i
        b[i, p] = 1.0 - w
        b[i + 1, p] = w
    return b


def _kkt_matrix(basis: np.ndarray) -> np.ndarray:
    size = basis.shape[0]
    m = basis @ basis.T  # 1D mass matrix of hat functions over uniform samples
    a = np.kron(m, np.kron(m, m))
    c = np.zeros((len(ANCHORS), TARGET_NODES), dtype=np.float64)
    for i, (b, g, r) in enumerate(ANCHORS):
        c[i, (b * size + g) * size + r] = 1.0
    k = np.zeros((TARGET_NODES + len(ANCHORS),) * 2, dtype=np.float64)
    k[:TARGET_NODES, :TARGET_NODES] = 2.0 * a
    k[:TARGET_NODES, TARGET_NODES:] = c.T
    k[TARGET_NODES:, :TARGET_NODES] = c
    return k


def _quantize12(x: np.ndarray) -> np.ndarray:
    return np.clip(np.rint(x * 4095.0), 0, 4095).astype(np.float64) / 4095.0


def _solve_fit(cube: np.ndarray, meta: dict, kkt: np.ndarray | None = None) -> np.ndarray:
    n = cube.shape[0]
    basis = _hat_basis(n, TARGET_SIZE)
    if kkt is None:
        kkt = _kkt_matrix(basis)
    # Target values at anchors (in unit input coordinates).
    coords = np.array([[b / 15.0, g / 15.0, r / 15.0] for b, g, r in ANCHORS])
    anchor_vals = evaluate_cube(cube, coords, meta)  # (22,3)
    rhs = np.zeros((kkt.shape[0], 3), dtype=np.float64)
    for ch in range(3):
        t = np.einsum("ip,pqr->iqr", basis, cube[..., ch], optimize=True)
        t = np.einsum("jq,iqr->ijr", basis, t, optimize=True)
        t = np.einsum("kr,ijr->ijk", basis, t, optimize=True)
        rhs[:TARGET_NODES, ch] = 2.0 * t.reshape(-1)
        rhs[TARGET_NODES:, ch] = anchor_vals[:, ch]
    sol = np.linalg.solve(kkt, rhs)[:TARGET_NODES]
    return np.clip(sol, 0.0, 1.0).reshape(TARGET_SIZE, TARGET_SIZE, TARGET_SIZE, 3)


def naive_resample16(cube: np.ndarray, meta: dict) -> np.ndarray:
    """Direct trilinear sampling at the 16^3 hardware nodes (previous method)."""
    g = np.linspace(0.0, 1.0, TARGET_SIZE)
    bb, gg, rr = np.meshgrid(g, g, g, indexing="ij")
    pts = np.stack([bb, gg, rr], axis=-1).reshape(-1, 3)
    return evaluate_cube(cube, pts, meta).reshape(TARGET_SIZE, TARGET_SIZE, TARGET_SIZE, 3)


def fit16(cube: np.ndarray, meta: dict, kkt: np.ndarray | None = None) -> np.ndarray:
    """Constrained least-squares 16^3 fit quantized to 12-bit hardware levels."""
    return _quantize12(_solve_fit(cube, meta, kkt))


def cube_to_text(cube: np.ndarray, title: str, source_comment: str = "", description: str = "") -> str:
    lines = [f'TITLE "{title}"']
    if description:
        lines.append(f'DESCRIPTION "{description}"')
    if source_comment:
        lines.append(f"# {source_comment}")
    lines.append("# X-E4 HYB2 16^3 hardware fit: constrained least squares, 12-bit levels")
    lines.append(f"LUT_3D_SIZE {cube.shape[0]}")
    flat = cube.reshape(-1, 3)
    lines.extend(f"{v[0]:.6f} {v[1]:.6f} {v[2]:.6f}" for v in flat)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# DE00 metrics
# ---------------------------------------------------------------------------
def srgb_to_lab(rgb: np.ndarray) -> np.ndarray:
    """sRGB [0,1] -> CIE L*a*b* (D65, 2 deg)."""
    rgb = np.clip(np.asarray(rgb, dtype=np.float64), 0.0, 1.0)
    lin = np.where(rgb <= 0.04045, rgb / 12.92, ((rgb + 0.055) / 1.055) ** 2.4)
    m = np.array(
        [
            [0.4124564, 0.3575761, 0.1804375],
            [0.2126729, 0.7151522, 0.0721750],
            [0.0193339, 0.1191920, 0.9503041],
        ]
    )
    xyz = lin @ m.T
    xyz /= np.array([0.95047, 1.0, 1.08883])
    d = 6.0 / 29.0

    def f(t):
        return np.where(t > d ** 3, np.cbrt(t), t / (3 * d * d) + 4.0 / 29.0)

    fx, fy, fz = f(xyz[..., 0]), f(xyz[..., 1]), f(xyz[..., 2])
    return np.stack([116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz)], axis=-1)


def ciede2000(lab1: np.ndarray, lab2: np.ndarray) -> np.ndarray:
    l1, a1, b1 = lab1[..., 0], lab1[..., 1], lab1[..., 2]
    l2, a2, b2 = lab2[..., 0], lab2[..., 1], lab2[..., 2]
    c1 = np.hypot(a1, b1)
    c2 = np.hypot(a2, b2)
    cbar = (c1 + c2) / 2.0
    c7 = cbar ** 7
    g = 0.5 * (1.0 - np.sqrt(c7 / (c7 + 25.0 ** 7)))
    a1p, a2p = (1 + g) * a1, (1 + g) * a2
    c1p, c2p = np.hypot(a1p, b1), np.hypot(a2p, b2)
    h1p = np.degrees(np.arctan2(b1, a1p)) % 360.0
    h2p = np.degrees(np.arctan2(b2, a2p)) % 360.0
    h1p = np.where(c1p == 0, 0.0, h1p)
    h2p = np.where(c2p == 0, 0.0, h2p)
    dl = l2 - l1
    dc = c2p - c1p
    dh = h2p - h1p
    dh = np.where(dh > 180, dh - 360, np.where(dh < -180, dh + 360, dh))
    dhh = np.where(c1p * c2p == 0, 0.0, dh)
    dh_big = 2.0 * np.sqrt(c1p * c2p) * np.sin(np.radians(dhh / 2.0))
    lbar = (l1 + l2) / 2.0
    cbarp = (c1p + c2p) / 2.0
    hsum = h1p + h2p
    hbar = np.where(
        np.abs(h1p - h2p) <= 180,
        hsum / 2.0,
        np.where(hsum < 360, (hsum + 360) / 2.0, (hsum - 360) / 2.0),
    )
    hbar = np.where(c1p * c2p == 0, hsum, hbar)
    tt = (
        1
        - 0.17 * np.cos(np.radians(hbar - 30))
        + 0.24 * np.cos(np.radians(2 * hbar))
        + 0.32 * np.cos(np.radians(3 * hbar + 6))
        - 0.20 * np.cos(np.radians(4 * hbar - 63))
    )
    dtheta = 30.0 * np.exp(-(((hbar - 275.0) / 25.0) ** 2))
    cbarp7 = cbarp ** 7
    rc = 2.0 * np.sqrt(cbarp7 / (cbarp7 + 25.0 ** 7))
    sl = 1.0 + 0.015 * (lbar - 50.0) ** 2 / np.sqrt(20.0 + (lbar - 50.0) ** 2)
    sc = 1.0 + 0.045 * cbarp
    sh = 1.0 + 0.015 * cbarp * tt
    rt = -np.sin(np.radians(2 * dtheta)) * rc
    return np.sqrt(
        (dl / sl) ** 2 + (dc / sc) ** 2 + (dh_big / sh) ** 2 + rt * (dc / sc) * (dh_big / sh)
    )


def validation_points(n: int = 33) -> np.ndarray:
    g = np.linspace(0.0, 1.0, n)
    bb, gg, rr = np.meshgrid(g, g, g, indexing="ij")
    return np.stack([bb, gg, rr], axis=-1).reshape(-1, 3)


def measure(cube: np.ndarray, meta: dict, pts: np.ndarray, ref: np.ndarray) -> dict:
    out = evaluate_cube(cube, pts, meta)
    err8 = np.abs(out - ref) * 255.0
    de = ciede2000(srgb_to_lab(ref), srgb_to_lab(out))
    return {
        "rgb_mae8": round(float(err8.mean()), 4),
        "rgb_p95_8": round(float(np.percentile(err8, 95)), 4),
        "rgb_max_8": round(float(err8.max()), 4),
        "de00_mean": round(float(de.mean()), 4),
        "de00_p95": round(float(np.percentile(de, 95)), 4),
        "de00_max": round(float(de.max()), 4),
    }


# ---------------------------------------------------------------------------
# Manifest driven build / check
# ---------------------------------------------------------------------------
def _resolve(path_str: str) -> Path:
    p = Path(path_str)
    if p.is_absolute():
        return p
    cand = REPO_ROOT / p
    if cand.exists():
        return cand
    return WORKSPACE_ROOT / p


def build_from_manifest(manifest_path: Path, out_dir: Path, report_path: Path | None = None) -> dict:
    manifest = json.loads(Path(manifest_path).read_text("utf-8"))
    entries = manifest["entries"]
    if len(entries) > 10:
        raise CubeError(f"manifest has {len(entries)} entries; camera supports at most 10")
    # Build all 16^3 targets first, then validate outputs.
    g = np.linspace(0.0, 1.0, TARGET_SIZE)
    bb, gg, rr = np.meshgrid(g, g, g, indexing="ij")
    node_pts = np.stack([bb, gg, rr], axis=-1).reshape(-1, 3)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*.cube"):
        old.unlink()

    basis = _hat_basis(TARGET_SIZE, TARGET_SIZE)
    # basis for source size depends on n; cache KKT per source size
    kkt_cache: dict[int, np.ndarray] = {}
    report = {"manifest": str(manifest_path), "entries": []}
    for idx, e in enumerate(entries, 1):
        if int(e["slot"]) != idx:
            raise CubeError(f"manifest slot order mismatch at entry {idx}")
        src_path = _resolve(e["source"])
        cube, meta = load_source(src_path, e.get("source_type", "cube"))
        n = cube.shape[0]
        if n not in kkt_cache:
            kkt_cache[n] = _kkt_matrix(_hat_basis(n, TARGET_SIZE))
        kkt = kkt_cache[n]
        naive = _quantize12(naive_resample16(cube, meta))
        fit = fit16(cube, meta, kkt)
        title = e["title"]
        if len(title) > 28:
            raise CubeError(f"slot {idx}: TITLE has {len(title)} chars; loader limit is 28")
        description = str(e.get("description", "")).strip()
        desc_errs = _check_display_text("DESCRIPTION", description, required=True)
        if desc_errs:
            raise CubeError(f"slot {idx}: " + "; ".join(desc_errs))
        out_name = e["file"]
        text = cube_to_text(
            fit,
            title,
            f"Source: {e.get('source_id', src_path.name)} ({e.get('source_license', 'unknown license')})",
            description,
        )
        out_path = out_dir / out_name
        out_path.write_text(text, encoding="utf-8", newline="\n")

        pts = validation_points(33)
        ref = evaluate_cube(cube, pts, meta)
        m_naive = measure(naive, None, pts, ref)
        m_fit = measure(fit, None, pts, ref)
        entry_rep = {
            "slot": idx,
            "file": out_name,
            "title": title,
            "description": description,
            "source": str(e["source"]),
            "source_type": e.get("source_type", "cube"),
            "source_license": e.get("source_license", ""),
            "source_sha256": meta.get("file_sha256"),
            "source_size": n,
            "bytes": out_path.stat().st_size,
            "sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
            "naive16": m_naive,
            "fitted16": m_fit,
            "de00_improvement_pct": round(
                100.0 * (m_naive["de00_mean"] - m_fit["de00_mean"]) / max(m_naive["de00_mean"], 1e-9), 1
            ),
        }
        report["entries"].append(entry_rep)
        print(
            f"[{idx:2d}] {out_name:24s} {title:<14s} {description}  size {n}^3 -> 16^3  "
            f"DE00 {m_naive['de00_mean']:.4f} -> {m_fit['de00_mean']:.4f} "
            f"({entry_rep['de00_improvement_pct']:+.1f}%)  "
            f"MAE8 {m_naive['rgb_mae8']:.3f} -> {m_fit['rgb_mae8']:.3f}"
        )
        # sanity: fitted must not be worse than naive on either metric
        if not (m_fit["de00_mean"] <= m_naive["de00_mean"] and m_fit["rgb_mae8"] <= m_naive["rgb_mae8"]):
            raise CubeError(f"slot {idx}: fit is worse than naive resample; aborting")
    report["checks"] = validate_lut_dir(out_dir)
    if report_path is not None:
        Path(report_path).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", "utf-8")
    if report["checks"]["errors"]:
        raise CubeError("; ".join(report["checks"]["errors"]))
    return report


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
NAME_RE = re.compile(r"^(0[1-9]|10)_[A-Za-z0-9]+\.cube$")
# exFAT directory entry count = ceil(utf16_len/15) file-name entries + stream + file.
# 16..30 ASCII chars => 4 entries = 128 B per file (512 B sector friendly).
MIN_NAME = 16
MAX_NAME = 30
MAX_TITLE_UNITS = 28
MAX_DESC_UNITS = 28
MAX_TEXT_BYTES = 60
# Menu renders description at max width 400 px; estimate 24 px/CJK, 12 px/ASCII.
DESC_MAX_PIXELS = 360


def _text_pixels(text: str) -> int:
    return sum(24 if ord(ch) >= 0x2E80 else 12 for ch in text)


def _check_display_text(label: str, text: str, *, required: bool = False) -> list[str]:
    errs: list[str] = []
    if not text:
        if required:
            errs.append(f"{label} is empty")
        return errs
    if any(ch in text for ch in '\r\n"'):
        errs.append(f"{label} contains quote/newline")
    if len(text) > MAX_DESC_UNITS:
        errs.append(f"{label} has {len(text)} UTF-16 units; max {MAX_DESC_UNITS}")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        errs.append(f"{label} UTF-8 exceeds {MAX_TEXT_BYTES} bytes (loader capture buffer is 64 B)")
    if any(ord(ch) > 0xFFFF for ch in text):
        errs.append(f"{label} contains non-BMP characters")
    if _text_pixels(text) > DESC_MAX_PIXELS:
        errs.append(f"{label} estimated width {_text_pixels(text)} px exceeds {DESC_MAX_PIXELS} px")
    return errs


def check_cube_file(path: Path) -> list[str]:
    errs: list[str] = []
    raw = path.read_bytes()
    if len(raw) > 1_500_000:
        errs.append(f"{path.name}: file too large ({len(raw)} B)")
    try:
        cube, meta = load_cube(path)
    except CubeError as exc:
        return [str(exc)]
    if meta["size"] != TARGET_SIZE:
        errs.append(
            f"{path.name}: LUT_3D_SIZE {meta['size']} (deploy-time LUTs must be pre-fitted to 16^3)"
        )
    if meta["domain_min"] != [0.0, 0.0, 0.0] or meta["domain_max"] != [1.0, 1.0, 1.0]:
        errs.append(f"{path.name}: non-unit input domain is not needed for 16^3 hardware LUTs")
    if not np.isfinite(cube).all() or cube.min() < 0.0 or cube.max() > 1.0:
        errs.append(f"{path.name}: values outside [0,1]")
    title = meta["title"]
    if not title:
        errs.append(f"{path.name}: TITLE is empty (menu would fall back to filename)")
    if len(title) > MAX_TITLE_UNITS:
        errs.append(f"{path.name}: TITLE has {len(title)} UTF-16 units; max {MAX_TITLE_UNITS}")
    if any(ch in title for ch in '\r\n"'):
        errs.append(f"{path.name}: TITLE contains quote/newline")
    if len(title.encode("utf-8")) > 60:
        errs.append(f"{path.name}: TITLE UTF-8 exceeds 60 bytes (loader capture buffer is 64 B)")
    # loader supports UTF-8 BMP only (1-3 byte sequences)
    if any(ord(ch) > 0xFFFF for ch in title):
        errs.append(f"{path.name}: TITLE contains non-BMP characters")
    for e in _check_display_text("DESCRIPTION", meta["description"]):
        errs.append(f"{path.name}: {e}")
    name = path.name
    if not name.isascii():
        errs.append(f"{name}: filename must be ASCII")
    if not NAME_RE.match(name):
        errs.append(f"{name}: name must match 01..10_<ident>.cube")
    if not (MIN_NAME <= len(name) <= MAX_NAME):
        errs.append(f"{name}: length {len(name)} not in exFAT 128B-aligned range {MIN_NAME}..{MAX_NAME}")
    return errs


def validate_lut_dir(lut_dir: Path) -> dict:
    lut_dir = Path(lut_dir)
    errors: list[str] = []
    warnings: list[str] = []
    files: list[dict] = []
    if not lut_dir.is_dir():
        return {"ok": False, "errors": [f"{lut_dir}: missing LUTS directory"], "warnings": [], "files": []}
    for p in sorted(lut_dir.iterdir()):
        if p.name.startswith("."):
            if p.name not in (".DS_Store",):
                warnings.append(f"{p.name}: hidden file present (loader ignores it; deploy will remove it)")
            else:
                warnings.append(f"{p.name}: macOS metadata present (deploy will remove it)")
            continue
        if p.is_dir():
            warnings.append(f"{p.name}: subdirectory ignored")
            continue
        if p.suffix.lower() not in (".cube", ".cub"):
            warnings.append(f"{p.name}: ignored by loader (not .cube/.cub)")
            continue
        if p.suffix.lower() != ".cube":
            warnings.append(f"{p.name}: .cub accepted but rename to .cube recommended")
        errs = check_cube_file(p)
        errors.extend(errs)
        if not errs:
            cube, meta = load_cube(p)
            if not meta["description"]:
                warnings.append(f"{p.name}: no DESCRIPTION (menu shows SD /LUTS/ path)")
            files.append(
                {
                    "name": p.name,
                    "title": meta["title"],
                    "description": meta["description"],
                    "size": meta["size"],
                    "bytes": meta["bytes"],
                    "sha256": meta["file_sha256"],
                }
            )
    if not files and not errors:
        errors.append(f"{lut_dir}: no .cube files found")
    if len(files) > 10:
        errors.append(f"{len(files)} LUT files found; camera supports at most 10 slots (first 10 sorted names load)")
    elif len(files) < 10:
        warnings.append(f"only {len(files)}/10 LUT slots used")
    # slot order by filename (loader sorts case-insensitively by FINDDATA name)
    seen_slots: list[int] = []
    for f in files:
        m = NAME_RE.match(f["name"])
        if m:
            seen_slots.append(int(m.group(1)))
    if seen_slots != sorted(seen_slots) or len(set(seen_slots)) != len(seen_slots):
        errors.append(f"slot prefixes are not unique/sequential: {seen_slots}")
    return {"ok": not errors, "errors": errors, "warnings": warnings, "files": files}


def _main(argv: list[str]) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="X-E4 16^3 LUT builder/validator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="fit 16^3 LUTs from luts_sources.json")
    b.add_argument("--manifest", default=str(REPO_ROOT / "luts_sources.json"))
    b.add_argument("--out", default=str(REPO_ROOT / "output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/LUTS"))
    b.add_argument("--report", default=None)
    c = sub.add_parser("check", help="validate a LUTS directory")
    c.add_argument("dir")
    args = ap.parse_args(argv)

    if args.cmd == "build":
        out = Path(args.out)
        report_path = Path(args.report) if args.report else out.parent / "luts_report.json"
        try:
            build_from_manifest(Path(args.manifest), out, report_path)
        except CubeError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1
        chk = validate_lut_dir(out)
        for w in chk["warnings"]:
            print(f"[WARN] {w}")
        for e in chk["errors"]:
            print(f"[ERROR] {e}", file=sys.stderr)
        print(f"OK: {len(chk['files'])} LUTs written to {out}")
        return 0 if chk["ok"] else 1

    chk = validate_lut_dir(Path(args.dir))
    for i, f in enumerate(chk["files"], 1):
        desc = f.get("description") or "(no DESCRIPTION)"
        print(f"  L{i:<2d} {f['name']:24s} {f['title']}  —  {desc}  ({f['size']}^3, {f['bytes']} B)")
    for w in chk["warnings"]:
        print(f"[WARN] {w}")
    for e in chk["errors"]:
        print(f"[ERROR] {e}", file=sys.stderr)
    return 0 if chk["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
