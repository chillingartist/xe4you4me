#!/usr/bin/env python3
"""Validate and deploy the X-E4 HYB2 SD payload (firmware + /LUTS) in one step.

Usage:
    python -B deploy_sd.py --check                    # validate output firmware + LUTS
    python -B deploy_sd.py --rebuild                  # re-fit 16^3 LUTs from luts_sources.json
    python -B deploy_sd.py --stage ./sd_stage         # build a clean staging folder
    python -B deploy_sd.py --sd /Volumes/XE4 --eject  # write to a mounted SD card

The LUTS directory is always deleted and recreated (not patched in place) so
exFAT directory entry tombstones / 512-byte sector offsets from earlier macOS
copies do not accumulate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _ensure_numpy() -> None:
    """Use the project venv automatically when the current interpreter lacks numpy."""
    try:
        import numpy  # noqa: F401
        return
    except ModuleNotFoundError:
        pass
    venv_dir = (ROOT / ".venv").resolve()
    venv_py = venv_dir / "bin" / "python"
    in_venv = Path(sys.prefix).resolve() == venv_dir
    if venv_py.is_file() and not in_venv and not os.environ.get("_XE4_VENV_REEXEC"):
        os.environ["_XE4_VENV_REEXEC"] = "1"
        os.execv(str(venv_py), [str(venv_py), str(Path(__file__).resolve()), *sys.argv[1:]])
    raise SystemExit(
        "[ERROR] numpy is required: run with .venv/bin/python, or install it with: pip3 install numpy"
    )


_ensure_numpy()
sys.path.insert(0, str(ROOT / "tools"))
import xe4_lut16 as L  # noqa: E402

OUT_DIR = ROOT / "output" / "XE4_HYB2_XPAN_FULLISP_XM5_v201_r14"
LUTS_DIR = OUT_DIR / "LUTS"
REPORT_PATH = OUT_DIR / "build_report.json"
MANIFEST_PATH = ROOT / "luts_sources.json"
LUT_REPORT_PATH = OUT_DIR / "luts_report.json"
FIRMWARE_FILES = ("ffinit.bin", "ffboot.bin")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_output() -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    for name in FIRMWARE_FILES:
        p = OUT_DIR / name
        if not p.is_file():
            errors.append(f"missing firmware output: {p}")
    if REPORT_PATH.is_file():
        rep = json.loads(REPORT_PATH.read_text("utf-8"))
        for name, key in (("ffinit.bin", "ffinit"), ("ffboot.bin", "ffboot")):
            if key in rep and (OUT_DIR / name).is_file():
                actual = sha256_file(OUT_DIR / name)
                if rep[key].get("sha256") != actual:
                    errors.append(f"{name}: sha256 does not match build_report.json")
                if rep[key].get("bytes") != (OUT_DIR / name).stat().st_size:
                    errors.append(f"{name}: size does not match build_report.json")
    else:
        warnings.append("build_report.json missing; firmware hash cross-check skipped")

    chk = L.validate_lut_dir(LUTS_DIR)
    errors.extend(chk["errors"])
    warnings.extend(chk["warnings"])
    return errors, warnings


def print_summary() -> None:
    print(f"Firmware dir : {OUT_DIR}")
    for name in FIRMWARE_FILES:
        p = OUT_DIR / name
        if p.is_file():
            print(f"  {name:10s} {p.stat().st_size:>8} B  sha256 {sha256_file(p)}")
    chk = L.validate_lut_dir(LUTS_DIR)
    if chk["files"]:
        print(f"LUTS dir     : {LUTS_DIR} ({len(chk['files'])}/10 slots)")
        for i, f in enumerate(chk["files"], 1):
            desc = f.get("description") or "(no DESCRIPTION)"
            print(f"  L{i:<2d} {f['name']:24s} {f['title']}  —  {desc}  ({f['size']}^3, {f['bytes']} B)")
    for w in chk["warnings"]:
        print(f"[WARN] {w}")


def _clean_mac_metadata(path: Path) -> None:
    for p in [path, *path.glob("._*"), *path.glob(".DS_Store")]:
        if p.is_file() or p.is_dir():
            subprocess.run(["xattr", "-c", str(p)], capture_output=True)
    for p in path.glob("._*"):
        p.unlink(missing_ok=True)
    (path / ".DS_Store").unlink(missing_ok=True)


def _copy_clean(src: Path, dst: Path) -> None:
    shutil.copyfile(src, dst)
    subprocess.run(["xattr", "-c", str(dst)], capture_output=True)


def write_payload(target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    lut_dir = target / "LUTS"
    if lut_dir.exists():
        shutil.rmtree(lut_dir)
    lut_dir.mkdir()

    for name in FIRMWARE_FILES:
        _copy_clean(OUT_DIR / name, target / name)

    for src in sorted(LUTS_DIR.glob("*.cube")):
        _copy_clean(src, lut_dir / src.name)

    _clean_mac_metadata(target)
    _clean_mac_metadata(lut_dir)
    if os.uname().sysname == "Darwin":
        subprocess.run(["sync"], check=False)
        # dot_clean is harmless and clears AppleDouble leftovers if available
        subprocess.run(["dot_clean", "-m", str(target)], capture_output=True)

    # Post-copy verification
    for name in FIRMWARE_FILES:
        if sha256_file(target / name) != sha256_file(OUT_DIR / name):
            raise SystemExit(f"[ERROR] copy verification failed for {target / name}")
    for src in sorted(LUTS_DIR.glob("*.cube")):
        if sha256_file(lut_dir / src.name) != sha256_file(src):
            raise SystemExit(f"[ERROR] copy verification failed for {lut_dir / src.name}")
    extra = sorted(p.name for p in lut_dir.iterdir() if p.name not in {s.name for s in LUTS_DIR.glob("*.cube")})
    if extra:
        raise SystemExit(f"[ERROR] unexpected files in {lut_dir}: {extra}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="X-E4 HYB2 SD payload validator / deployer")
    ap.add_argument("--check", action="store_true", help="validate output firmware and LUTS")
    ap.add_argument("--rebuild", action="store_true", help="re-fit 16^3 LUTs from luts_sources.json")
    ap.add_argument("--stage", metavar="DIR", help="write a clean staging folder")
    ap.add_argument("--sd", metavar="PATH", help="write directly to a mounted SD card (/Volumes/...)")
    ap.add_argument("--eject", action="store_true", help="eject after --sd deploy")
    args = ap.parse_args(argv)
    if not any([args.check, args.rebuild, args.stage, args.sd]):
        ap.print_help()
        return 2

    if args.rebuild:
        try:
            L.build_from_manifest(MANIFEST_PATH, LUTS_DIR, LUT_REPORT_PATH)
        except L.CubeError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1
        print(f"Rebuilt {LUTS_DIR} from {MANIFEST_PATH.name}")

    errors, warnings = check_output()
    print_summary()
    for w in warnings:
        print(f"[WARN] {w}")
    for e in errors:
        print(f"[ERROR] {e}", file=sys.stderr)
    if errors:
        return 1
    if args.check and not (args.stage or args.sd):
        print("OK: firmware and LUTS pass all checks.")
        return 0

    if args.stage:
        stage = Path(args.stage).expanduser().resolve()
        if stage.exists() and any(stage.iterdir()) and not (stage / "ffinit.bin").exists():
            print(f"[ERROR] staging dir {stage} is not empty and does not look like a payload dir", file=sys.stderr)
            return 1
        write_payload(stage)
        print(f"Staged clean payload at {stage}")

    if args.sd:
        sd = Path(args.sd).expanduser().resolve()
        if not sd.is_dir():
            print(f"[ERROR] SD mount path does not exist: {sd}", file=sys.stderr)
            return 1
        if os.uname().sysname == "Darwin" and not str(sd).startswith("/Volumes/"):
            print(f"[ERROR] refusing to write outside /Volumes: {sd}", file=sys.stderr)
            return 1
        write_payload(sd)
        print(f"Deployed clean payload to {sd}")
        if args.eject:
            if os.uname().sysname != "Darwin":
                print("[WARN] --eject only implemented on macOS; eject manually")
            else:
                subprocess.run(["diskutil", "eject", str(sd)], check=False)
                print(f"Ejected {sd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
