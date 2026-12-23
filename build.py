"""One-command builder for xe4you&4me (Fujifilm X-E4 v2.01 HYB2 r14 SD Fast-Boot).

Usage:
    python -B build.py            # Build & run full offline verification
    python -B build.py --check    # Build, verify, and check outputs
    python -B build.py --validate # Run validation mode
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIRMWARE_DIR = ROOT / "firmware"
UNPACKED_XM5 = ROOT / "unpacked_xm5"
OUT_DIR = ROOT / "output" / "XE4_HYB2_XPAN_FULLISP_XM5_v201_r14"

REQUIRED_FIRMWARE = (
    (
        "FWUP0026.DAT",
        "Fujifilm X-E4 v2.01",
        "ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2",
    ),
    (
        "FWUP0034_XM5.DAT",
        "Fujifilm X-M5 v1.30 (renamed from FWUP0034.DAT)",
        "0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c",
    ),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_firmware_inputs() -> bool:
    ok = True
    for filename, label, expected_sha in REQUIRED_FIRMWARE:
        path = FIRMWARE_DIR / filename
        if not path.is_file():
            print(f"[MISSING] {path}")
            print(f"  请下载官方固件 {label} 并放置到 firmware/{filename}")
            print(f"  Download official {label} and place it at firmware/{filename}")
            print(f"  Expected SHA-256: {expected_sha}")
            ok = False
            continue
        actual_sha = sha256_file(path)
        if actual_sha != expected_sha:
            print(f"[MISMATCH] {path}")
            print(f"  Label   : {label}")
            print(f"  Expected: {expected_sha}")
            print(f"  Actual  : {actual_sha}")
            ok = False
        else:
            print(f"[OK] {filename} ({actual_sha[:16]}...)")
    return ok


def ensure_xm5_unpacked() -> None:
    slot6 = UNPACKED_XM5 / "xm5_slot6.bin"
    slot7 = UNPACKED_XM5 / "xm5_slot7.bin"
    if slot6.is_file() and slot7.is_file():
        print("[OK] unpacked_xm5/xm5_slot6.bin & xm5_slot7.bin already present")
        return
    print("[STEP] Unpacking X-M5 donor firmware (tools/unpack_xm5.py)...")
    res = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools" / "unpack_xm5.py")],
        cwd=ROOT,
    )
    if res.returncode != 0:
        sys.exit(res.returncode)
    if not (slot6.is_file() and slot7.is_file()):
        print("[ERROR] unpack_xm5.py finished without producing xm5_slot6.bin / xm5_slot7.bin")
        sys.exit(1)


def main() -> None:
    if not check_firmware_inputs():
        print("\n本仓库不包含任何富士官方固件文件。请自行从富士官网下载后重试。")
        print("This repository does NOT include Fujifilm firmware binaries. Provide your own copies and re-run.")
        sys.exit(1)

    ensure_xm5_unpacked()

    build_script = ROOT / "sd_fullisp_v14" / "tools" / "build_xe4_hyb2_lut.py"
    cmd = [sys.executable, "-B", str(build_script), *sys.argv[1:]]
    print(f"[STEP] Running {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=ROOT / "sd_fullisp_v14")
    if res.returncode != 0:
        sys.exit(res.returncode)

    ffinit = OUT_DIR / "ffinit.bin"
    ffboot = OUT_DIR / "ffboot.bin"
    if ffinit.is_file() and ffboot.is_file():
        print("\n=== Build Complete / 构建完成 ===")
        print(f"  ffinit.bin: {ffinit} ({ffinit.stat().st_size} B, sha256={sha256_file(ffinit)})")
        print(f"  ffboot.bin: {ffboot} ({ffboot.stat().st_size} B, sha256={sha256_file(ffboot)})")
        print("\nSD Card Setup / SD 卡安装:")
        print("  1. Copy ffinit.bin and ffboot.bin to the root of your FAT32/exFAT SD card.")
        print("  2. (Optional) Place up to 10 .cube 3D LUT files in /LUTS/ on the SD card.")
        print("  3. Hold [Front Command Dial (press) + Top Fn] while powering on the X-E4.")
        print("  4. Remove the SD card (or power on normally) to boot 100% stock internal NOR firmware.")


if __name__ == "__main__":
    main()
