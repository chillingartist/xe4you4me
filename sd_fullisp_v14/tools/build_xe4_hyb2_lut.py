"""Build X-E4 v2.01 HYB2 r14 (Multi-language ZH-CN + official X-M5 EN Film Sim descriptions).

Run with `python -B tools/build_xe4_hyb2_lut.py` from `sd_fullisp_v14/`.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True

import custom_lut
import isp_overlay as ov
import r7_layout as r7
from isp_overlay import (
    B1,
    B5,
    B6,
    B7,
    HYB2_HDR_SIZE,
    HYB2_MAGIC,
    HYB2_META_MAX,
    HYB2_STUB_BASE,
    OUT_DIR,
    ROOT,
    SLOT_A_BASE,
    STOCK_DAT,
    STOCK_SHA,
    apply_r7_overlay,
    cs,
    hyb2,
    packer,
    sdb,
    sha,
)
from test_sd14 import verify_all_unicorn
from verify_fullisp import check_sd_start, verify_isp


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--validate", action="store_true")
    args = parser.parse_args()

    raw_stock = STOCK_DAT.read_bytes()
    assert sdb.sha256_hex(raw_stock) == STOCK_SHA and len(raw_stock) == 50136328
    cdat = raw_stock.translate(packer.COMPLEMENT)

    custom_lut.fixtures()
    origs, base_imgs, slot_a_buf, meta = r7.build_r7_ram_base(raw_stock, ROOT)
    previous = dict(base_imgs)
    patched = dict(base_imgs)
    syms, layout = apply_r7_overlay(origs, patched, slot_a_buf, meta)
    slot_a = bytes(slot_a_buf)
    print(
        f"Built r7 SLOT_A + donor RAM @ {SLOT_A_BASE:#x}: {len(slot_a)} bytes "
        f"(ceil {r7.SLOT_A_STATIC_CEIL - SLOT_A_BASE} B, relocated {meta['gvff_relocated']} IMG1 GVFF icons)"
    )
    print(f"SD cube loader @ {r7.SD_LOADER_CAVE_VA:#x}: {layout['sd_loader']['sd_loader_bytes']} B")
    for k, v in meta["lut_sources"].items():
        print(f"  {k}: {v}")

    regions: list[tuple[int, bytes]] = []
    for slot, base in [(1, B1), (3, r7.B3), (5, B5), (6, B6), (7, B7)]:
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

    meta_buf = bytearray(HYB2_HDR_SIZE)
    id1_off = len(meta_buf); meta_buf += id1
    id2_off = len(meta_buf); meta_buf += id2
    zeros_off = len(meta_buf)
    for za, zs in zeros:
        meta_buf += struct.pack("<2I", za, zs)
    reg_off = len(meta_buf)
    meta_buf += bytes(len(regions) * 12)
    for i, (va, data) in enumerate(regions):
        doff = len(meta_buf)
        meta_buf += data
        struct.pack_into("<3I", meta_buf, reg_off + i * 12, va, len(data), doff)
    if len(meta_buf) % 4:
        meta_buf += bytes(4 - (len(meta_buf) % 4))
    meta_len = len(meta_buf)
    assert meta_len <= HYB2_META_MAX, f"HYB2 meta {meta_len} > {HYB2_META_MAX}"

    slot_a_off = meta_len
    slot_a_size = len(slot_a)
    payload_buf = bytearray(meta_buf) + slot_a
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

    stub = r7.assemble_hyb2_r7_stub()
    assert not any(
        i.mnemonic.startswith("v")
        for k in range(0, len(stub), 4)
        for i in cs.disasm(stub[k : k + 4], HYB2_STUB_BASE + k)
    )
    assert patched[5][0x012A_C220 - B5 : 0x012A_C248 - B5] == origs[5][0x012A_C220 - B5 : 0x012A_C248 - B5]
    assert patched[5][0x013D_9E60 - B5 : 0x013D_9EFB - B5] == previous[5][0x013D_9E60 - B5 : 0x013D_9EFB - B5]

    print("Running all 19 Unicorn ARM32 verification tests for r7...")
    verify_all_unicorn(stub, payload, meta_len, slot_a, origs, patched, syms, meta)

    # Patch X-E4 stage-2 loader (256 KiB) with 4 HYB2 hooks + green LED latch + stub + payload
    loader = bytearray(cdat[0x20274 : 0x60274])
    assert sdb._u32(loader, 0xADB0) == 1
    led_writes, green_pin = sdb.verified_xe4_green_led_writes(origs[5], loader)
    sdb._put_u32(loader, sdb.XE4_GPIO_PORT14_OFF + 20, sdb._u32(loader, sdb.XE4_GPIO_PORT14_OFF + 20) | (1 << green_pin))

    def arm_b(pc: int, tgt: int, cond: int = 0xE, link: bool = False) -> int:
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

    extra = verify_isp(origs, previous, patched, raw_stock, slot_a, syms, ffboot)
    extra["sd_loader"] = check_sd_start(ffinit, ffboot)

    report = {
        "milestone": "X-E4 2.01 SD r10 - Fix Slot 3 FINDDATA full-path double-prefix bug & exFAT 8.3 .UB~/.C~B extension matching (keeps hardware-verified r9 X-M5 350x68 banners & 2-line ZH text)",
        "extra_tests": extra,
        "isp_layout": layout,
        "donor_base": layout["donor_base"],
        "donor_bytes": slot_a_size - meta["slot_a_pre_donor_len"],
        "notes": [
            "Zero-flash SD Fast-Boot (HYB2); internal NOR remains 100% stock X-E4 v2.01.",
            "Movie Mode (0x0430) and Playback In-Camera RAW Conversion (0x067d) extended with independent active slots.",
            "r8 fix preserved: get_active_slot detects Playback/RAW Conversion via u16 [0x01ae_ea58] == 0x02e9 (verified from 0x01dc96f4).",
            "r9 fix hardware-verified: All 3 Direct Menu 350x68 colored film-box banner renderers + native multi-line string engine with official X-M5 2-line ZH NN/RA descriptions.",
            "r10 fix: Slot 3 FS_FINDFIRST/FS_FINDNEXT returns full path (A:\\LUTS\\...) in FINDDATA+0x00; pass directly to FS_OPEN without double prefixing and strip directory before basename/TITLE/desc.",
            "r10 fix: Accept exFAT 8.3 mangled .cube extensions (.UB~ for long names, .C~B for short names) alongside .cube and .cub; attr mask 0x1e skips hidden/sys/vol/dir.",
            "r11 table-driven str_rec_lookup loop (now in SLOT_A; the old IMG7 0x03dd8fc0 slot hosts the playback FilmMode hook).",
            "r12 fix hardware-verified: Playback RAW Conversion (DESC_RAW_FSIM 0x014f1b9c) row[1] uses 36x36 Direct Menu film-canister GVFF icons (0xff000eda..0xff000ee5) and row[3] uses right-aligned (flag=2, max_w=440) 1-line Film Sim names (0x0109..0x0114).",
            "r13 fix hardware-verified: Explicit IN_RAW_DEV_VA (0x00e8_7fe0, zeroed in 36 B boot ctrl block) fixes RAW处理 Q-save routing across NN/RA/L1..LX/Provia.",
            "r14 fix: Language-aware str_rec_lookup (64 B in SLOT_A) reads u8 [0x01a6_d634] (5=ZH-CN, else EN/fallback) to serve official X-M5 2-line ZH-CN or 3-line ASCII EN descriptions for NN/RA so descriptions never disappear when switching to English or other languages.",
            "r8 INFO sample-photo hook (0x03ac_5d6c) preserved.",
            "Film Simulation Bracketing (0x0438..0x043a) intentionally untouched per scope.",
            "On-camera Cortex-A7 ARM32 SD scanner reads A:\\LUTS\\*.cube/*.cub/*.ub~/*.c~b at first menu open (max 10 runtime slots in 0x00ec0000..0x00f10000).",
            "Fixed-point Q12 trilinear resampling verified <= 2 LSB max error vs float64 custom_lut.decode (<= 1 LSB on 33^3/65^3/17^3 unit-domain).",
            "r14 multi-language descriptions verified offline in Unicorn only; real-camera language-switch check required.",
            "Playback FilmMode decode hook: IMG7 0x0417cbbc default branch 0x0417ccdc -> 52 B stub in IMG7 cave 0x03dd8fc0 maps custom EXIF codes to virtual playback indices 16..27 (NN 0xA00->16, RA 0xB00->17, L1..L10 0x901..0x90A->18..27); stock parity 85 cases + custom 24 cases Unicorn-verified. Playback film predicate hook (0x03a903e8 via 12 B IMG7 cave veneer) reports 16..27 as stock slot 14, and the shared GVFF lookup helper (SLOT_A) redirects stock 36x36 film badges 0xff0003a9..0xff0003ba to our matching 36x36 OSD badges 0xff000ef2+k (NN/RA/L1..L10) while a custom index is active, so playback shows the custom badge/name.",
            "exFAT fix: Slot 3 PrFILE2 count=2 read-only directory readers (0x00e389d0 & 0x00e3af48) use 2-sector contiguous scratch buffer (use_scratch=1) so cross-sector directory entries are never dropped; 0x00e35c90 preserves 3-char ASCII [0-9A-Za-z_-] prefix + '~' + 4 hex hash digits for numbered 01_..10_ .cube files; sd_cube_loader filters leading-dot basenames on full A:\\LUTS\\... paths (._* AppleDouble / .ub~ / .DS_Store).",
        ],
        "xe4_stock_sha256": sdb.sha256_hex(raw_stock),
        "xm5_stock_sha256": "0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c",
        "xm5_slot7_sha256": "8bd88929e684021633b7eedef4669794fc15077c5b59318f5a136322551d621f",
        "flash_writes": 0,
        "loader_stub_sha256": sha(stub),
        "stub_vector_instructions": 0,
        "fast_read": False,
        "preloader_flag_e20008": 0,
        "film_sim_keys": "25..36 (Still/Movie), 18..29 (RAW Conv)",
        "hardware_verified": False,
        "unicorn_tests_passed": "19/19",
        "img1_diff_regions": 0,
        "gvff_relocated_to_slot_a": meta["gvff_relocated"],
        "film_sim_gvff_icons": "48 (12 NN/RA/L1..L9/LX x Main/Direct/Q/OSD, 0xff000ece..0xff000efd) + 6 350x68 banners (0xff000efe..0xff000f03)",
        "string_ids": "0x0cd4..0x0ceb (Film Sim), 0x0109..0x0114 (RAW Conv right-aligned names), 0x0400..0x0402 (XPan)",
        "regions_count": len(regions),
        "overlay_bytes": total_reg_bytes,
        "hyb2_meta_bytes": meta_len,
        "slot_a_base": hex(SLOT_A_BASE),
        "slot_a_bytes": slot_a_size,
        "sd_lut_pool": f"{r7.SD_LUT_POOL_VA:#x}..{r7.SD_LUT_POOL_VA + r7.MAX_SD_LUTS * 0x8000:#x}",
        "ctrl_block": f"{r7.CTRL_BASE_VA:#x}..{r7.CTRL_BASE_VA + r7.CTRL_SIZE:#x}",
        "lut_sources": meta["lut_sources"],
        "symbols": {k: hex(v) for k, v in syms.items()},
        "ffinit": {"bytes": len(ffinit), "crc32": hex(sdb.crc32_u32(ffinit)), "sha256": sdb.sha256_hex(ffinit)},
        "ffboot": {"bytes": len(ffboot), "crc32": hex(sdb.crc32_u32(ffboot)), "sha256": sdb.sha256_hex(ffboot)},
    }

    folder = OUT_DIR
    archive = folder.with_suffix(".zip")
    if args.validate:
        print("No files published. Validation complete.", report["ffboot"])
        return

    def verify_archive() -> None:
        with zipfile.ZipFile(archive) as f:
            assert f.namelist() == ["ffinit.bin", "ffboot.bin"] and f.testzip() is None
            assert f.read("ffinit.bin") == ffinit and f.read("ffboot.bin") == ffboot

    if args.check or folder.exists():
        assert (folder / "ffinit.bin").read_bytes() == ffinit
        assert (folder / "ffboot.bin").read_bytes() == ffboot
        assert json.loads((folder / "build_report.json").read_text("utf-8")) == report
        verify_archive()
        print("Verified existing output byte for byte.", folder)
        return

    assert not archive.exists()
    folder.mkdir(parents=True, exist_ok=False)
    for name, data in [
        ("ffinit.bin", ffinit),
        ("ffboot.bin", ffboot),
        ("build_report.json", json.dumps(report, indent=2).encode()),
    ]:
        path = folder / name
        with path.open("xb") as stream:
            stream.write(data)
        assert path.read_bytes() == data
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as f:
        f.writestr("ffinit.bin", ffinit)
        f.writestr("ffboot.bin", ffboot)
    verify_archive()
    print("SD r14 build ready:", folder, report["ffboot"])


if __name__ == "__main__":
    main()
