# xe4you&4me

English | [简体中文](README_ZH.md)

> **Fujifilm X-E4 v2.01 — Zero-Flash SD Fast-Boot (`HYB2 r14`) Patcher**

> **Safety & Copyright Notice**
> - This repository contains **NO proprietary Fujifilm firmware binaries** (no `FWUP0026.DAT`, `FWUP0034.DAT`, `ffinit.bin`, `ffboot.bin`, or unpacked images). You must download the official firmware files from Fujifilm and build locally.
> - Uses the **Zero-Flash SD Fast-Boot (`HYB2`)** architecture: internal NOR flash remains **100% stock X-E4 v2.01** with **zero NOR writes**. Powering on normally or removing the SD card immediately boots stock firmware.
> - Experimental firmware modification carries inherent risks. Use at your own risk.
> - **Safe to power off on added aspect ratios**: before the settings image is committed, the firmware clamps the added aspect values (`4:3` / `5:4` / `65:24 (XPan)`) to stock `16:9` (settings-shadow hooks at `0x01278410` / `0x0127B62C`). Powering off or rebooting while one of the added ratios is selected can no longer freeze the stock system; the next boot (SD or stock) starts at `16:9` (same behaviour as the X100V 65:24 mod). No need to switch back to a stock ratio before powering off.
> - **Film simulation persists too**: If you power off while an added film simulation (`NOSTALGIC Neg.` / `REALA ACE` / `L1`–`L10`) is selected and boot stock firmware next, stock does not recognise the extended setting value and shows `PRO Neg. Std` (`NS`). This is stock's fallback mapping for an out-of-range value, not firmware corruption; photos and `.RAF` files are unaffected. Switch back to a stock film simulation (e.g. `PROVIA`) before powering off to avoid it. Photos shot on custom slots now record their own EXIF `FilmMode` (`NN` `0xA00`, `RA` `0xB00`, `L1`–`L10` `0x901`–`0x90A`); stock firmware does not know those codes, so it may show such photos without a film icon, but the files themselves are unaffected. On this firmware the playback decode hook maps those codes back to our own custom playback badges (`NN`, `RA`, `L1`–`L10`, drawn as 36×36 film badges) so custom photos show the matching custom icon on playback instead of a stock film icon.

*(Note: GitHub does not allow `&` in repository URLs, so the repository slug is `xe4you4me` while the project title is **xe4you&4me**.)*

---

## Features

| Feature | Description |
| :--- | :--- |
| **Zero-Flash SD Boot (`HYB2`)** | Hold **Front Command Dial (press) + Top `Fn`** at power-on to boot from SD into RAM. Internal NOR stays 100% stock X-E4 v2.01. |
| **X-M5 `NN` & `RA` Full 3-Layer ISP** | Ports full 3-layer ISP parameters from X-M5 v1.30 (17³→16³ LUT projection, color matrix / C & AB tables, B2 tone curves) for **NOSTALGIC Neg. (`NN`)** and **REALA ACE (`RA`)**, while preserving 100% of stock film sims (including `SEPIA` and `ACROS`/`Monochrome`). |
| **Native UI, Banners & EN/ZH Descriptions** | Custom GVFF canister icons, 350×68 colored film-box banners (Direct Menu), and automatic **official X-M5 EN / ZH-CN** description switching based on camera language. |
| **Dynamic SD `/LUTS/*.cube` Loader** | Dynamically loads up to **10 `.cube` 3D LUTs** from `/LUTS/` on the SD card (any `LUT_3D_SIZE` 2–65; deploy tooling pre-fits to the 16³ hardware table). Live View, Still, Movie & Playback supported; **`.RAF` RAW files stay unmodified**. |
| **Chinese LUT Titles + TITLE Priority** | Loader embeds a UTF-8→UTF-16LE decoder so `TITLE` can be Chinese (≤28 chars); any non-empty `TITLE` is always preferred (no exFAT `~` short-name dependency), falling back to the filename stem. |
| **Chinese LUT Title + Description** | `.cube` files can carry both `TITLE` (menu name line) and `DESCRIPTION` (menu description line), both UTF-8 Chinese (≤28 chars / ≤60 bytes); only without `DESCRIPTION` does it fall back to `SD /LUTS/<filename>`. |
| **Optimal 16³ Fitting / SD Deploy Tooling** | `tools/xe4_lut16.py` fits 33³/65³ source LUTs to the X-E4 16³ 12-bit hardware table with anchored constrained least squares (clearly lower error than naive trilinear sampling); `deploy_sd.py` validates, cleans and deploys firmware + LUTS in one step. |
| **EXIF FilmMode Tagging** | Photos shot on custom slots no longer record the stock `0x500` (`PRO Neg. Std`): the EXIF `FilmMode (0x1401)` getter (`IMG6 0x02167ebc`, return site `0x02167ff8` hooked via 12-byte IMG6 veneer → SLOT_A stub) reports the active slot — `NN` → `0xA00`, `RA` → `0xB00`, `L1`–`L10` → `0x901`–`0x90A` (same convention as X-T3 cfw / X-Pro3 EROS LUT rows; official stock slots unchanged). |
| **Playback Custom Name & Icon** | The IMG7 playback FilmMode decoder (`0x0417cbbc`) returns `0xFF` (no film icon) for unknown codes; its default branch (`0x0417ccdc`) is hooked to a 52 B stub in the IMG7 code cave (`0x03dd8fc0`) that stores virtual playback indices `16`–`27` (`NN` → `16`, `RA` → `17`, `L1`–`L10` → `18`–`27`). A 12 B veneer in the last bytes of the same cave hooks the playback film predicate (`0x03a903e8`, via a SLOT_A stub) so those indices select the 36×36 film-badge item, and the shared GVFF lookup helper redirects stock film badges `0xff0003a9`–`0xff0003ba` to our synthesized 36×36 OSD badges `0xff000ef2`–`0xff000efd` (`NN`/`RA`/`L1`–`L10`). Result: playback shows the custom name badge for custom photos; stock photos and stock/unknown codes keep stock behaviour. (The playback display renders a film badge icon only — there is no text field for the long `TITLE` there.) |
| **XPan Aspect Ratios** | Adds `L 4:3`, `L 5:4`, and `L 65:24` (XPan) aspect ratios with live-view crop, resolution labels, 9 GVFF vector icons, and AF-C tracking bbox fix. **Persistence-safe**: the added ratio values are clamped to `16:9` before the settings image is committed, so powering off/rebooting on an added ratio cannot freeze stock firmware (the next boot returns to `16:9`). |
| **C1–C7 Custom LUT Slot Memory** | Every custom-setting library switch/save (`0x0113D9B4`) now mirrors the active Still/Movie/RAW custom LUT slots in the unused tail of each library's 0x400-byte record block: C1–C7 each remember their own slot, switching a library restores it, and library-to-library copies / factory resets carry or clear it consistently. |
| **Still + Movie + Playback RAW Conv** | Full support across Still, Movie (`0x0430`), and Playback **`RAW Conversion` (`0x067d`)** with right-aligned GVFF icon UI, cross-conversion between `L1`–`L10`, and clean Still/Movie/RAW slot isolation. |

### Verification Status
- **`r13` core features** (SD Fast-Boot, XPan, `NN`/`RA` 3-layer ISP, colored banners, dynamic `/LUTS/*.cube`, Movie & RAW Conversion cross-conversion, clean `.RAF` RAW): **hardware-verified on X-E4**.
- **`r14` EN/ZH language description switcher** (via `LANG_ID_VA = 0x01A6_D634`): **offline Unicorn-verified**, pending real-camera language-switch confirmation.
- **Local `r15` workspace changes** (UTF-8 Chinese `TITLE`, always-prefer-`TITLE`, `DESCRIPTION` line, optimally fitted 16³ LUTs, `deploy_sd.py`, EXIF `FilmMode` tagging for custom slots, playback FilmMode decode hook + playback custom name/icon badges, **XPan added-aspect persistence guard**, **C1–C7 custom LUT slot memory**): **offline Unicorn-verified only**, pending real-camera verification; checklist in [`docs/HARDWARE_VERIFICATION.md`](docs/HARDWARE_VERIFICATION.md).

---

## Quick Start

### 1. Prerequisites
- Python 3.10+
- Install dependencies:
  ```bash
  pip install -r requirements.txt
  ```
  (`capstone`, `keystone-engine`, `unicorn`, `numpy`)

### 2. Supply Official Firmware Files
Download the following two official firmware updates from Fujifilm and place them in `firmware/` (rename `FWUP0034.DAT` to `FWUP0034_XM5.DAT`):

| File Path | Official Firmware | Required SHA-256 |
| :--- | :--- | :--- |
| `firmware/FWUP0026.DAT` | Fujifilm **X-E4 v2.01** | `ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2` |
| `firmware/FWUP0034_XM5.DAT` | Fujifilm **X-M5 v1.30** (rename `FWUP0034.DAT`) | `0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c` |

### 3. Build & Verify
```bash
# Build and run full offline Unicorn verification (auto-unpacks X-M5 donor data)
python -B build.py

# Run additional --check verification
python -B build.py --check
```
> **Note**: Always run with `python -B`, never `-O` (integrity assertions are required).

Generated outputs:
- `output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/ffinit.bin`
- `output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/ffboot.bin`

Current output hashes:
- `ffinit.bin`: `43,584 B`, SHA-256 `a2ec5e3a33c040713852841edb8533a41a6381f5df91dd50a96e2c0db45ab839`
- `ffboot.bin`: `494,400 B`, SHA-256 `d93c3764bfeba9f207a60f8c85442f587af5b4c1941f71c501e68de80a568724`

### 4. Prepare `/LUTS` and Deploy to the SD Card
```bash
# Re-fit the 10 LUTs to 16^3 from luts_sources.json (needs sibling lut-studio / grmod-origin-luts repos)
python -B deploy_sd.py --rebuild

# Validate firmware + LUTS (naming, lengths, 16^3, TITLE/DESCRIPTION encoding & limits, <=10 slots)
python -B deploy_sd.py --check

# Deploy straight to a mounted SD card (recreates LUTS, strips macOS metadata, optional eject)
python -B deploy_sd.py --sd /Volumes/XE4 --eject
```
- `deploy_sd.py` deletes and recreates `LUTS/` (no exFAT directory tombstones / cross-sector offsets), copies `ffinit.bin`/`ffboot.bin`, strips extended attributes and verifies SHA-256 per file.
- `./clean_xe4_sd.sh [/Volumes/XE4] [--eject]` is the in-place alternative: it keeps the LUTs already on the card, strips macOS metadata and rebuilds `LUTS/` contiguously (no dependency on `output/`).
- Filename rule: `(01..10)_<ident>.cube`, total 16–30 ASCII chars (4 exFAT directory entries = 128 B alignment); `TITLE`/`DESCRIPTION` are UTF-8, ≤28 chars and ≤60 bytes (description also ≤360 px estimated width); without `DESCRIPTION` the menu shows `SD /LUTS/<filename>`.
- Fitting metrics are written to `output/.../luts_report.json` (naive sampling vs optimal fit ΔE00 / RGB error per LUT).

---

## SD Card Installation & Boot

1. Ensure the camera's internal firmware is **stock X-E4 v2.01**.
2. Copy both files to the **root** of your FAT32/exFAT SD card:
   - `ffinit.bin`
   - `ffboot.bin`
3. `/LUTS` directory (up to 10 `.cube` files):
   - Recommended: `python -B deploy_sd.py --sd /Volumes/XE4 --eject` writes firmware + LUTS in one go.
   - Menu name prefers `TITLE` (UTF-8 Chinese supported, ≤28 chars), falling back to the filename stem; description line reads `DESCRIPTION` (alias `DESC`), falling back to `SD /LUTS/<filename>`.
   - The runtime accepts sizes 2–65 but streams-resamples to 16³ (65³ is slow on A7); pre-fit to 16³ with `deploy_sd.py --rebuild`.
   - Each file registers as an independent Film Simulation slot (`L1`–`L10`).
4. **Boot**: With the SD card inserted, hold **Front Command Dial (press) + Top `Fn` button** while powering on the camera.
5. **Return to stock**: power off normally (or remove the SD card) and turn the camera back on without holding the combo. If an added aspect ratio (`4:3` / `5:4` / `65:24`) is active, the firmware clamps it to `16:9` while saving settings on power-off, so the stock firmware will not freeze; the next boot starts at `16:9`.

---

## Offline Verification

`build.py` runs the full offline verification suite automatically:
- **19/19 Unicorn ARM32 tests** (`sd_fullisp_v14/tools/test_sd14.py`): menu relocation, GVFF icons, 350×68 banners, right-aligned RAW Conversion UI, independent Still/Movie/RAW state machines, `IN_RAW_DEV_VA` gating, EN/ZH description switching, SD `/LUTS/*.cube` loader (full-path `._*`/`.ub~` filtering, UTF-8 Chinese `TITLE`/`DESCRIPTION` decode, always-prefer-`TITLE`, `DESCRIPTION` line), Slot 3 PrFILE2 exFAT cross-sector directory scan & `01_..10_` short-name prefix ordering, and F-Log/color_en bypass isolation.
- **Native X-M5 ARM64 replay** (`verify_fullisp.py` + `xm5_native.py`): compares color matrices, C/AB tables, and B2 tone curves against X-M5 v1.30.
- **HYB2 payload CRC & SD loader checks**: validates `ffinit.bin` / `ffboot.bin` layout and ensures `IMG1` and stock parameter banks remain untouched.
- *(If the legacy baseline `output/XE4_NN_RA_v201/FWUP0026.DAT` is absent, that optional comparison is skipped automatically.)*

---

## Repository Layout

```text
xe4you4me/
├── build.py                     # One-command build & input check entrypoint
├── deploy_sd.py                 # Validate / rebuild LUTs / deploy to SD card
├── clean_xe4_sd.sh              # In-place SD cleanup / LUTS rebuild (keeps card's own LUTs)
├── luts_sources.json            # 10-slot LUT sources & Chinese TITLE/DESCRIPTION manifest
├── docs/HARDWARE_VERIFICATION.md # Real-camera verification checklist (P0)
├── requirements.txt             # Python dependencies
├── LICENSE                      # The Unlicense (public domain, no attribution required)
├── README.md                    # English documentation
├── README_ZH.md                 # Simplified Chinese documentation
├── tools/                       # Packer, unpacker, GVFF, LUT, and SD boot builders
│   └── sd_assets/               # Open-source XP4 fast-read SD boot assets (.generated.*)
└── sd_fullisp_v14/
    └── tools/                   # HYB2 r14 patcher, X-M5 ISP port, SD .cube loader & test suite
```

---

## Credits & Acknowledgments

- **[XT4-research/xt4-212-patcher](https://github.com/XT4-research/xt4-212-patcher)** — XPan aspect ratio, menu, and GVFF vector icon research.
- **[justjake/fujimod](https://github.com/justjake/fujimod)** & **OpenFugaku** — Zero-flash SD boot architecture and XP4 fast-read boot assets.
- Open-source libraries: [Capstone](https://www.capstone-engine.org/), [Keystone](https://www.keystone-engine.org/), [Unicorn](https://www.unicorn-engine.org/), [NumPy](https://numpy.org/).

---

## License

Released into the public domain under [The Unlicense](LICENSE). You are free to use, modify, copy, and share this project for any purpose with no attribution required.

Fujifilm, X-E4, X-M5, NOSTALGIC Neg., REALA ACE, and related names are trademarks of FUJIFILM Corporation. This project is an independent community research effort and is not affiliated with or endorsed by Fujifilm.
