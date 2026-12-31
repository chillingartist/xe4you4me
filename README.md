# xe4you&4me

English | [简体中文](README_ZH.md)

> **Fujifilm X-E4 v2.01 — Zero-Flash SD Fast-Boot (`HYB2 r14`) Patcher**

> **Safety & Copyright Notice**
> - This repository contains **NO proprietary Fujifilm firmware binaries** (no `FWUP0026.DAT`, `FWUP0034.DAT`, `ffinit.bin`, `ffboot.bin`, or unpacked images). You must download the official firmware files from Fujifilm and build locally.
> - Uses the **Zero-Flash SD Fast-Boot (`HYB2`)** architecture: internal NOR flash remains **100% stock X-E4 v2.01** with **zero NOR writes**. Powering on normally or removing the SD card immediately boots stock firmware.
> - Experimental firmware modification carries inherent risks. Use at your own risk.
> - **Important before powering off**: Switch the image aspect ratio back to a stock default ratio (e.g. `3:2` / `16:9` / `1:1`) **before** powering off to return to stock firmware. Leaving the camera on an added ratio (`4:3` / `5:4` / `65:24 (XPan)`) may cause stock firmware to freeze on the next normal boot. If that happens, hold the SD-boot combo to boot back into the SD system, switch back to a stock aspect ratio, and power off normally.

*(Note: GitHub does not allow `&` in repository URLs, so the repository slug is `xe4you4me` while the project title is **xe4you&4me**.)*

---

## Features

| Feature | Description |
| :--- | :--- |
| **Zero-Flash SD Boot (`HYB2`)** | Hold **Front Command Dial (press) + Top `Fn`** at power-on to boot from SD into RAM. Internal NOR stays 100% stock X-E4 v2.01. |
| **X-M5 `NN` & `RA` Full 3-Layer ISP** | Ports full 3-layer ISP parameters from X-M5 v1.30 (17³→16³ LUT projection, color matrix / C & AB tables, B2 tone curves) for **NOSTALGIC Neg. (`NN`)** and **REALA ACE (`RA`)**, while preserving 100% of stock film sims (including `SEPIA` and `ACROS`/`Monochrome`). |
| **Native UI, Banners & EN/ZH Descriptions** | Custom GVFF canister icons, 350×68 colored film-box banners (Direct Menu), and automatic **official X-M5 EN / ZH-CN** description switching based on camera language. |
| **Dynamic SD `/LUTS/*.cube` Loader** | Dynamically loads up to **10 `.cube` 3D LUTs** from `/LUTS/` on the SD card (grid sizes `16`/`17`/`32`/`33`/`64`/`65`). Live View, Still, Movie & Playback supported; **`.RAF` RAW files stay unmodified**. |
| **XPan Aspect Ratios** | Adds `L 4:3`, `L 5:4`, and `L 65:24` (XPan) aspect ratios with live-view crop, resolution labels, 9 GVFF vector icons, and AF-C tracking bbox fix. |
| **Still + Movie + Playback RAW Conv** | Full support across Still, Movie (`0x0430`), and Playback **`RAW Conversion` (`0x067d`)** with right-aligned GVFF icon UI, cross-conversion between `L1`–`L10`, and clean Still/Movie/RAW slot isolation. |

### Verification Status
- **`r13` core features** (SD Fast-Boot, XPan, `NN`/`RA` 3-layer ISP, colored banners, dynamic `/LUTS/*.cube`, Movie & RAW Conversion cross-conversion, clean `.RAF` RAW): **hardware-verified on X-E4**.
- **`r14` EN/ZH language description switcher** (via `LANG_ID_VA = 0x01A6_D634`): **offline Unicorn-verified**, pending real-camera language-switch confirmation.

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

Expected `r14` output hashes:
- `ffinit.bin`: `43,584 B`, SHA-256 `43755c44f404e9d59e5da9b3b1ff31f9c3f613466b614a09b0af57bd6f7669b8`
- `ffboot.bin`: `494,048 B`, SHA-256 `b248f43acb3c2986408729cf5da21c785a0412d6e092406bb3f33f4ff8188c4a`

---

## SD Card Installation & Boot

1. Ensure the camera's internal firmware is **stock X-E4 v2.01**.
2. Copy both files to the **root** of your FAT32/exFAT SD card:
   - `ffinit.bin`
   - `ffboot.bin`
3. *(Optional)* Create a `LUTS/` directory at the root of the SD card and place up to **10** standard `.cube` files inside:
   - Supported `LUT_3D_SIZE`: `16` / `17` / `32` / `33` / `64` / `65`.
   - Short ASCII filenames are recommended (menu labels are derived from filenames).
   - Each file is registered automatically as an independent Film Simulation slot (`L1`–`L10`).
4. **Boot**: With the SD card inserted, hold **Front Command Dial (press) + Top `Fn` button** while powering on the camera.
5. **Return to stock**: **First switch the aspect ratio back to a stock default (e.g. `3:2` / `16:9` / `1:1`)**, then power off and turn the camera back on normally (without holding the combo) or remove the SD card. Do not leave an added aspect ratio (`4:3` / `5:4` / `65:24`) selected when returning to stock firmware, or the camera may freeze on boot (re-enter SD boot with the combo to switch it back if this happens).

---

## Offline Verification

`build.py` runs the full offline verification suite automatically:
- **19/19 Unicorn ARM32 tests** (`sd_fullisp_v14/tools/test_sd14.py`): menu relocation, GVFF icons, 350×68 banners, right-aligned RAW Conversion UI, independent Still/Movie/RAW state machines, `IN_RAW_DEV_VA` gating, EN/ZH description switching, SD `/LUTS/*.cube` loader (with full-path `._*`/`.ub~` dot-file filtering), Slot 3 PrFILE2 exFAT cross-sector directory scan & `01_..10_` short-name prefix ordering, and F-Log/color_en bypass isolation.
- **Native X-M5 ARM64 replay** (`verify_fullisp.py` + `xm5_native.py`): compares color matrices, C/AB tables, and B2 tone curves against X-M5 v1.30.
- **HYB2 payload CRC & SD loader checks**: validates `ffinit.bin` / `ffboot.bin` layout and ensures `IMG1` and stock parameter banks remain untouched.
- *(If the legacy baseline `output/XE4_NN_RA_v201/FWUP0026.DAT` is absent, that optional comparison is skipped automatically.)*

---

## Repository Layout

```text
xe4you4me/
├── build.py                     # One-command build & input check entrypoint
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
