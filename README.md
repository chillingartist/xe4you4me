# xe4you&4me

> **Fujifilm X-E4 v2.01 — Zero-Flash SD Fast-Boot (`HYB2 r14`) Patcher**  
> **富士 X-E4 v2.01 — 零写入 SD 卡快速启动补丁构建工具 (`HYB2 r14`)**

> ⚠️ **安全与版权声明 / Safety & Copyright Notice**
> - 本仓库**不包含**任何富士官方固件二进制文件（不含 `FWUP0026.DAT`、`FWUP0034.DAT`、`ffinit.bin`、`ffboot.bin` 或解包镜像）。所有用户必须自行从富士官网下载原厂固件并在本地运行构建脚本。
> - 采用 **Zero-Flash SD 快速启动（HYB2）** 架构：相机内部 NOR 闪存始终保持 **100% 原厂 X-E4 v2.01**，**零 NOR 写入**。不按启动组合键或拔出 SD 卡即可恢复原厂启动。
> - 实验性固件修改存在风险，请自行承担使用风险（AT YOUR OWN RISK）。本工具仅限**非商业用途**（`MIT-NC`）。
> - This repository contains **NO proprietary Fujifilm binaries**. You must supply your own official firmware downloads and build locally. Zero internal NOR writes; use at your own risk under the **MIT Non-Commercial License (`MIT-NC`)**.

*(Note: GitHub does not allow `&` in repository URLs, so the repository slug is `xe4you4me` while the project title is **xe4you&4me**.)*

---

## 功能特性 / Features

| Feature | 中文说明 | English Description |
| :--- | :--- | :--- |
| **Zero-Flash SD Boot (`HYB2`)** | 按住 **前拨轮按下 + 顶部 `Fn`** 开机从 SD 卡加载到 RAM 运行，内部 NOR 零改动，正常开机即原厂系统。 | Hold **Front Command Dial (press) + Top `Fn`** at power-on to boot from SD into RAM. Internal NOR stays 100% stock X-E4 v2.01. |
| **X-M5 `NN` & `RA` Full 3-Layer ISP** | 移植自 X-M5 v1.30 原厂参数：完整三层 ISP（LUT 投影 17³→16³、色彩矩阵 / C & AB 表、B2 色调曲线），保留全部原厂胶片模拟（含 `SEPIA` 与 `ACROS`/`Monochrome`）。 | Ports full 3-layer ISP parameters from X-M5 v1.30 for **NOSTALGIC Neg. (`NN`)** and **REALA ACE (`RA`)**, while preserving 100% of stock film sims (incl. Sepia & Monochrome). |
| **Native UI, Banners & ZH/EN Descriptions** | 专用胶片罐 GVFF 图标、350×68 彩色胶片框横幅（Direct Menu），支持根据机身语言自动切换 **中文** 与 **X-M5 官方英文** 描述。 | Custom GVFF canister icons, 350×68 colored film-box banners (Direct Menu), and automatic **ZH-CN / official X-M5 EN** description switching based on camera language. |
| **Dynamic SD `/LUTS/*.cube` Loader** | 开机自动扫描 SD 卡 `/LUTS/` 目录，最多动态加载 **10 个 `.cube` 3D LUT**（支持尺寸 `16`/`17`/`32`/`33`/`64`/`65`），实时取景/静态/视频/回放可用，且 **`.RAF` RAW 保持纯净未修改**。 | Dynamically loads up to **10 `.cube` 3D LUTs** from `/LUTS/` on the SD card (grid sizes `16`/`17`/`32`/`33`/`64`/`65`). Live view, Still, Movie & Playback supported; **`.RAF` RAW files stay unmodified**. |
| **XPan Aspect Ratios** | 新增 `L 4:3`、`L 5:4`、`L 65:24`（XPan）画幅，实时取景裁切、分辨率文字、9 个原生 GVFF 矢量图标、AF-C 追踪框边界修复。 | Adds `L 4:3`, `L 5:4`, and `L 65:24` (XPan) aspect ratios with live-view crop, resolution labels, 9 GVFF vector icons, and AF-C tracking bbox fix. |
| **Still + Movie + Playback RAW Conv** | 静态拍摄、视频模式（`0x0430`）与回放 **`RAW处理`（`0x067d`）** 全面打通；`RAW处理` 界面右侧对齐显示，支持图标与 `L1..L10` 互转。 | Full support across Still, Movie (`0x0430`), and Playback **`RAW Conversion` (`0x067d`)** with right-aligned GVFF icon UI and clean Still/Movie/RAW slot isolation. |

### 验证状态 / Verification Status
- **`r13` 核心功能**（SD 快速启动、XPan、`NN`/`RA` 三层 ISP、彩色横幅、动态 `/LUTS/*.cube`、视频与 `RAW处理` 互转、纯净 `.RAF`）：已在 **X-E4 实机**验证通过。
- **`r14` 中英文多语言描述切换**（基于 `LANG_ID_VA = 0x01A6_D634`）：已通过 **离线 Unicorn 全量回归验证**，**待实机切换英语菜单复测**。

---

## 快速开始 / Quick Start

### 1. 环境准备 / Prerequisites
- Python 3.10+
- 安装依赖 / Install dependencies:
  ```bash
  pip install -r requirements.txt
  ```
  (`capstone`, `keystone-engine`, `unicorn`, `numpy`)

### 2. 放置官方原厂固件 / Supply Official Firmware Files
请自行从富士官网下载以下两份官方固件，放入 `firmware/` 目录（`FWUP0034.DAT` 需重命名为 `FWUP0034_XM5.DAT`）：

| File Path | Official Firmware | Required SHA-256 |
| :--- | :--- | :--- |
| `firmware/FWUP0026.DAT` | Fujifilm **X-E4 v2.01** | `ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2` |
| `firmware/FWUP0034_XM5.DAT` | Fujifilm **X-M5 v1.30** (rename `FWUP0034.DAT`) | `0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c` |

### 3. 一键构建与离线验证 / Build & Verify
```bash
# 构建并执行全量离线 Unicorn 验证（自动解包 X-M5 donor 参数）
python -B build.py

# 额外运行 --check 模式验证
python -B build.py --check
```
> **注意**：请务必使用 `python -B`，**不要**使用 `-O`（脚本包含完整性断言）。  
> **Note**: Always run with `python -B`, never `-O` (integrity assertions are required).

构建完成后，输出文件位于：
- `output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/ffinit.bin`
- `output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/ffboot.bin`

`r14` 参考校验值 / Expected `r14` output hashes:
- `ffinit.bin`: `43,584 B`, SHA-256 `a8fc23abd71b7f229938a206d62575d7bb2797b206e91a927e8ee8ed8f7a62a7`
- `ffboot.bin`: `493,972 B`, SHA-256 `0b199cc229c4613046cbe537a9a52649cd291ac251cda4c93933e329e91b815f`

---

## SD 卡安装与启动 / SD Card Installation & Boot

1. 确保相机机身内部固件为 **原厂 X-E4 v2.01**。
2. 将以下两个文件复制到 SD 卡**根目录**：
   - `ffinit.bin`
   - `ffboot.bin`
3. （可选）在 SD 卡根目录新建 `LUTS/` 文件夹，放入最多 **10 个**标准 `.cube` 文件：
   - 支持 `LUT_3D_SIZE` 为 `16` / `17` / `32` / `33` / `64` / `65`；
   - 建议使用纯英文/数字短文件名（菜单标签会自动读取文件名）；
   - 每个文件将自动注册为一个独立胶片模拟槽位（`L1`–`L10`）。
4. **启动方式**：插入 SD 卡后，按住 **前指令拨轮（按下）+ 顶部 `Fn` 键** 的同时打开电源开关，即可进入 HYB2 SD 卡系统。
5. **恢复原厂**：关机后正常拨动电源开关（不按组合键），或拔出 SD 卡，立即回到 100% 原厂系统。

---

## 离线验证说明 / Offline Verification

`build.py` 会自动执行完整验证流程：
- **18/18 Unicorn ARM32 测试**（`sd_fullisp_v14/tools/test_sd14.py`）：菜单重定位、GVFF 图标、350×68 横幅、`RAW处理` 右对齐、Still/Movie/RAW 独立状态机、`IN_RAW_DEV_VA` 开关、ZH-CN/EN 语言切换描述、`SD /LUTS/*.cube` 加载器与 F-Log/color_en 旁路隔离；
- **X-M5 ARM64 原生回放对照**（`verify_fullisp.py` + `xm5_native.py`）：逐条比对 X-M5 v1.30 色彩矩阵、C/AB 表与 B2 色调曲线；
- **HYB2 Payload CRC 与 SD 启动桩检查**：确保 `ffinit.bin` / `ffboot.bin` 校验与布局无误，且未触及 `IMG1` 与原厂参数库。
- *(如果本地不存在早期里程碑 `output/XE4_NN_RA_v201/FWUP0026.DAT`，脚本会自动跳过可选的 legacy M1 对照检查。)*

---

## 项目结构 / Repository Layout

```text
xe4you4me/
├── build.py                     # 一键构建与输入校验入口 / One-command entrypoint
├── requirements.txt             # Python 依赖 / Dependencies
├── LICENSE                      # MIT Non-Commercial License (MIT-NC)
├── README.md                    # 中英文说明文档 / Bilingual docs
├── tools/                       # 基础打包、解包、GVFF、LUT 与 SD 启动构建工具
│   └── sd_assets/               # 开源 XP4 fast-read SD 启动二进制资产 (.generated.*)
└── sd_fullisp_v14/
    └── tools/                   # HYB2 r14 核心补丁、X-M5 ISP 移植、SD .cube 加载器与验证套件
```

---

## 致谢 / Credits & Acknowledgments

- **[XT4-research/xt4-212-patcher](https://github.com/XT4-research/xt4-212-patcher)** — XPan 画幅、菜单与 GVFF 矢量图标研究参考。
- **[justjake/fujimod](https://github.com/justjake/fujimod)** & **OpenFugaku** — 零闪存 SD 卡启动架构与 XP4 fast-read 启动资产灵感来源。
- 开源依赖：[Capstone](https://www.capstone-engine.org/)、[Keystone](https://www.keystone-engine.org/)、[Unicorn](https://www.unicorn-engine.org/)、[NumPy](https://numpy.org/)。

---

## 许可协议 / License

本项目采用 **MIT 非商业许可协议（MIT-NC）** — 详见 [LICENSE](LICENSE)。  
`Copyright (c) 2026 chillingartist`

- ✅ 允许个人学习、研究、使用、修改与非商业分发（须保留版权与许可声明）；
- ❌ **严禁**任何商业用途，包括出售本软件、预装 SD 卡、付费刷机/改装服务或商业捆绑分发。

Fujifilm, X-E4, X-M5, NOSTALGIC Neg., REALA ACE, and related names are trademarks of FUJIFILM Corporation. This project is an independent, non-commercial community research effort and is not affiliated with or endorsed by Fujifilm.
