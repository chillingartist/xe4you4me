# xe4you&4me

[English](README.md) | 简体中文

> **富士 X-E4 v2.01 — 零写入 SD 卡快速启动补丁构建工具 (`HYB2 r14`)**

> **安全与版权声明**
> - 本仓库**不包含**任何富士官方固件二进制文件（不含 `FWUP0026.DAT`、`FWUP0034.DAT`、`ffinit.bin`、`ffboot.bin` 或解包镜像）。所有用户必须自行从富士官网下载原厂固件并在本地运行构建脚本。
> - 采用 **Zero-Flash SD 快速启动（HYB2）** 架构：相机内部 NOR 闪存始终保持 **100% 原厂 X-E4 v2.01**，**零 NOR 写入**。不按启动组合键或拔出 SD 卡即可恢复原厂启动。
> - 实验性固件修改存在风险，请自行承担使用风险。
> - **新增画幅可安全直接关机**：画幅设置写入设置镜像前，固件会自动把新增画幅（`4:3` / `5:4` / `65:24 (XPan)`）钳制为原厂 `16:9` 再提交闪存（`0x01278410` / `0x0127B62C` 设置镜像钩子），所以停留在新增画幅直接关机或重启（无论 SD 系统还是原厂系统）都不会卡死；下次开机会回到 `16:9`（与 X100V 65:24 改法的行为一致）。关机前不再需要手动切回原厂画幅。
> - **胶片模拟也会被带回归档**：如果停留于 `NOSTALGIC Neg.` / `REALA ACE` / `L1`–`L10` 等新增胶片模拟时关机再普通开机，原厂系统不认识这些扩展设置值，会把它显示为 `PRO Neg. Std`（`NS`）。这是原厂对越界值的映射，不是固件损坏；照片与 `.RAF` 不受影响。切回原厂系统前先切回任一原厂胶片模拟（如 `PROVIA`）即可避免。自定义槽位成片的 EXIF `FilmMode` 现在会记录各自的代码（`NN` `0xA00`、`RA` `0xB00`、`L1`–`L10` `0x901`–`0x90A`）；原厂系统不认识这些代码，回放时不会显示胶片图标，但照片文件本身不受影响。本固件在回放解码处加了钩子，会把它们映射回我们自己的回放徽标（`NN`、`RA`、`L1`–`L10` 的 36×36 胶片徽标），自定义槽位照片在机内回放显示对应的自定义图标，而不是原厂胶片图标。

*（注：GitHub 仓库 URL 不允许包含 `&` 字符，因此仓库地址为 `xe4you4me`，项目标题为 **xe4you&4me**。）*

---

## 功能特性

| 功能 | 中文说明 |
| :--- | :--- |
| **Zero-Flash SD 启动 (`HYB2`)** | 按住 **前拨轮按下 + 顶部 `Fn`** 开机从 SD 卡加载到 RAM 运行，内部 NOR 零改动，正常开机即原厂系统。 |
| **X-M5 `NN` & `RA` 完整三层 ISP** | 移植自 X-M5 v1.30 原厂参数：完整三层 ISP（LUT 投影 17³→16³、色彩矩阵 / C & AB 表、B2 色调曲线），保留全部原厂胶片模拟（含 `SEPIA` 与 `ACROS`/`Monochrome`）。 |
| **原生图标、彩色横幅与中英文描述** | 专用胶片罐 GVFF 图标、350×68 彩色胶片框横幅（Direct Menu），支持根据机身语言自动切换 **中文** 与 **X-M5 官方英文** 描述。 |
| **动态 SD `/LUTS/*.cube` 加载器** | 开机自动扫描 SD 卡 `/LUTS/` 目录，最多动态加载 **10 个 `.cube` 3D LUT**（任意 `LUT_3D_SIZE` 2–65，部署工具会自动拟合到 16³ 硬件表），实时取景/静态/视频/回放可用，且 **`.RAF` RAW 保持纯净未修改**。 |
| **中文 LUT 名称 + TITLE 优先** | 加载器内置 UTF-8→UTF-16LE 解码，`TITLE` 可直接写中文（≤28 字符）；只要 `TITLE` 非空就优先显示，不再依赖 exFAT `~` 短名；无 `TITLE` 时回退文件名。 |
| **中文 LUT 名称 + 说明** | `.cube` 可同时写 `TITLE`（菜单上方名称）与 `DESCRIPTION`（下方说明），均支持 UTF-8 中文（≤28 字符 / ≤60 字节）；无 `DESCRIPTION` 时才回退显示 `SD /LUTS/<文件名>`。 |
| **LUT 16³ 最优拟合 / 部署工具** | `tools/xe4_lut16.py` 用带锚点约束的最小二乘把 33³/65³ 源 LUT 拟合到 X-E4 的 16³ 12-bit 硬件表（比朴素三线性重采样显著降误差）；`deploy_sd.py` 统一校验、清理并部署固件 + LUTS。 |
| **EXIF FilmMode 标注** | 自定义槽位拍摄的照片不再记录原厂 `0x500`（`PRO Neg. Std`）：EXIF `FilmMode (0x1401)` getter（`IMG6 0x02167ebc`，在返回点 `0x02167ff8` 经 12 字节 IMG6 跳板挂到 SLOT_A 桩）改为按当前槽位输出——`NN` → `0xA00`，`RA` → `0xB00`，`L1`–`L10` → `0x901`–`0x90A`（与 X-T3 cfw / X-Pro3 EROS 的 LUT 行约定一致；原厂档位输出不变）。 |
| **回放自定义名称与图标** | IMG7 回放 FilmMode 解码器（`0x0417cbbc`）对未知码返回 `0xFF`（无胶片图标）；钩住其默认分支（`0x0417ccdc`）到 IMG7 代码洞（`0x03dd8fc0`，52 B 桩），按槽位写入虚拟回放索引 `16`–`27`（`NN` → `16`、`RA` → `17`、`L1`–`L10` → `18`–`27`）。同一代码洞最后 12 B 放 12 字节跳板，钩住回放胶片谓词（`0x03a903e8`，经 SLOT_A 桩）让这些索引选中 36×36 胶片徽标项，再由共享 GVFF 查找辅助函数把原厂胶片徽标 `0xff0003a9`–`0xff0003ba` 重定向到我们合成的 36×36 OSD 徽标 `0xff000ef2`–`0xff000efd`（`NN`/`RA`/`L1`–`L10`）。效果：自定义槽位照片回放显示自定义名称徽标；原厂照片与原厂/未知码保持原样。（回放界面只渲染胶片徽标图标，没有显示长 `TITLE` 文本的字段。） |
| **XPan 画幅** | 新增 `L 4:3`、`L 5:4`、`L 65:24`（XPan）画幅，实时取景裁切、分辨率文字、9 个原生 GVFF 矢量图标、AF-C 追踪框边界修复。**持久化安全**：设置镜像提交前自动把新增画幅值钳制为 `16:9`，停留在新增画幅直接关机/重启不会卡死原厂系统（下次开机会回到 `16:9`）。 |
| **C1–C7 保存自定义 LUT 槽位** | 每次切换/保存自定义设置库（`0x0113D9B4`）时，在设置记录块未用尾部同步写/读在用的静态/视频/RAW 自定义 LUT 槽位；C1–C7 各自记住自己的槽位，切库即恢复，库间复制/恢复出厂设置一并处理。 |
| **静态 + 视频 + 回放 `RAW处理`** | 静态拍摄、视频模式（`0x0430`）与回放 **`RAW处理`（`0x067d`）** 全面打通；`RAW处理` 界面右侧对齐显示，支持图标与 `L1`–`L10` 互转，且静态/视频/RAW 槽位相互隔离。 |

### 验证状态
- **`r13` 核心功能**（SD 快速启动、XPan、`NN`/`RA` 三层 ISP、彩色横幅、动态 `/LUTS/*.cube`、视频与 `RAW处理` 互转、纯净 `.RAF`）：已在 **X-E4 实机**验证通过。
- **`r14` 中英文多语言描述切换**（基于 `LANG_ID_VA = 0x01A6_D634`）：已通过 **离线 Unicorn 全量回归验证**，**待实机切换英语菜单复测**。
- **本地 `r15` 工作区改动**（UTF-8 中文 `TITLE`、`TITLE` 始终优先、`DESCRIPTION` 说明行、16³ 最优拟合 LUT、`deploy_sd.py`、自定义槽位 EXIF `FilmMode` 标注、回放 FilmMode 解码钩子与回放自定义名称/图标徽标、**XPan 新增画幅持久化兜底**、**C1–C7 保存/恢复自定义 LUT 槽位**）：**仅离线 Unicorn 验证通过**，待实机复测；清单见 [`docs/HARDWARE_VERIFICATION.md`](docs/HARDWARE_VERIFICATION.md)。

---

## 快速开始

### 1. 环境准备
- Python 3.10+
- 安装依赖：
  ```bash
  pip install -r requirements.txt
  ```
  （`capstone`、`keystone-engine`、`unicorn`、`numpy`）

### 2. 放置官方原厂固件
请自行从富士官网下载以下两份官方固件，放入 `firmware/` 目录（`FWUP0034.DAT` 需重命名为 `FWUP0034_XM5.DAT`）：

| 文件路径 | 官方固件 | 要求 SHA-256 |
| :--- | :--- | :--- |
| `firmware/FWUP0026.DAT` | 富士 **X-E4 v2.01** | `ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2` |
| `firmware/FWUP0034_XM5.DAT` | 富士 **X-M5 v1.30**（重命名自 `FWUP0034.DAT`） | `0ee53160737b770ca9927b11885140228df1142d2694ba2e8e32b127f205c03c` |

### 3. 一键构建与离线验证
```bash
# 构建并执行全量离线 Unicorn 验证（自动解包 X-M5 donor 参数）
python -B build.py

# 额外运行 --check 模式验证
python -B build.py --check
```
> **注意**：请务必使用 `python -B`，**不要**使用 `-O`（脚本包含完整性断言）。

构建完成后，输出文件位于：
- `output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/ffinit.bin`
- `output/XE4_HYB2_XPAN_FULLISP_XM5_v201_r14/ffboot.bin`

当前构建参考校验值：
- `ffinit.bin`：`43,584 B`，SHA-256 `a2ec5e3a33c040713852841edb8533a41a6381f5df91dd50a96e2c0db45ab839`
- `ffboot.bin`：`494,400 B`，SHA-256 `d93c3764bfeba9f207a60f8c85442f587af5b4c1941f71c501e68de80a568724`

### 4. 准备 /LUTS 并部署到 SD 卡
```bash
# 从 luts_sources.json 重新拟合 10 个 16^3 LUT（需要同级 lut-studio / grmod-origin-luts 仓库）
python -B deploy_sd.py --rebuild

# 校验固件 + LUTS（命名、长度、16^3、TITLE / DESCRIPTION 编码与长度、≤10 槽）
python -B deploy_sd.py --check

# 直接写入已挂载的 SD 卡（整目录重建 LUTS、清理 macOS 隐藏文件、可自动弹出）
python -B deploy_sd.py --sd /Volumes/XE4 --eject
```
- `deploy_sd.py` 会删除并重建 `LUTS/`（避免 exFAT 目录墓碑与跨扇区偏移），复制 `ffinit.bin`/`ffboot.bin`，剥离扩展属性并逐文件校验 SHA-256。
- `./clean_xe4_sd.sh [/Volumes/XE4] [--eject]` 是原位清理版：保留卡里已有的 LUT，只剥离 macOS 隐藏文件并把 `LUTS/` 连续重建（不依赖 `output/`）。
- `LUTS/` 文件名规则：`(01..10)_<标识>.cube`，总长 16–30 字符（exFAT 刚好 4 个目录项 = 128 B 对齐）；`TITLE` / `DESCRIPTION` 支持 UTF-8 中文，≤28 字符且 ≤60 字节（说明行还需预估宽度 ≤360 px）；无 `DESCRIPTION` 时菜单下方回退显示 `SD /LUTS/<文件名>`。
- 拟合报告写入 `output/.../luts_report.json`（含每款 LUT 的朴素采样 vs 最优拟合 ΔE00 / RGB 误差对比）。

---

## SD 卡安装与启动

1. 确保相机机身内部固件为 **原厂 X-E4 v2.01**。
2. 将以下两个文件复制到 FAT32/exFAT SD 卡**根目录**：
   - `ffinit.bin`
   - `ffboot.bin`
3. `/LUTS` 目录（最多 10 个 `.cube`）：
   - 推荐直接用 `python -B deploy_sd.py --sd /Volumes/XE4 --eject` 一次完成固件 + LUTS 部署；
   - 菜单名称优先显示 `TITLE`（支持中文，≤28 字符），为空时显示文件名去扩展名；下方说明读取 `DESCRIPTION`（或简写 `DESC`），无则回退 `SD /LUTS/<文件名>`；
   - 运行时支持 2–65 任意尺寸，但会流式重采样到 16³，65³ 解析很慢；建议用 `deploy_sd.py --rebuild` 预拟合为 16³ 再写入；
   - 每个文件自动注册为独立胶片模拟槽位（`L1`–`L10`）。
4. **启动方式**：插入 SD 卡后，按住 **前指令拨轮（按下）+ 顶部 `Fn` 键** 的同时打开电源开关，即可进入 HYB2 SD 卡系统。
5. **恢复原厂**：直接关机（或拔卡）后正常拨动电源开关（不按组合键）即可回到 100% 原厂系统。若当前停留在新增画幅（`4:3` / `5:4` / `65:24`），固件会在关机保存设置时把它钳制为 `16:9`，不会导致原厂开机卡死；下次开机会以 `16:9` 启动。

---

## 离线验证说明

`build.py` 会自动执行完整验证流程：
- **19/19 Unicorn ARM32 测试**（`sd_fullisp_v14/tools/test_sd14.py`）：菜单重定位、GVFF 图标、350×68 横幅、`RAW处理` 右对齐、Still/Movie/RAW 独立状态机、`IN_RAW_DEV_VA` 开关、中英文语言切换描述、`SD /LUTS/*.cube` 加载器（含全路径 `._*`/`.ub~` 隐藏文件过滤、UTF-8 中文 `TITLE`/`DESCRIPTION` 解码、`TITLE` 始终优先、`DESCRIPTION` 说明行）、Slot 3 exFAT 跨扇区双扇区缓冲与 `01_..10_` 排序还原，以及 F-Log/color_en 旁路隔离；
- **X-M5 ARM64 原生回放对照**（`verify_fullisp.py` + `xm5_native.py`）：逐条比对 X-M5 v1.30 色彩矩阵、C/AB 表与 B2 色调曲线；
- **HYB2 Payload CRC 与 SD 启动桩检查**：确保 `ffinit.bin` / `ffboot.bin` 校验与布局无误，且未触及 `IMG1` 与原厂参数库；
- *（如果本地不存在早期里程碑 `output/XE4_NN_RA_v201/FWUP0026.DAT`，脚本会自动跳过可选的 legacy M1 对照检查。）*

---

## 项目结构

```text
xe4you4me/
├── build.py                     # 一键构建与输入校验入口
├── deploy_sd.py                 # 校验 / 重建 LUT / 部署到 SD 卡
├── clean_xe4_sd.sh              # SD 卡原位清理 / 重建 LUTS（保留卡内已有 LUT）
├── luts_sources.json            # 10 槽 LUT 来源与中文 TITLE/DESCRIPTION 清单
├── docs/HARDWARE_VERIFICATION.md # 实机复测清单（P0）
├── requirements.txt             # Python 依赖
├── LICENSE                      # The Unlicense（公共领域开源，无需署名）
├── README.md                    # 英文说明文档
├── README_ZH.md                 # 简体中文说明文档
├── tools/                       # 基础打包、解包、GVFF、LUT 与 SD 启动构建工具
│   └── sd_assets/               # 开源 XP4 fast-read SD 启动二进制资产 (.generated.*)
└── sd_fullisp_v14/
    └── tools/                   # HYB2 r14 核心补丁、X-M5 ISP 移植、SD .cube 加载器与验证套件
```

---

## 致谢

- **[XT4-research/xt4-212-patcher](https://github.com/XT4-research/xt4-212-patcher)** — XPan 画幅、菜单与 GVFF 矢量图标研究参考。
- **[justjake/fujimod](https://github.com/justjake/fujimod)** & **OpenFugaku** — 零闪存 SD 卡启动架构与 XP4 fast-read 启动资产灵感来源。
- 开源依赖：[Capstone](https://www.capstone-engine.org/)、[Keystone](https://www.keystone-engine.org/)、[Unicorn](https://www.unicorn-engine.org/)、[NumPy](https://numpy.org/)。

---

## 许可协议

本项目以 [The Unlicense](LICENSE) 发布至公共领域，任何人均可自由使用、修改、复制与分发，无需署名。

Fujifilm、X-E4、X-M5、NOSTALGIC Neg.、REALA ACE 等相关名称均为富士胶片株式会社（FUJIFILM Corporation）的商标。本项目为独立社区研究，与富士官方无任何关联。
