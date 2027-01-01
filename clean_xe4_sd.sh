#!/usr/bin/env bash
# 一键清理并重建富士 X-E4 SD 卡上的 /LUTS 目录（原位清理：保留卡里已有的 LUT，仅剥离 macOS 隐藏文件并消除 exFAT 512B 跨扇区丢槽位问题）
# 与 deploy_sd.py 的区别：本脚本只处理已插卡的现有文件；deploy_sd.py 会从 output/ 复制固件与拟合好的 10 个 LUT。
# 用法:
#   ./clean_xe4_sd.sh                  # 自动识别已挂载的 X-E4 SD 卡（如 /Volumes/XE4）
#   ./clean_xe4_sd.sh /Volumes/XE4     # 手动指定 SD 卡挂载路径
#   ./clean_xe4_sd.sh --eject          # 清理重建完成后自动安全弹出 SD 卡

set -euo pipefail

export COPYFILE_DISABLE=1

EJECT=0
SD_PATH=""

for arg in "$@"; do
  case "$arg" in
    --eject|-e)
      EJECT=1
      ;;
    -h|--help)
      echo "用法: $0 [/Volumes/SD卡名称] [--eject]"
      exit 0
      ;;
    *)
      SD_PATH="$arg"
      ;;
  esac
done

# 自动探测挂载在 /Volumes 下包含 ffboot.bin / ffinit.bin / LUTS 的外部卷
if [[ -z "$SD_PATH" ]]; then
  candidates=()
  for vol in /Volumes/*; do
    [[ -d "$vol" && ! -L "$vol" ]] || continue
    base="$(basename "$vol")"
    [[ "$base" == "Macintosh HD" || "$base" == "Recovery" || "$base" == "Preboot" || "$base" == "VM" || "$base" == "Update" ]] && continue
    if [[ -f "$vol/ffboot.bin" || -f "$vol/ffinit.bin" || -d "$vol/LUTS" ]]; then
      candidates+=("$vol")
    fi
  done
  if [[ ${#candidates[@]} -eq 0 ]]; then
    echo "[错误] 未在 /Volumes 下找到包含 ffinit.bin / ffboot.bin / LUTS 的 SD 卡。"
    echo "请插入 SD 卡，或手动指定路径: $0 /Volumes/你的SD卡名"
    exit 1
  elif [[ ${#candidates[@]} -gt 1 ]]; then
    echo "[错误] 检测到多个可能的卷，请手动指定其中一个:"
    printf '  %s\n' "${candidates[@]}"
    exit 1
  fi
  SD_PATH="${candidates[0]}"
fi

SD_PATH="${SD_PATH%/}"
if [[ ! -d "$SD_PATH" || "$SD_PATH" != /Volumes/* ]]; then
  echo "[错误] 无效的 SD 卡挂载路径: $SD_PATH (必须位于 /Volumes/ 下)"
  exit 1
fi

echo "=== 目标 SD 卡: $SD_PATH ==="

# 1. 清理根目录下的 macOS AppleDouble (._*)、扩展属性与 .DS_Store 干扰项
xattr -c "$SD_PATH/ffinit.bin" "$SD_PATH/ffboot.bin" 2>/dev/null || true
dot_clean -m "$SD_PATH" 2>/dev/null || true
rm -f "$SD_PATH/.DS_Store" "$SD_PATH"/._* 2>/dev/null || true

# 2. 重建 /LUTS 目录：
#    注意：在 exFAT 上仅删除 .DS_Store / ._* 会留下已删除目录项墓碑，无法消除原有的跨 512B 扇区偏移！
#    必须先将有效 .cube/.cub 提取到临时目录 -> 彻底删除整个 LUTS 目录释放旧簇 -> 重新建空目录从第 0 项连续写入。
if [[ -d "$SD_PATH/LUTS" ]]; then
  TMP_DIR="$(mktemp -d /tmp/xe4_luts_clean.XXXXXX)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  shopt -s nullglob nocaseglob
  lut_files=()
  for f in "$SD_PATH/LUTS"/*.cube "$SD_PATH/LUTS"/*.cub; do
    bn="$(basename "$f")"
    [[ "$bn" == .* ]] && continue
    lut_files+=("$f")
  done
  shopt -u nullglob nocaseglob

  echo "发现 ${#lut_files[@]} 个有效 LUT 文件，正在剥离扩展属性并重建连续扇区对齐目录..."

  # 按文件名 ASCII 排序拷入临时目录，并清空所有 macOS xattr
  if [[ ${#lut_files[@]} -gt 0 ]]; then
    while IFS= read -r -d '' src; do
      bn="$(basename "$src")"
      cp -X "$src" "$TMP_DIR/$bn"
      xattr -c "$TMP_DIR/$bn" 2>/dev/null || true
    done < <(printf '%s\0' "${lut_files[@]}" | LC_ALL=C sort -z)
  fi

  # 彻底删除旧 LUTS 目录（消除全部墓碑项和 .DS_Store 偏移）并重建全新目录簇
  rm -rf "$SD_PATH/LUTS"
  mkdir "$SD_PATH/LUTS"

  idx=0
  for clean_f in "$TMP_DIR"/*; do
    [[ -f "$clean_f" ]] || continue
    idx=$((idx + 1))
    bn="$(basename "$clean_f")"
    len=${#bn}
    COPYFILE_DISABLE=1 cp -X "$clean_f" "$SD_PATH/LUTS/$bn"

    # 读取 TITLE 用于预览显示
    title="$(LC_ALL=C grep -m1 -i '^TITLE' "$clean_f" | sed -E 's/^TITLE[[:space:]]+"?([^"]*)"?.*/\1/' | tr -d '\r' || true)"
    [[ -z "$title" ]] && title="${bn%.*}"

    align_note="OK (4项=128B, 512B扇区整除)"
    if (( len < 16 || len > 30 )); then
      align_note="注意: 文件名长度 ${len} (建议 16..30 字符以对齐 exFAT 128B 边界)"
    fi
    if (( idx <= 10 )); then
      slot_tag="L${idx}"
      [[ $idx -eq 10 ]] && slot_tag="L10(LX)"
      printf "  [%-7s] %-24s -> 菜单名: %-24s [%s]\n" "$slot_tag" "$bn" "$title" "$align_note"
    else
      printf "  [超出10槽] %-24s (机内最多加载前 10 个)\n" "$bn"
    fi
  done

  dot_clean -m "$SD_PATH/LUTS" 2>/dev/null || true
  rm -f "$SD_PATH/LUTS/.DS_Store" "$SD_PATH/LUTS"/._* "$SD_PATH/._LUTS" 2>/dev/null || true
else
  echo "[提示] $SD_PATH 下未找到 LUTS 目录，仅清理了根目录隐藏文件。"
fi

# 检查核心启动文件
for boot_f in ffinit.bin ffboot.bin; do
  if [[ -f "$SD_PATH/$boot_f" ]]; then
    echo "[就绪] $SD_PATH/$boot_f ($(wc -c < "$SD_PATH/$boot_f" | tr -d ' ') B)"
  else
    echo "[警告] 根目录缺少 $boot_f！"
  fi
done

sync
echo "=== 清理与扇区对齐重建完成！（注意：弹出前请勿再用 Finder 点进 SD 卡的 LUTS 文件夹）==="

if [[ $EJECT -eq 1 ]]; then
  diskutil eject "$SD_PATH"
fi
