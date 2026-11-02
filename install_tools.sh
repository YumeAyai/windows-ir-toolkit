#!/bin/bash
# ============================================================
# macOS / Linux 取证工具一键安装
#
# Release 只发布一个整包 ir-toolkit.zip，里面已按仓库结构放好
# WinPmem / capa / Sysmon / 便携 Python / Volatility 3。
# 本脚本下载整包、解压覆盖到工具包目录，再按 Release 里的 SHA256 校验。
# ============================================================
set -euo pipefail

REPO="${REPO:-YumeAyai/windows-ir-toolkit}"
OUTPUT_DIR="${1:-.}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

echo -e "${CYAN}[*] 输出目录: $OUTPUT_DIR${NC}"
echo -e "${CYAN}[*] 仓库: $REPO${NC}"
echo ""

# ------------------------------------------------ 找最新 release
echo -e "${GREEN}[+] 查询最新的 tools-* release...${NC}"
RELEASE_JSON="$(curl -fsSL "https://api.github.com/repos/$REPO/releases")" || {
    echo -e "${RED}[!] GitHub API 查询失败，检查网络或代理${NC}"
    exit 1
}

ASSET_INFO="$(echo "$RELEASE_JSON" | python3 -c "
import sys, json
releases = [r for r in json.load(sys.stdin) if r['tag_name'].startswith('tools-')]
if not releases:
    sys.exit(1)
releases.sort(key=lambda r: r['created_at'], reverse=True)
release = releases[0]
asset = next((a for a in release.get('assets', []) if a['name'].endswith('.zip')), None)
if asset is None:
    sys.exit(2)
print(release['tag_name'])
print(asset['name'])
print(asset['browser_download_url'])
print(asset['size'])
print(release.get('body') or '')
" 2>/dev/null)" || {
    echo -e "${YELLOW}[!] 没有可用的 tools-* release，先去触发 workflow:${NC}"
    echo "    https://github.com/$REPO/actions"
    exit 1
}

TAG="$(echo "$ASSET_INFO" | sed -n '1p')"
ASSET_NAME="$(echo "$ASSET_INFO" | sed -n '2p')"
ASSET_URL="$(echo "$ASSET_INFO" | sed -n '3p')"
ASSET_SIZE="$(echo "$ASSET_INFO" | sed -n '4p')"
RELEASE_BODY="$(echo "$ASSET_INFO" | sed -n '5,$p')"

SIZE_MB=$(python3 -c "print(round($ASSET_SIZE/1048576, 1))")
echo -e "    ${GREEN}找到: $TAG（$ASSET_NAME，${SIZE_MB} MB）${NC}"
echo ""

# ------------------------------------------------ 下载并解压
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
ZIP_PATH="$TEMP_DIR/$ASSET_NAME"

echo -e "  ${CYAN}[↓]${NC} $ASSET_NAME..."
curl -fsSL --retry 3 --retry-delay 5 -o "$ZIP_PATH" "$ASSET_URL"
echo -e "      ${GREEN}下载完成${NC}"

echo -e "${GREEN}[+] 解压到工具包目录...${NC}"
unzip -q -o "$ZIP_PATH" -d "$OUTPUT_DIR"
echo -e "      ${GREEN}解压完成${NC}"

# ------------------------------------------------ 校验
echo ""
echo -e "${GREEN}[+] 校验 SHA256...${NC}"
OK=0
BAD=0
MISSING=0
while IFS=$'\t' read -r EXPECTED RELPATH; do
    [ -z "${EXPECTED:-}" ] && continue
    TARGET="$OUTPUT_DIR/$RELPATH"
    if [ ! -f "$TARGET" ]; then
        echo -e "    ${YELLOW}- 缺少: $RELPATH${NC}"
        MISSING=$((MISSING + 1))
        continue
    fi
    ACTUAL="$(sha256sum "$TARGET" | awk '{print $1}')"
    if [ "$ACTUAL" = "$EXPECTED" ]; then
        OK=$((OK + 1))
    else
        echo -e "    ${RED}✗ 哈希不匹配: $RELPATH${NC}"
        BAD=$((BAD + 1))
    fi
done < <(echo "$RELEASE_BODY" | sed -nE 's/^([a-fA-F0-9]{64})[[:space:]]+([^[:space:]]+)$/\1\t\2/p')

if [ $BAD -eq 0 ] && [ $MISSING -eq 0 ]; then
    echo -e "    ${GREEN}✓ 匹配 $OK 项${NC}"
else
    echo -e "    ${YELLOW}✓ 匹配 $OK 项，不匹配 $BAD 项，缺少 $MISSING 项${NC}"
fi

# ------------------------------------------------ 自检
echo ""
echo -e "${GREEN}[+] 关键工具自检...${NC}"
check() {
    if [ -f "$OUTPUT_DIR/$2" ]; then
        echo -e "    ${GREEN}✓ $1${NC}"
    else
        echo -e "    ${RED}✗ $1 缺失（$2）${NC}"
    fi
}
check "WinPmem"   "01_collection/tools/go-winpmem_amd64_1.0-rc2_signed.exe"
check "Sysmon"    "01_collection/sysmon/Sysmon64.exe"
check "capa"      "02_analysis/tools/capa.exe"
check "Python"    "02_analysis/python/python.exe"
check "Volatility" "02_analysis/vol.py"

# ------------------------------------------------ 收尾
echo ""
echo "============================================================"
echo -e "${GREEN}完成。${NC}"
echo ""
echo -e "${YELLOW}[!] 以下工具需手动下载（官方要求注册）：${NC}"
echo "    - FTK Imager          https://www.exterro.com/ftk-imager"
echo "    - Magnet RAM Capture  https://www.magnetforensics.com/"
echo "    - DumpIt              https://www.comae.com/"
echo ""
echo -e "${CYAN}[*] 下一步：把目录拷到 U 盘，在受害机以管理员运行 01_collection\\run_collect.bat${NC}"
