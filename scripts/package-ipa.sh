#!/bin/bash
# 把 xcodebuild 产物打成能直接上传后台的 IPA（未签名，安装平台会重签）
set -e
APP="build/Release-iphoneos/TRX.app"
if [ ! -d "$APP" ]; then
  echo "ERROR: 找不到 $APP"
  exit 1
fi

rm -rf dist Payload
mkdir -p dist Payload
cp -R "$APP" Payload/

# 只清掉仓库里做研究用的脚本/备份，不要打进包
find Payload -name "*.bak" -delete
find Payload -name "_*.txt" -delete
find Payload -name "*.py" -path "*/Frameworks/*" -delete
rm -rf Payload/TRX.app/Frameworks/__pycache__ 2>/dev/null || true

# 基础 links.txt / shell.txt 必须存在，后台一键打包会覆盖它们
cp -f ThreeOneOSFive/links.txt Payload/TRX.app/links.txt 2>/dev/null || true
cp -f ThreeOneOSFive/shell.txt Payload/TRX.app/shell.txt 2>/dev/null || true

# 注意：必须从仓库根目录打包，保留 Payload/ 这一层（IPA 规范要求）
zip -qry dist/TRX.ipa Payload

echo "--- 产物 ---"
ls -lh dist/TRX.ipa
echo "--- 包内结构（前 15 项）---"
unzip -l dist/TRX.ipa | head -18

# 结构自检：必须是 Payload/<App>.app/... 开头
if unzip -l dist/TRX.ipa | awk 'NR>3 && $4 != "" {print $4}' | grep -qv '^Payload/'; then
  echo "ERROR: IPA 结构不对，缺少 Payload/ 前缀"
  exit 1
fi
echo "IPA-STRUCT-OK"
