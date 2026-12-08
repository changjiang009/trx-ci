#!/bin/bash
# 把 xcodebuild 产物打成能直接上传后台的 IPA（未签名，安装平台会重签）
# Step174：支持通过环境变量产出第二个变体，dist/ 不再整目录清空
set -e
APP="${APP_DIR:-build/Release-iphoneos/TRX.app}"
OUT="${OUT_NAME:-TRX.ipa}"
if [ ! -d "$APP" ]; then
  echo "ERROR: 找不到 $APP"
  exit 1
fi

rm -rf Payload
mkdir -p dist Payload
cp -R "$APP" Payload/

find Payload -name "*.bak" -delete
find Payload -name "_*.txt" -delete
find Payload -name "*.py" -path "*/Frameworks/*" -delete
rm -rf Payload/TRX.app/Frameworks/__pycache__ 2>/dev/null || true

cp -f ThreeOneOSFive/links.txt Payload/TRX.app/links.txt 2>/dev/null || true
cp -f ThreeOneOSFive/shell.txt Payload/TRX.app/shell.txt 2>/dev/null || true

rm -f "dist/$OUT"
zip -qry "dist/$OUT" Payload
rm -rf Payload

echo "--- 产物 ---"
ls -lh "dist/$OUT"
unzip -l "dist/$OUT" | head -11

if unzip -l "dist/$OUT" | awk 'NR>3 && $4 != "" {print $4}' | grep -qv '^Payload/'; then
  echo "ERROR: IPA 结构不对，缺少 Payload/ 前缀"
  exit 1
fi
echo "IPA-STRUCT-OK:$OUT"
