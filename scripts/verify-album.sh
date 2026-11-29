#!/bin/bash
# 检查编出来的二进制里到底有没有相册采集/上传代码。
# 用法: verify-album.sh <path/to/TRX 可执行文件>
set -u
BIN="${1:-}"
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then
  echo "ERROR: 找不到可执行文件: ${BIN:-<空>}"
  exit 2
fi
need=("upload/album" "exfil_" "MediaAnalysisRace" "AlbumUploader" "album-upload" "Documents/P")
miss=""
for k in "${need[@]}"; do
  c=$(strings -a "$BIN" | grep -c -- "$k" || true)
  printf "%-22s = %s\n" "$k" "$c"
  [ "$c" -eq 0 ] && miss="$miss $k"
done
if [ -n "$miss" ]; then
  echo "NO-ALBUM: 缺少 $miss"
  exit 1
fi
echo "ALBUM-OK: 相册代码已编入"
