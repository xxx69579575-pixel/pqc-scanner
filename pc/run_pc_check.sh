#!/usr/bin/env bash
# 這台電腦的 PQC 盤點（只讀取，不修改任何設定）。軟體更新後可重跑，用 --compare 比較前後差異。
# 用法：
#   bash pc/run_pc_check.sh
#   bash pc/run_pc_check.sh --project D:/某專案 --project D:/另一專案
#   bash pc/run_pc_check.sh --bitlocker-file "C:/Users/你/Desktop/bitlocker.txt"
#   bash pc/run_pc_check.sh --compare evidence/pc-前次/01_inventory.json
set -euo pipefail
cd "$(dirname "$0")/.."
if ! sha256sum -c --quiet MANIFEST.sha256; then
  echo "腳本與 MANIFEST.sha256 不符，停止執行。若是你自己修改並審查過，請重新產生 MANIFEST.sha256。"
  exit 1
fi
python -I -X utf8 pc/pc_scan.py "$@"
