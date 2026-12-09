#!/bin/bash
# Build dist/modsec_waf-<version>.zip (info.json + install.sh at modsec_waf/ top folder)
set -e
cd "$(dirname "$0")/.."
V=$(python3 -c "import json;print(json.load(open('modsec_waf/info.json'))['versions'])")
mkdir -p dist
rm -f "dist/modsec_waf-$V.zip"
find modsec_waf -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
zip -qr -X "dist/modsec_waf-$V.zip" modsec_waf -x '*.DS_Store' '*/__pycache__/*'
echo "dist/modsec_waf-$V.zip"
