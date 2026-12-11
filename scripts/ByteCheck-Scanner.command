#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
echo "========================================================================"
echo "  ByteCheck: AI Code Intake Security & Compliance Scanner (macOS)"
echo "========================================================================"
echo ""
read -r -p "Drag & drop a project folder here (or press Enter for current dir): " TARGET_DIR
TARGET_DIR="${TARGET_DIR:-.}"
TARGET_DIR="${TARGET_DIR%\"}"
TARGET_DIR="${TARGET_DIR#\"}"
TARGET_DIR="${TARGET_DIR%\'}"
TARGET_DIR="${TARGET_DIR#\'}"

python3 "$SCRIPT_DIR/bytecheck.py" "$TARGET_DIR" --no-pdf

if [ -f "$TARGET_DIR/bytecheck_audit_report.html" ]; then
    open "$TARGET_DIR/bytecheck_audit_report.html"
fi
