#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────
#  USB Forensics Tool — install & launch
#  Double-click this file in Finder (or run: bash install_and_run.sh)
# ──────────────────────────────────────────────────────────

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║       USB Forensics Tool  — Setup        ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# ── Check Python 3 ────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    echo "❌  Python 3 not found."
    echo "    Install it from https://www.python.org/downloads/ and re-run this script."
    read -rp "Press Enter to exit…"
    exit 1
fi
PY=$(command -v python3)
echo "✅  Python 3 found: $PY ($(python3 --version 2>&1))"

# ── Create / activate virtual environment ────────────────
VENV="$SCRIPT_DIR/.venv"
if [ ! -d "$VENV" ]; then
    echo "   Creating virtual environment…"
    python3 -m venv "$VENV"
fi
source "$VENV/bin/activate"
echo "✅  Virtual environment ready"

# ── Install / upgrade dependencies ───────────────────────
echo "   Installing dependencies (customtkinter)…"
pip install --quiet --upgrade pip
pip install --quiet customtkinter
echo "✅  Dependencies installed"

# ── Launch the app ────────────────────────────────────────
echo ""
echo "🚀  Launching USB Forensics Tool…"
echo ""
python3 "$SCRIPT_DIR/main.py"
