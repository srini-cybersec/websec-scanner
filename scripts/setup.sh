#!/usr/bin/env bash
# Bootstrap a local development environment for WebSecScanner.
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"

echo "[*] Creating virtual environment (.venv)"
"$PYTHON" -m venv .venv

# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Upgrading pip"
pip install --upgrade pip

echo "[*] Installing WebSecScanner (editable) + dev tooling"
pip install -e .
pip install -r requirements-dev.txt

echo "[*] Running the test suite"
pytest tests/ -q

echo
echo "[+] Done. Activate the environment with: source .venv/bin/activate"
echo "    Then try:  websec-scanner scan examples/sample.har"
