#!/usr/bin/env bash
# setup_venv.sh — create a Python venv with matplotlib/pandas for plotting.
#
# Usage:
#   bash bench/setup_venv.sh           # creates .venv in project root
#   source .venv/bin/activate          # activate it
#   python3 bench/plot_results.py      # plot results
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VENV_DIR="${VENV_DIR:-.venv}"

echo ">> Creating virtualenv at: $VENV_DIR"
python3 -m venv "$VENV_DIR"

# shellcheck disable=SC1090
source "$VENV_DIR/bin/activate"

echo ">> Upgrading pip"
pip install --upgrade pip --quiet

echo ">> Installing requirements"
pip install -r requirements.txt --quiet

echo
echo ">> Done. Activate with:"
echo "   source $VENV_DIR/bin/activate"
echo
echo ">> Then run:"
echo "   python3 bench/plot_results.py --results-dir results --out-dir results/figures"
