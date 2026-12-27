#!/usr/bin/env bash
# Rebuild everything from public metadata. Takes a few hours: requests are slow on purpose.
# Usage: ./run_all.sh [WORKDIR] [HUB_STATS_REVISION]
set -euo pipefail
cd "$(dirname "$0")"
W="${1:-work}"
PY="${PYTHON:-python3}"
mkdir -p "$W"
"$PY" scripts/fetch_frame.py "$W" ${2:+--revision "$2"}
"$PY" scripts/build_rules.py "$W/osv_gradio.json"
"$PY" scripts/verify_code_ranges.py "$W/releases"
"$PY" scripts/fetch_sample.py "$W"
"$PY" scripts/build_tables.py "$W" data
"$PY" scripts/figures.py data figures
"$PY" -m pytest -q
"$PY" scripts/audit.py "$W"
