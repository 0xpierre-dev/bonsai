#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
./ledger/build.sh
export APDU_PORT=${APDU_PORT:-17921}
bounded-run emulator start --max 900 --port "$APDU_PORT" -- ./ledger/speculos.sh
trap 'bounded-run emulator stop' EXIT
python3 host/check_emulator.py --port "$APDU_PORT"
