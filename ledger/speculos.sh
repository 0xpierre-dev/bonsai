#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# Usage: ledger/speculos.sh [nanosplus|flex]
device=${1:-nanosplus}
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools@sha256:e31031ea60f4037b1750d6d34e326a58ebb1c5718b606959998996fe2af69e0e
container=$(docker create -p "127.0.0.1:${APDU_PORT:-9999}:9999" -v "$PWD/target/$device/release/zpq-fixture:/app.elf:ro" "$image" \
    speculos --model "${device/nanosplus/nanosp}" --display headless --apdu-port 9999 /app.elf)
# Keep the stopped container until its exit status has been read.
trap 'docker rm --force "$container" >/dev/null' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker start --attach "$container" &
wait $!
exit "$(docker wait "$container")"
