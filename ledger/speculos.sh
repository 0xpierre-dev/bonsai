#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools@sha256:e31031ea60f4037b1750d6d34e326a58ebb1c5718b606959998996fe2af69e0e
container=$(docker run --rm --detach -p "127.0.0.1:${APDU_PORT:-9999}:9999" -v "$PWD/target/nanosplus/release/ag8-fixture:/app.elf:ro" "$image" \
    speculos --model nanosp --display headless --apdu-port 9999 /app.elf)
# Stop this container even when a foreground wrapper interrupts the launcher.
trap 'docker stop --time 1 "$container" >/dev/null || true' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker logs --follow "$container" &
wait $!
