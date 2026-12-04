#!/usr/bin/env bash
# Usage: ledger/build.sh [nanosplus|flex] [cargo arguments].
# Set LEDGER_SDK_TAG to build against another C SDK release than the image's, such as
# v26.6.5 (API level 26) for a device whose OS does not run API level 27 apps.
set -euo pipefail
cd "$(dirname "$0")"
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools@sha256:e31031ea60f4037b1750d6d34e326a58ebb1c5718b606959998996fe2af69e0e
mkdir -p target
docker run --rm -v "$PWD:/app" -w /app -e LEDGER_SDK_TAG="${LEDGER_SDK_TAG:-}" \
    "$image" bash -euo pipefail -c '
    if [ -n "$LEDGER_SDK_TAG" ]; then
        export LEDGER_SDK_PATH="/app/target/sdk-$LEDGER_SDK_TAG"
        [ -d "$LEDGER_SDK_PATH" ] || git clone --quiet --depth 1 --branch "$LEDGER_SDK_TAG" \
            https://github.com/LedgerHQ/ledger-secure-sdk "$LEDGER_SDK_PATH"
        git config --global --add safe.directory "$LEDGER_SDK_PATH"
    fi
    cargo ledger build "$0" -- --locked --ignore-rust-version "$@"' "${1:-nanosplus}" "${@:2}"
