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
    mkdir -p target/asm
    cd target/asm
    curl --fail --silent --show-error --location --max-time 60 -o sha256.S https://raw.githubusercontent.com/TomWambsgans/hardware-wallet-benchmark/75209fc22c2b5a41c0a56e78f772ea52dd55874d/ledger-app/src/crypto/sha256_thumb2.S
    curl --fail --silent --show-error --location --max-time 60 -o sha512.s https://raw.githubusercontent.com/mupq/pqm4/0dd10ee5c4572bcf3abb80f46b997edc3055d48c/common/crypto_hashblocks_sha512_inner32.s
    echo "8752fb288ec3e53c484595ab48b32f2aebe6b220ef008e0ed54cad1f6c73277b  sha256.S" | sha256sum -c -
    echo "3613b62e54bf4ab77a9f5f50f21afb4ceca39065311b90e678798312e946acfe  sha512.s" | sha256sum -c -
    sed -E "/^[[:space:]]*(#|@|$|\\.arch|\\.fpu)/d" sha512.s > integer-thumb.s
    echo "b01528e2a116b7eca4bbe20b279dd217aec5f4d858cb7f60bd4c47cbd82247fc  integer-thumb.s" | sha256sum -c -
    export ZPQ_SHA256_ASM="$PWD/sha256.S" ZPQ_SHA512_ASM="$PWD/integer-thumb.s"
    if [ -n "$LEDGER_SDK_TAG" ]; then
        export LEDGER_SDK_PATH="/app/target/sdk-$LEDGER_SDK_TAG"
        [ -d "$LEDGER_SDK_PATH" ] || git clone --quiet --depth 1 --branch "$LEDGER_SDK_TAG" \
            https://github.com/LedgerHQ/ledger-secure-sdk "$LEDGER_SDK_PATH"
        git config --global --add safe.directory "$LEDGER_SDK_PATH"
    fi
    cd /app
    cargo ledger build "$0" -- --locked --ignore-rust-version "$@"' "${1:-nanosplus}" "${@:2}"
