#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools@sha256:e31031ea60f4037b1750d6d34e326a58ebb1c5718b606959998996fe2af69e0e
mkdir -p target
docker run --rm -v "$PWD:/app" -w /app "$image" bash -euo pipefail -c '
    mkdir -p target/asm
    cd target/asm
    curl --fail --silent --show-error --location --max-time 60 -o sha256.S https://raw.githubusercontent.com/TomWambsgans/hardware-wallet-benchmark/75209fc22c2b5a41c0a56e78f772ea52dd55874d/ledger-app/src/crypto/sha256_thumb2.S
    curl --fail --silent --show-error --location --max-time 60 -o sha512.s https://raw.githubusercontent.com/mupq/pqm4/0dd10ee5c4572bcf3abb80f46b997edc3055d48c/common/crypto_hashblocks_sha512_inner32.s
    echo "8752fb288ec3e53c484595ab48b32f2aebe6b220ef008e0ed54cad1f6c73277b  sha256.S" | sha256sum -c -
    echo "3613b62e54bf4ab77a9f5f50f21afb4ceca39065311b90e678798312e946acfe  sha512.s" | sha256sum -c -
    sed -E "/^[[:space:]]*(#|@|$|\\.arch|\\.fpu)/d" sha512.s > integer-thumb.s
    echo "b01528e2a116b7eca4bbe20b279dd217aec5f4d858cb7f60bd4c47cbd82247fc  integer-thumb.s" | sha256sum -c -
    export B160_SHA256_ASM="$PWD/sha256.S" B160_SHA512_ASM="$PWD/integer-thumb.s"
    cd /app
    cargo ledger build nanosplus -- --locked --ignore-rust-version'
