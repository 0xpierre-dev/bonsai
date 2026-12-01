# Ledger Nano S Plus fixture signer

The app signs numbered benchmark messages using publicly reproducible seeds. It never derives a wallet key. A fresh device-generated key authenticates the companion cache at each key setup. All examples use fixture key number zero.

From the repository root, with Docker running and network access to GitHub Container Registry, GitHub and crates.io:

```sh
./ledger/build.sh
```

The script builds the locked Rust crate with the pinned Ledger image and SDK. It fetches two assembly sources by revision, checks their SHA-256 digests, and checks the transformed SHA-512 input before compiling. Build inputs and firmware outputs live under `ledger/target/`. The ELF is `ledger/target/nanosplus/release/ag8-fixture`. Keep linked images local pending the upstream permissions described in [credits](credits.md).

To reproduce a signature, run the emulator in one terminal:

```sh
./ledger/speculos.sh
```

In another terminal, from the repository root, use Python 3.10 or later and a new output path:

```sh
python3 host/sign_fixture.py 130 ledger/target/reproduced-130.sig
cmp ledger/target/reproduced-130.sig vectors/130.sig
```

A successful comparison exits with status zero. The emulator listens on localhost port 9999. Set `APDU_PORT` on the emulator and pass `--port` to the host to choose another port. The host also supports `--usb` for an already-running research app through the optional `ledgercomm[hid]` package.

## Companion protocol

All commands use class 0xE0. The host selects profile 19 and tree backend 2 (INS 0x24) with a four-byte big-endian key number. It checks the returned key against the fixture's independently calculated top tree. INS 0x25, P2=7 starts signing a four-byte big-endian message number. The app returns the selected top leaf. INS 0x26 supplies its sibling path, which the app checks against its own root. The host reads signature pieces with INS 0x21.

After each bottom-layer WOTS signature, the host may ask the app to compute the authentication path (INS 0x29) and fetch the corresponding public leaves (0x2B). It reconstructs that path before caching the leaves and the device's root authentication tag. On a hit within the same key setup, it sends the reconstructed path and tag (0x2A). The device checks the tag over the key, layout, layer, tree and recovered root before advancing. The host inserts the accepted path into the signature. If the app rejects a cached certificate, the host discards it and requests a fresh path once. It verifies the complete signature before writing it to a new file.

With the emulator running, run `python3 host/check_emulator.py` to exercise stream ordering, cache hits, and recovery after key setup.
