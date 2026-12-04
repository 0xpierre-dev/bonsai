# Ledger Nano S Plus research signer

The regular-mode fixture app, `ZPQ 7812 Test`, signs numbered test messages with seeds that anyone can compute. It never derives a wallet key and asks the device for no curve or derivation path. All examples use test key number zero.

For a reproducible application hash, use a fresh checkout or move an existing `ledger/target/` aside before building. The SDK can reuse the app name from an earlier build in that directory. From the repository root, with Docker running and network access to GitHub Container Registry, GitHub and crates.io:

```sh
./ledger/build.sh
cat ledger/target/nanosplus/release/zpq-fixture.sha256
```

The application measured on a device had hash `a3746593ab5810418d4bed620473bd83a0674d3f58a11fe2ce68333d7e6195fe`. It was built at commit 9458f21 with the previous key derivation and message hash, so it signs with different keys and produces 7,860-byte signatures that the current verifier rejects. A build of the current tree in the pinned image gives `63b81177e38d2d8779054533ec7921b01f44e7faa669acd10f1e4b0569d1d64a`. That build ran on a Nano S Plus with OS 1.7.0, and in Speculos, where it reproduced all ten fixture signatures. The same tree built for the Flex with `LEDGER_SDK_TAG=v26.6.5 ./ledger/build.sh flex` gives `24df0550e274097f279097caf31a42aaa3b948950b3e25f23c7838c8dc0efb27`, which ran on a Ledger Flex. See the [measurements](measurements.md#current-signer-on-a-ledger-flex-and-a-nano-s-plus).

The script builds the locked Rust crate with the pinned Ledger image and SDK. Its tree hashes and searches use this repository's own SHA-256 and SHA-512 in plain Rust, a few HMACs use RustCrypto, and nothing uses assembly. It builds at optimization level 3 for the CPU Ledger's C SDK targets on these chips (`cortex-m35p`, no DSP, soft float, set in `ledger/.cargo/config.toml`). Build inputs and firmware outputs live under `ledger/target/`. The ELF is `ledger/target/nanosplus/release/zpq-fixture`.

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

With the emulator running, `python3 host/check_emulator.py` exercises command ordering, cache hits, and recovery after a new key setup.

The same app runs on a Ledger Flex. Build it with `LEDGER_SDK_TAG=v26.6.5 ./ledger/build.sh flex` and start its emulator with `./ledger/speculos.sh flex`. Flex OS 1.6.1 runs API level 26 apps and rejects the image's API level 27 SDK with status 0x511F, hence the SDK release v26.6.5.

## Protocol

All commands use class 0xE0 and short APDUs.

| INS | Data | Purpose |
| --- | --- | --- |
| 0x24 | Key number, four bytes big-endian | Begin key setup. Any earlier key and signature are dropped |
| 0x27 | None | Read the next twelve public leaves of the top tree, in order. The 43rd read returns the last eight and completes the key |
| 0x2C | None | Read the seven derived right siblings, 140 bytes in increasing height order |
| 0x28 | None | Read the public key, once setup is complete |
| 0x25 | Message number, four bytes big-endian | Start a signature and return the selected top-tree leaf |
| 0x26 | Sibling path of that leaf (P1 = 1 when more follows) | The device checks the path against its own root before releasing anything |
| 0x21 | None | Read the next piece of the signature; an empty reply ends it |
| 0x29 | None (P1 = layer 0 or 1) | Compute this bottom tree's path and a tag over its root |
| 0x2B | None (P1 = page) | Read the lower tree’s 128 live leaves, twelve per page and eight on the final page |
| 0x2A | Path and tag (P1 = layer) | Reuse a path the device certified earlier in this key setup |

The device does not keep the top tree. During setup it computes the 512 public leaves one at a time, sends each to the host, and derives seven more sibling nodes to reach the height-16 root. The host rebuilds the tree from those leaves and siblings, checks that its root is the one in the public key, and from then on supplies the 320-byte sibling path in two fragments of 240 and 80 bytes. The device checks that path against its own root before it releases any part of a signature. Only public setup nodes leave the device, and commands that need a key fail with status 0x6985 until every leaf has been read.

Each lower tree has 128 live leaves. Its 160-byte path contains seven ordinary siblings and one derived right sibling. The host may cache the live leaves, the derived sibling and the device's 32-byte tag over the full root. The tag is an HMAC under a key the device draws at each setup, over the public key, layer, tree number and root. On a later signature in the same tree the host sends the path and tag back, and the device recomputes the root from its own leaf and checks the tag before it signs that root. A rejected tag makes the host drop the entry and ask for a fresh path. The host verifies the complete signature before writing it to a new file.

## Limits of the research signer

- **The host must keep the top leaves.** They are public, about 10 KB per key, and the device cannot sign without a path built from them. A host that loses them has to run key setup again.
- **The cache rarely helps.** A regular signature selects one of 2^16 bottom trees and one of 512 trees in the layer above. Tags expire at the next setup.
- It asks for no confirmation, does not wipe key material, and has no defence against fault injection. See the [security notes](security.md).
