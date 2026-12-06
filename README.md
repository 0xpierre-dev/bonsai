# Bonsai

<img src="docs/bonsai.svg" alt="Bonsai tree" width="96">

Bonsai is an experimental post-quantum signature scheme for Zcash transparent outputs. Its technical identifier is `ZPQ-SHA2-160`. [Explore the construction and parameter choices](https://bonsai.valargroup.dev/#why).

A public key is **40 bytes** and a signature is **7,812 bytes**. A hardware wallet prepares 512 one-time keys. A custody signer prepares 65,536 to support a longer signing lifetime. Both produce signatures for the same verifier.

**Status: research.** There is no security proof for this parameter set and no outside review. The only keys in this repository are public test keys. Do not protect anything of value with it.

## Use

Verify a signature from the repository root with Rust 1.87 or later:

```sh
cargo run --quiet --locked --bin verify -- vectors/pk.bin vectors/130.msg vectors/130.sig
```

Expected output: `Signature verified.`

As a library, `zpq_sha2_160::verify(public_key, message, signature) -> bool` takes byte slices and needs no allocator or standard library. `zpq_sha2_160::SigningKey` is the reference signer:

```rust
use zpq_sha2_160::{KeyMode, SigningKey};

let (sk_seed, sk_prf, pk_seed) = ([1; 20], [2; 20], [3; 20]); // Public example only.
let key = SigningKey::from_seeds(KeyMode::Regular, sk_seed, sk_prf, pk_seed);
let signature = key.sign(b"message");
assert!(zpq_sha2_160::verify(&key.public_key(), b"message", &signature));
```

The default Rust verifier uses `ring` for SHA-256 and SHA-512. Building it requires a C toolchain for the target. For verification alone, enable `ring-verifier` with default features disabled. Disabling all features selects the portable RustCrypto verifier. The reference signer uses RustCrypto in every configuration.

On ARM64, `sha2` 0.10 hashes in software unless its `asm` feature is on. The `sha2-aarch64` feature turns it on for little-endian ARM64 targets other than Windows. On Linux, Android and Apple systems RustCrypto then uses the ARMv8 SHA-2 instructions when the CPU has them. The feature requires a C toolchain for the target and Cargo's feature resolver 2.

## Parameters

| | |
| --- | --- |
| Hash width | 160 bits, SHA-256 and SHA-512 truncated |
| FORS | 18 trees of height 10, zero grinding bits |
| Hypertree | 3 layers of heights 16, 8, 8 from the top |
| One-time signatures | 53 chains of 7 steps, leading digest bit zero, digit sum 232, no checksum chains |
| Message hash | Two-stage SHA-512 over a keyed randomizer, the public key and the message itself |
| Modeled FORS lifetime at 160 classical bits | About 2^21.48 signatures for a regular key and 2^28.78 for a custody key |

On a physical Nano S Plus, the current regular signer took 11.10 s for setup and 13.08 s at p90 for signing (30 signatures), and a Ledger Flex took 11.38 s and 13.36 s, with no third-party assembly. An earlier Nano S Plus build at commit 9458f21, before the current key derivation and message hash, took 20.33 s and 23.96 s. On four x86-64 vCPUs without SHA-NI, custody setup took 3.13 s at the median and signing took 142.66 ms at p90 (90 signatures). That x86-64 run also used commit 9458f21 and has not been repeated since. The message hash now costs slightly more per randomizer candidate, and signatures are 48 bytes shorter. [Measurements and raw samples](docs/measurements.md)

## Tests

```sh
cargo test --locked
(cd host && python3 -m unittest test_vectors test_transport test_fors_keys)
```

The Rust tests check that the files under `vectors/` are exactly what the reference signer produces, that a second verifier written in Python agrees on every labelled case, and that changing any single byte of a signature, key or message is rejected.

## Documents

- [Specification](docs/spec.md): parameters, key generation, signing, verification, signature layout, and every difference from FIPS 205.
- [Security notes](docs/security.md): what is claimed, the signature budget, what is not proven, and what a signing device must still defend against.
- [Ledger research signer](docs/ledger.md): build the firmware and reproduce a vector in the emulator.
- [Measurements](docs/measurements.md): what was timed on a device, and on which version of the scheme.
- [Sources and licences](docs/credits.md).
- [Parameter study](https://bonsai.valargroup.dev/): why these parameters.
