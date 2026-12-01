# ZPQ-SHA2-160

An experimental post-quantum signature scheme proposed for Zcash transparent outputs. The name stands for Zcash post-quantum, SHA-2, 160-bit hashes.

It is hash-based and follows SLH-DSA (FIPS 205), with parameters chosen so a hardware wallet can sign: 20-byte tree nodes, a 40-byte public key and an 8,360-byte signature. The one change to the construction is that eight bits of the message digest must be zero.

**Status: research.** There is no security proof for this parameter set and no outside review. The only keys in this repository are public test keys. Do not protect anything of value with it.

## Use

Verify a signature from the repository root with Rust 1.87 or later:

```sh
cargo run --quiet --locked --bin verify -- vectors/pk.bin vectors/130.msg vectors/130.sig
```

Expected output: `Signature verified.`

As a library, `zpq_sha2_160::verify(public_key, message, signature) -> bool` takes byte slices and needs no allocator or standard library. `zpq_sha2_160::SigningKey` is the reference signer:

```rust
let key = zpq_sha2_160::SigningKey::from_seeds(sk_seed, sk_prf, pk_seed);
let signature = key.sign(b"message");
assert!(zpq_sha2_160::verify(&key.public_key(), b"message", &signature));
```

## Parameters

| | |
| --- | --- |
| Hash width | 160 bits, SHA-256 and SHA-512 truncated |
| FORS | 16 trees of height 9, plus 8 grinding bits |
| Hypertree | 4 layers of heights 9, 6, 7, 7 from the top |
| One-time signatures | 57 chains of 7 steps (54 digits and a 3-digit checksum) |
| Design budget | 2^26 signatures per key, at about 132 bits of classical security |

## Tests

```sh
cargo test --locked
(cd host && python3 -m unittest test_vectors test_transport)
```

The Rust tests check that the files under `vectors/` are exactly what the reference signer produces, that a second verifier written in Python agrees on every labelled case, and that changing any single byte of a signature, key or message is rejected.

## Documents

- [Specification](docs/spec.md): parameters, key generation, signing, verification, signature layout, and every difference from FIPS 205.
- [Security notes](docs/security.md): what is claimed, the signature budget, what is not proven, and what a signing device must still defend against.
- [Ledger research signer](docs/ledger.md): build the firmware and reproduce a vector in the emulator.
- [Measurements](docs/measurements.md): what was timed on a device, and on which version of the scheme.
- [Sources and licences](docs/credits.md).
- [Parameter study](https://pq-transparent.valargroup.dev/): why these parameters. It currently describes the previous layout, which used a fixed digit sum in place of the checksum and had 8,136-byte signatures.
