# Post-quantum Transparent Signature Scheme for Zcash

A-g8 is an experimental hash-based signature scheme proposed for Zcash transparent outputs. It uses mixed SHA-2 with 20-byte tree nodes, a 40-byte public key, and an 8,136-byte signature. Its whole-scheme security analysis is open.

Verify an original Ledger Nano S Plus signature from the repository root with Rust 1.87 or later:

```sh
cargo run --quiet --locked --bin verify -- vectors/pk.bin vectors/130.msg vectors/130.sig
```

Expected output: `Signature verified.` The Rust library exposes `verify(public_key, message, signature) -> bool` over byte slices. The example key and every signing seed used by the research firmware are public test material. Anyone can sign with these keys.

- [Wire format and verification](docs/wire-format.md)
- [Build the Ledger signer and reproduce a vector](docs/ledger.md)
- [Hardware measurements and vector provenance](docs/measurements.md)
- [Upstream code, revisions, and licenses](docs/credits.md)
