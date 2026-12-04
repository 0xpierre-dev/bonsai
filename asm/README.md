# Cortex-M4 SHA-512 compression

`lib25519-sha512-m4nofpu.s` is Daniel J. Bernstein's SHA-512 block compression for a Cortex-M4 without an FPU, taken from [lib25519 20220426](https://lib25519.cr.yp.to/lib25519-20220426/crypto_hashblocks/sha512/m4nofpu/inner32.S.html). lib25519 dedicates all of its files to the public domain under [CC0-1.0](https://lib25519.cr.yp.to/lib25519-20220426/_.reuse/dep5.html). The routine first appeared in SUPERCOP 20200409, and pqm4 ships the same code as `common/crypto_hashblocks_sha512_inner32.s`.

The file was made from the upstream `inner32.S` with:

```sh
sed 's/CRYPTO_NAMESPACE(inner)/crypto_hashblocks_sha512_m4nofpu_inner/g' inner32.S \
  | sed -E '/^[[:space:]]*(#|@|$|\.arch|\.fpu)/d' > lib25519-sha512-m4nofpu.s
```

That names the entry point and removes comments, blank lines and the `.arch` and `.fpu` directives, which LLVM's integrated assembler doesn't need. No instruction changes.

| File | SHA-256 |
|---|---|
| upstream `inner32.S` | `f78254c44a75d651c9a997e2f6cdc560bd5fcf81a102c1a9f4ccf5af7d605e9a` |
| `lib25519-sha512-m4nofpu.s` | `b01528e2a116b7eca4bbe20b279dd217aec5f4d858cb7f60bd4c47cbd82247fc` |

The Ledger build (`ledger/build.sh`) applies the same filter to pqm4's copy and gets the same bytes.
