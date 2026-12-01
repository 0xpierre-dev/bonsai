# Measurements and public fixtures

The measured A-g8 build used a physical Ledger Nano S Plus. Key setup took **21.14 s**. Over 30 messages numbered 130 through 159, signing averaged **19.08 s** with a nearest-rank 90th percentile of **19.68 s**. The measured host assembled and verified signatures, with a fresh companion cache at the start of the run. The signing timer covers the device exchanges and companion work through the final drain, immediately before independent verification.

The ten checked-in signatures are the original hardware outputs for numbers 130 through 139. Their SHA-256 values in `vectors/SHA256SUMS` match the corresponding rows of the [30-message timing log](hardware-timings.csv). For each message the 36 signed bytes are the first 32 bytes of the ASCII string `keystone pq signature benchmark message.`, followed by the four-byte big-endian number. These bytes are stored in the .msg files. The FORS domain is added by the scheme.

The Rust and independent Python verifiers were checked against all ten hardware outputs. The extracted firmware was built for Nano S Plus and run in Speculos. Its signature for message 130 matched the saved hardware output byte for byte. The timings above belong to the original hardware build. The extracted firmware has not been timed or requalified on a physical device.

The [parameter study](https://pq-transparent.valargroup.dev/) discusses classical FORS reuse. A whole-scheme security argument, including quantum security, remains open.
