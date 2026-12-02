# Measurements and vectors

## What was measured

A physical Ledger Nano S Plus was timed before the scheme was named. Key setup took **21.14 s**. Over 30 messages numbered 130 through 159, signing averaged **19.08 s** with a nearest-rank 90th percentile of **19.68 s** and a slowest signature of 20.05 s. The host assembled and verified signatures, with an empty companion cache at the start of the run, and none of its 60 cache lookups hit. The signing timer covers the device exchanges and companion work through the final read, just before independent verification. The [timing log](hardware-timings.csv) has one row per message.

The measured build differs from ZPQ-SHA2-160 in the two labels that are hashed, which have the same lengths as today's, and in the text of the test messages. The parameters, the signature layout and the amount of hashing are the same, so these figures are the best available estimate for ZPQ-SHA2-160. They are not a measurement of it:

- **The firmware in this repository has not run on a physical device.** It has been cleaned up since the measurement and has only run in the emulator.
- Key setup was one long command when it was measured. It is now split into 43 reads of top-tree leaves, which does the same hashing with more exchanges.
- The digest column of the timing log refers to the signatures of the measured build, which are in this repository's history at commit `0c02ff2`.
- Thirty signatures give only a rough 90th percentile, and the slowest one was over 20 s.

## Vectors

The files under `vectors/` come from the reference signer in `src/sign.rs`. The firmware in `ledger/`, built for the Nano S Plus and run in the Speculos emulator, produced the same ten signatures byte for byte.

The link back to real hardware is in the history: at commit `bc2ab11` the same reference signer, with the labels and test messages of the measured build, reproduced all ten signatures that the physical device had produced.

The ten messages are 36 bytes: the ASCII string `ZPQ-SHA2-160 fixture message no.` followed by the message number as four big-endian bytes. The key comes from public test seeds, so anyone can sign with it.
