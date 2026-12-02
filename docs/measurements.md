# Measurements and vectors

## What was measured, and on which scheme

**ZPQ-SHA2-160 as specified here has not run on a physical device.** The timings below were taken on its predecessor, which differed in one way: one-time signatures used a counter search and a fixed digit sum over 54 chains where ZPQ-SHA2-160 uses 57 chains with a checksum. Its signatures were 8,136 bytes.

That predecessor was measured on a physical Ledger Nano S Plus. Key setup took **21.14 s**. Over 30 messages numbered 130 through 159, signing averaged **19.08 s** with a nearest-rank 90th percentile of **19.68 s** and a slowest signature of 20.05 s. The host assembled and verified signatures, with an empty companion cache at the start of the run, and none of its 60 cache lookups hit. The signing timer covers the device exchanges and companion work through the final read, just before independent verification. The [timing log](hardware-timings.csv) has one row per message. Its digest column refers to the predecessor's signatures, which are in this repository's history at commit `0c02ff2`.

ZPQ-SHA2-160 hashes three more chains per one-time key, about 6% more work in every hypertree tree, and no longer searches counters. Key setup is now also split into 43 reads of top-tree leaves in place of one long command. Expect setup and signing to be somewhat slower than the figures above until the device is measured again. Thirty signatures also give only a rough 90th percentile.

## Vectors

The files under `vectors/` come from the reference signer in `src/sign.rs`. The firmware in `ledger/`, built for the Nano S Plus and run in the Speculos emulator, produced the same ten signatures byte for byte.

The link back to real hardware is in the history: at commit `bc2ab11` the same reference signer, then implementing the predecessor, reproduced all ten signatures that the physical device had produced.

The ten messages are 36 bytes: the ASCII string `ZPQ-SHA2-160 fixture message no.` followed by the message number as four big-endian bytes. The key comes from public test seeds, so anyone can sign with it.
