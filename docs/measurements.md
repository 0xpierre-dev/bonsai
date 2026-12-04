# Measurements and vectors

Both signing modes met their setup and signing limits on the measured hardware. The December 2 Nano S Plus run and the native x86-64 runs used the implementation in [9458f21](https://github.com/valargroup/bonsai/commit/9458f2141fbdc5d24b4e9a4176b19fbad6adae25), whose reference signer and firmware are unchanged through 1e06d5a.

**The December 2 Nano S Plus and x86-64 measurements predate the current key derivation and message hash.** The measured implementation produced 7,860-byte signatures ending in a 48-byte SHA-384 binding of the public key and message, which the current scheme drops. It derived the secret seeds under the label `ZPQ-SHA2-160/7860/key/v1` without the parameter block now in [section 4 of the specification](spec.md#4-key-generation). Its randomizer and message digest took the message only through the binding, where the current ones take the message itself ([section 5](spec.md#5-signing)). The current code derives different secrets from the same inputs, so its public key, vectors and firmware binary differ from the ones measured. Key setup does exactly the same work, and so does each one-time counter trial. Each randomizer candidate now does slightly more: on the device, four full SHA-512 compressions and two whose message schedule is computed ahead, where the measured firmware did four and one. The device no longer computes the binding, once per signature. A regular signature tries about 512 candidates on average. The number of trials for each message also changes with the key. The x86-64 host has not been re-run since these changes. A Ledger Flex and a Nano S Plus, which share the same secure element, have run the current regular signer, built with this repository's own SHA-256 and SHA-512 in place of the assembly. Both met both limits with room to spare.

| Quantity | Prediction | Measured | Limit |
| --- | ---: | ---: | ---: |
| Ledger Flex, fresh regular setup, current signer | | 11.38 s | 30 s |
| Ledger Flex, regular signing p90, current signer | | 13.36 s (30 signatures) | 25 s |
| Nano S Plus, fresh regular setup, current signer | | 11.10 s | 30 s |
| Nano S Plus, regular signing p90, current signer | | 13.08 s (30 signatures) | 25 s |
| Nano S Plus, fresh regular setup, December 2 build | 21.2 s | 20.33 s | 30 s |
| Nano S Plus, regular signing p90, December 2 build | 24.8 s | 23.96 s (30 signatures) | 25 s |
| Four x86-64 vCPUs without SHA-NI, fresh custody setup | 3.3 s (scaled) | 3.13 s (median of three) | 10 s |
| Four x86-64 vCPUs, custody signing | About 100 ms per signature | 142.66 ms p90 (90 signatures) | 1 s |

### Current signer on a Ledger Flex and a Nano S Plus

On December 4, 2026, a Ledger Flex on OS 1.6.1 ran the signer built against Ledger's C SDK release v26.6.5, application hash `24df0550e274097f279097caf31a42aaa3b948950b3e25f23c7838c8dc0efb27`. It completed fresh setup over USB in 11.384635 s with an empty companion cache, then signed messages 130 through 159 with that cache retained. Median signing was 12.12 s and nearest-rank p90 was 13.357 s. The range was 11.33–14.63 s. Timings include USB exchanges and host work through the last response, before independent verification. All 30 signatures verified, and the first ten matched the vectors of commit 7f7baa1 byte for byte. Its tree hashes and searches use this repository's own Rust ([lean.rs](../ledger/src/scheme/lean.rs)), built at optimization level 3 for the CPU that Ledger's C SDK targets on this chip, and it links no third-party assembly.

The same day, a Nano S Plus on OS 1.7.0 ran the same tree built for it with the pinned image's SDK, application hash `63b81177e38d2d8779054533ec7921b01f44e7faa669acd10f1e4b0569d1d64a`. Setup took 11.102 s. Median signing was 11.85 s and nearest-rank p90 was 13.080 s, with a range of 11.06–14.35 s. All 30 signatures verified, the first ten matched the vectors of commit 7f7baa1, and all 30 were byte for byte the Flex's. Neither run matches the current vectors, whose labels were since renumbered to v1, and the current tree builds different applications. The new labels are the same lengths and change no hashing work, so these timings stand. The raw samples list the December 2 Nano S Plus run first, then the Flex, then this run. [Raw Ledger samples](ledger-timings.csv)

### Physical Nano S Plus, December 2

On December 2, 2026, the device completed fresh setup over USB in 20.326222 s with an empty companion cache. It then signed messages 130 through 159 with that cache retained. Median signing was 22.24 s. Nearest-rank p90 was 23.957255 s, the 27th sorted observation and 1.04 s below the limit. One signature exceeded 25 s. The range was 15.76–26.21 s. Timings include USB exchanges and host work through the last response, before independent verification. [Raw Ledger samples](ledger-timings.csv)

All 30 signatures verified. The first ten matched the Rust fixtures of that commit byte for byte, and the SHA-256 digests of all 30 matched the separate Speculos run. They do not match the current vectors, which use the new key derivation, and neither do the signature digests in the raw samples. The 320-byte top path crossed USB in two fragments. The measured Ledger application hash was `a3746593ab5810418d4bed620473bd83a0674d3f58a11fe2ce68333d7e6195fe`. The current tree builds a different application. A separate run stopped after 11 signatures when USB disconnected. Its samples are preserved separately and excluded from these figures. [Full benchmark archive](https://bonsai.valargroup.dev/7860-benchmark.zip)

### Native x86-64 custody measurements

Each trial started a fresh process on a Linux x86-64 KVM host reporting DO-Premium-Intel, pinned to CPUs 4–7 of eight vCPUs. The guest exposed no SHA-NI. The Rust 1.87.0 release executable, built from 9458f21 with the previous key derivation, had SHA-256 `7a4c51e0aeaca5ceb4c49646a27de5bc80d63766f1153ae9970daf63bfcfbe5d`. Each process built all 65,536 top leaves, retained the tree in memory and signed 30 messages, with verification outside the timer. Each trial met both limits. Across all three, the 81st sorted time was 142.661 ms. The scaled setup estimate for a SHA-NI host is 1.0 s. This trial measured only the host without SHA-NI. [Raw custody samples](custody-timings.csv)

| Trial | Fresh setup | Signing p90 |
| --- | ---: | ---: |
| A | 3.116904 s | 139.036 ms |
| B | 3.134631 s | 138.548 ms |
| C | 3.137836 s | 142.816 ms |

## Why this layout

The selected construction saves 240 bytes per signature compared with the previous 8,100-byte profile. It removes one 220-byte FORS proof and one 20-byte chain value from each of three layers, and adds two 20-byte authentication siblings. Dropping the 48-byte binding later brought the signature to 7,812 bytes. Modeled verifier work is 0.870× the historical 9,6,7,7 baseline, compared with 0.896× for the previous profile. This is a weighted hash-block count. A verifier performs 139 chain steps and one digit hash per layer. [Parameter study and measured profiles](https://bonsai.valargroup.dev/#profiles)

The smaller signature costs signing time. The previous physical Ledger run had a 22.81 s p90. In interleaved custody trials on the same host, the 8,100-byte control took 3.176 s for median setup and 99.281 ms for signing p90. The modeled regular FORS lifetime decreases from 2^22.29 to 2^21.48 signatures at 160 bits, and the custody lifetime increases from 2^28.21 to 2^28.78. Both still meet their respective floors. [Earlier device measurement](https://github.com/valargroup/bonsai/blob/81eae72e4e5d87b24aa9a31623c21b15b8c20d9e/docs/measurements.md) · [Security model](security.md)

Regular pruning leaves 512 top leaves and 128 leaves in each selected lower tree. It takes 512 randomizer candidates on average. Requiring a zero leading bit and digit sum 232 gives about 4,141 counter trials per layer. The 24.8 s prediction includes an assumed 0.1 ms per counter trial. The benchmark archive includes the observed counter and randomizer counts.

## Reproduction

- **Ledger.** Build the firmware as described in the [device guide](ledger.md). With the selected fixture running on an unlocked Nano S Plus, run `python3 host/measure_ledger.py --usb selected-ledger.csv`. For a Flex, build with `LEDGER_SDK_TAG=v26.6.5 ./ledger/build.sh flex` and add `--device Flex`. The runner starts with an empty companion cache, sets up one key and signs public fixture messages 130 through 159. Each signature passes independent verification. The first ten also match the checked-in vectors. Signing time includes the exchanges and companion work through the final response, before independent verification.
- **Custody.** On Linux x86-64, run `cargo build --release --locked --example custody_timing`, then run `taskset -c 0-3 target/release/examples/custody_timing` using four CPUs available on that host. The harness times fresh key setup and each signature, keeps the prepared tree in memory and verifies each result outside the timer. Record the source commit, CPU model and SHA instruction availability with the CSV. For both runs the nearest-rank p90 is the 27th of 30 sorted observations.

## Historical baseline

The earlier physical Nano S Plus build took **21.14 s** to set up and **19.68 s p90** to sign 30 messages (19.08 s mean, 20.05 s maximum). Those samples belong to the earlier profile, test messages and setup protocol. Its vectors are available at commit `0c02ff2`. [Historical raw timings](hardware-timings.csv)

## Conformance vectors

The Rust reference signer generates the [binary fixtures and labeled vectors](../vectors/). The independent Python verifier checks both modes. Speculos reproduces the regular fixture byte for byte. The custody fixture exercises position bit 31. The reference tests compare serial and parallel custody setup and signing on identical inputs.
