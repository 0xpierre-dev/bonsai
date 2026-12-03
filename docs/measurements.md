# Measurements and vectors

Both signing modes met their setup and signing limits on the measured hardware. The physical device and native x86-64 runs used the implementation in [9458f21](https://github.com/valargroup/bonsai/commit/9458f2141fbdc5d24b4e9a4176b19fbad6adae25), whose reference signer and firmware are unchanged through 1e06d5a.

**These measurements predate the current key derivation and message hash.** The measured implementation produced 7,860-byte signatures ending in a 48-byte SHA-384 binding of the public key and message, which the current scheme drops. It derived the secret seeds under the label `ZPQ-SHA2-160/7860/key/v1` without the parameter block now in [section 4 of the specification](spec.md#4-key-generation). Its randomizer and message digest took the message only through the binding, where the current ones take the message itself ([section 5](spec.md#5-signing)). The current code derives different secrets from the same inputs, so its public key, vectors and firmware binary differ from the ones measured. Key setup does exactly the same work, and so does each one-time counter trial. Each randomizer candidate now does slightly more: on the device, four full SHA-512 compressions and two whose message schedule is computed ahead, where the measured firmware did four and one. The device no longer computes the binding, once per signature. A regular signature tries about 512 candidates on average. The number of trials for each message also changes with the key. Neither the device nor the x86-64 host has been re-run since these changes, so it is not measured how much signing time changed, or whether the regular signing p90 stays below its limit.

| Quantity | Prediction | Measured | Limit |
| --- | ---: | ---: | ---: |
| Nano S Plus, fresh regular setup | 21.2 s | 20.33 s | 30 s |
| Nano S Plus, regular signing p90 | 24.8 s | 23.96 s (30 signatures) | 25 s |
| Four x86-64 vCPUs without SHA-NI, fresh custody setup | 3.3 s (scaled) | 3.13 s (median of three) | 10 s |
| Four x86-64 vCPUs, custody signing | About 100 ms per signature | 142.66 ms p90 (90 signatures) | 1 s |

### Physical Nano S Plus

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

- **Ledger.** Build the firmware as described in the [device guide](ledger.md). With the selected fixture running on an unlocked Nano S Plus, run `python3 host/measure_ledger.py --usb selected-ledger.csv`. The runner starts with an empty companion cache, sets up one key and signs public fixture messages 130 through 159. Each signature passes independent verification. The first ten also match the checked-in vectors. Signing time includes the exchanges and companion work through the final response, before independent verification.
- **Custody.** On Linux x86-64, run `cargo build --release --locked --example custody_timing`, then run `taskset -c 0-3 target/release/examples/custody_timing` using four CPUs available on that host. The harness times fresh key setup and each signature, keeps the prepared tree in memory and verifies each result outside the timer. Record the source commit, CPU model and SHA instruction availability with the CSV. For both runs the nearest-rank p90 is the 27th of 30 sorted observations.

## Historical baseline

The earlier physical Nano S Plus build took **21.14 s** to set up and **19.68 s p90** to sign 30 messages (19.08 s mean, 20.05 s maximum). Those samples belong to the earlier profile, test messages and setup protocol. Its vectors are available at commit `0c02ff2`. [Historical raw timings](hardware-timings.csv)

## Conformance vectors

The Rust reference signer generates the [binary fixtures and labeled vectors](../vectors/). The independent Python verifier checks both modes. Speculos reproduces the regular fixture byte for byte. The custody fixture exercises position bit 31. The reference tests compare serial and parallel custody setup and signing on identical inputs.
