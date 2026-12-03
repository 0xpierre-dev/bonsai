# Security notes

This research profile targets 160-bit classical hash preimage resistance. Its two signing lifetimes come from a model of FORS secret reuse. The figures describe one component of the scheme. A whole-scheme reduction and independent security review remain open.

## Signing lifetime

| Signer | Possible FORS positions | Required lifetime | Modeled signatures at the 160-bit crossing |
| --- | ---: | ---: | ---: |
| Regular, 7, 1 and 1 bits pruned | 2^23 | 2^21 | 2^21.48 |
| Custody, all layers unpruned | 2^32 | 2^28 | 2^28.78 |

Signing exposes one of 1,024 secrets in each of eighteen FORS trees at a selected position. Reusing a position increases coverage of each tree. The Bonsai estimate averages over signing randomness, with its pruning model for regular keys. These crossings concern an attacker seeking a fresh digest covered by previously exposed secrets. They are expected-model figures. Individual signing histories vary. The signer is stateless and does not count or enforce these budgets. [Parameter study](https://pq-transparent.valargroup.dev/)

## Key separation and message binding

Both secret inputs key the HMAC derivation of each secret seed, and mode and role enter its message, so restoring the same inputs in different modes yields distinct one-time secrets. The derivation also hashes a block holding every parameter and label that decides what a one-time key signs ([specification, section 4](spec.md#4-key-generation)). Some of these, such as the digit sum and the live heights, change no signature byte. Without the block, a retuned parameter set of the same size and label would make the same one-time keys sign different digit sets or different tree roots. With it, any such change gives unrelated secrets. The same inputs also give unrelated secrets here and in earlier constructions in this repository: the 8,100-byte profile used the inputs directly, and the first 7,860-byte derivation used the label `ZPQ-SHA2-160/7860/key/v1` with no parameter block. Regular setup commits to seven derived right siblings in the top tree. Each lower tree uses one derived right sibling. Their HMAC inputs include the layer, tree number, node height and index. The device checks the complete path against its own root before it releases any signature bytes. The pruning model motivates the size of the live subtree. A security reduction for these particular derived siblings remains open.

The signer computes the SHA-384 commitment to the public key and message, signs that commitment and appends it. Verification checks both the commitment and the inner signature. Binding to a different key or message through the same commitment requires a hash collision. The 48-byte digest and the 20-byte tree nodes serve different purposes. [BUFF construction](https://eprint.iacr.org/2020/1525)

## Assumptions and limits

- The tree hashes require pseudorandom secret derivation and second-preimage resistance across addressed targets. The raw 160-bit preimage exponent alone does not bound the complete construction.
- The HMAC-derived randomizer is assumed unpredictable to a chosen-message adversary. Regular signing accepts one in 512 positions on average. Custody accepts its first position. Ordinary FORS grinding is zero in both modes.
- Every valid one-time signature requires a zero leading digit-hash bit and digit sum 232 across the remaining 53 digits. Raising one digit requires lowering another, which requires a chain preimage. The digit hash shares an address type with a chain step, with distinct input lengths and prefixes. [SPHINCS+C](https://csrc.nist.gov/csrc/media/Events/2022/fourth-pqc-standardization-conference/documents/papers/sphincs-plus-c-pqc2022.pdf)
- The fixed-sum argument needs the digit hash to resist a targeted match on all 160 bits, the leading bit included. Given one revealed digit set, a forger who finds another node and counter whose digit hash has a zero leading bit and exactly those digits needs no chain preimage.
- Each one-time key releases exactly one digit set. Every one-time key always signs the same node, so this holds while every signer uses the smallest qualifying counter and computes that node correctly ([specification, section 5](spec.md#5-signing)). A signer that searches counters in another order or skips a counter breaks it, and every signature it produces still verifies. Both secret inputs enter both secret seeds, so reusing one input with a different partner makes a new key rather than breaking this. With two digit sets an attacker knows each chain at the lower digit and forges a one-time signature for that key in about 2^62 hash trials (median). With three, about 2^41. Verifiers do not check counter minimality.
- Quantum, multi-key and whole-scheme bounds remain open. The [existing Lean proof PR](https://github.com/valargroup/pq-transparent-hash-scheme/pull/5) concerns an earlier profile. The leading-bit rule, fixed sum and pruning at all three layers require analysis for this construction.

## Signing devices

These points concern a device that holds a real key. They do not affect verifiers.

- **Fault injection.** Signing is deterministic and the firmware streams the signature as it computes it. In this family of schemes, one corrupted tree computation makes a one-time key sign two different values, and the faulty signature still verifies. A few such signatures let an attacker forge (Castelnovi, Martinelli and Prest, Grafting Trees, [ePrint 2018/102](https://eprint.iacr.org/2018/102); Genêt, Kannwischer, Pelletier and McLauchlan, [ePrint 2018/674](https://eprint.iacr.org/2018/674)). The known defence is to compute each tree twice and compare, which roughly doubles signing time (Genêt, On Protecting SPHINCS+ Against Fault Attacks, [ePrint 2023/042](https://eprint.iacr.org/2023/042)). A fault that only disturbs the one-time counter search, for example by skipping the smallest qualifying counter, gives a valid signature that releases a second digit set. Verifying the signature before releasing it does not detect this. Only computing it twice and comparing does. The research firmware does neither.
- **Power analysis.** The secret seed is hashed with a known, changing address tens of thousands of times per signature, the setting of published attacks on this family (Kannwischer, Genêt, Butin, Krämer and Buchmann, Differential Power Analysis of XMSS and SPHINCS, COSADE 2018). The research firmware uses plain assembly hashes and does not wipe key material.
- **The research firmware uses public test seeds.** Anyone can sign with its keys. It asks for no confirmation on the device.

## Related work

- [NIST SP 800-230, initial public draft](https://csrc.nist.gov/pubs/sp/800/230/ipd) (April 2026) adds six SLH-DSA parameter sets limited to 2^24 signatures per key, with smaller signatures and faster verification than the FIPS 205 sets.
- Kudinov and Nick, Hash-based Signature Schemes for Bitcoin, [ePrint 2025/2203](https://eprint.iacr.org/2025/2203), study SPHINCS+ variants with limited signature counts for Bitcoin and report signatures of roughly 3.4 to 4.0 KB at 128-bit hashes.

ZPQ-SHA2-160 signatures are larger than both because nodes are 160 bits wide and because its base-8 chains were chosen to keep signing fast on a hardware wallet.
