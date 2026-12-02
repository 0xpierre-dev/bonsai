# Security notes

ZPQ-SHA2-160 has no security proof of its own and has not been reviewed outside Valar Group. The figures below are estimates under the usual assumptions for this family of schemes. Read them as design targets, not as guarantees.

## What is claimed

Two things bound the cost of a forgery: the width of the hashes, and how often one key has signed.

| Attack | Classical work | Quantum estimate |
| --- | --- | --- |
| Invert or find a second preimage of a 160-bit node (chains, tree nodes, one-time keys) | 2^160 | 2^80 |
| Forge through reused FORS secrets, key with at most 2^13 signatures | above 2^160 | above 2^80 |
| Same, key with 2^20 signatures | 2^149 | 2^75 |
| Same, key with 2^24 signatures | 2^139 | 2^70 |
| Same, key with 2^26 signatures (the design budget) | 2^132 | 2^66 |
| Same, key with 2^28 signatures | 2^123 | 2^62 |
| Same, key with 2^30 signatures | 2^111 | 2^55 |

The quantum column halves the exponent, which is what Grover's search gives when nothing limits circuit depth. It is a rough guide, not an analysis.

A key that stays within 2^26 signatures therefore keeps at least 132 bits against a classical attacker. A key that signs a few thousand times is limited only by the 160-bit hashes.

## The signature budget

Each signature reveals one secret in each of sixteen FORS trees of one FORS key. The message digest picks that key among 2^29, so two signatures rarely share one. When they do, an attacker knows more secrets of that key, and a forgery needs a digest whose sixteen indices all land on revealed secrets and whose eight grinding bits are zero.

The FORS rows of the table are the model published with the [parameter study](https://pq-transparent.valargroup.dev/): digests are independent and uniform, each of the 2^29 keys is used a binomial number of times, and the reported figure is a bound that holds for 999 of 1,000 keys (a one-sided Cantelli bound on the per-key average). The plain expectation over keys is higher: 135 bits at 2^26 signatures against the 132 quoted.

Three points follow.

- **Nothing enforces the budget.** Signing is stateless and a key keeps working past 2^26 signatures. Security falls by about four bits per doubling near the budget and faster beyond it.
- **132 bits is close to 128.** Against an attacker making 2^118 hash calls a year, a key at its full budget is forged with probability about 1 in 21,600 a year. A 128-bit scheme under the same attacker is 1 in 1,024, and a key limited by the 160-bit hashes is 1 in 4.4 trillion.
- **Grinding adds eight bits.** The signer pays for it once, about 256 randomizer attempts. A forger pays it on every attempt.

The fixed digit sum of the one-time signatures does not enter these figures. It replaces the checksum and gives the same protection: a forger who raises one digit must lower another, which needs a preimage of a 160-bit chain value.

## Assumptions

- SHA-256 and SHA-512, truncated to 160 bits and keyed by the public seed and an address, behave as the tweakable hash functions the SPHINCS+ analysis needs: a pseudorandom function for secrets, and second-preimage resistance across many targets for chains and trees.
- HMAC-SHA-512 is a pseudorandom function, so randomizers are unpredictable to anyone without SK.prf. Without that, an attacker choosing messages could aim signatures at one FORS key.
- The chains, the Merkle trees and FORS are those of FIPS 205 and inherit its analysis (Bernstein et al., The SPHINCS+ Signature Framework, CCS 2019; Hülsing and Kudinov, Recovering the Tight Security Proof of SPHINCS+, Asiacrypt 2022).
- The fixed digit sum and the grinding rule are analysed as WOTS+C and FORS+C in the SPHINCS+C paper. The hash that produces the digits must behave like a random function of the signed node and the counter: an attacker who could steer it toward chosen digits could reuse revealed chain values.

## What is not established

- No reduction has been written for this parameter set. A 20-byte node with this mix of SHA-256 and SHA-512 is not a FIPS 205 parameter set, and the proofs cited above have not been re-derived for it.
- The digit hash shares address type 0 with the first step of chain 0. The two are kept apart by their prefixes and input lengths, not by the address, which is sound today and easy to break in a later edit.
- Quantum security beyond the Grover estimates above.
- Security when many keys are attacked at once. Every hash includes the public seed, which is the standard defence, but no bound is stated here.
- Whether 2^26 signatures and 132 bits are the right targets for Zcash. They are choices of the parameter study.

## Signing devices

These points concern a device that holds a real key. They do not affect verifiers.

- **Fault injection.** Signing is deterministic and the firmware streams the signature as it computes it. In this family of schemes, one corrupted tree computation makes a one-time key sign two different values, and the faulty signature still verifies. A few such signatures let an attacker forge (Castelnovi, Martinelli and Prest, Grafting Trees, [ePrint 2018/102](https://eprint.iacr.org/2018/102); Genêt, Kannwischer, Pelletier and McLauchlan, [ePrint 2018/674](https://eprint.iacr.org/2018/674)). The known defence is to compute each tree twice and compare, which roughly doubles signing time (Genêt, On Protecting SPHINCS+ Against Fault Attacks, [ePrint 2023/042](https://eprint.iacr.org/2023/042)). The research firmware does not do this.
- **Power analysis.** The secret seed is hashed with a known, changing address tens of thousands of times per signature, the setting of published attacks on this family (Kannwischer, Genêt, Butin, Krämer and Buchmann, Differential Power Analysis of XMSS and SPHINCS, COSADE 2018). The research firmware uses plain assembly hashes and does not wipe key material.
- **The research firmware uses public test seeds.** Anyone can sign with its keys. It asks for no confirmation on the device.

## Related work

- [NIST SP 800-230, initial public draft](https://csrc.nist.gov/pubs/sp/800/230/ipd) (April 2026) adds six SLH-DSA parameter sets limited to 2^24 signatures per key, with smaller signatures and faster verification than the FIPS 205 sets.
- Kudinov and Nick, Hash-based Signature Schemes for Bitcoin, [ePrint 2025/2203](https://eprint.iacr.org/2025/2203), study SPHINCS+ variants with limited signature counts for Bitcoin and report signatures of roughly 3.4 to 4.0 KB at 128-bit hashes.

ZPQ-SHA2-160 signatures are larger than both because nodes are 160 bits wide and because its base-8 chains were chosen to keep signing fast on a hardware wallet.
