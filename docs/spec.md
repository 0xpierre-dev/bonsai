# ZPQ-SHA2-160 specification

ZPQ-SHA2-160 is an experimental hash-based signature scheme proposed for Zcash transparent outputs. It follows the structure of SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) with different parameters and one change to the construction. [Section 8](#8-departures-from-fips-205) lists every difference. The [security notes](security.md) say what is claimed and what is not proven.

A public key is 40 bytes. A signature is 8,360 bytes. A signing key is three 20-byte seeds.

## 1. Structure

A signature has two parts.

- A **FORS** signature over the message digest. FORS is a few-time signature: sixteen Merkle trees of 512 secrets each, and the digest picks one secret per tree to reveal.
- A **hypertree** proof that the FORS key belongs to the public key. The hypertree has four layers of Merkle trees. Every leaf is a one-time key (WOTS+). The bottom layer signs the FORS public key, each layer above signs the root of the tree below, and the root of the single top tree is in the public key.

The message digest also picks which of the 2^29 FORS keys signs, so a signer keeps no state.

## 2. Parameters

| Parameter | Value |
| --- | --- |
| Node, secret and seed size, n | 20 bytes |
| FORS trees, k | 16 |
| FORS tree height, a | 9 |
| Grinding bits, g | 8 |
| Hypertree layers, d | 4 |
| Layer heights, top first | 9, 6, 7, 7 (total h = 29) |
| One-time signature digit | 3 bits (chains of 7 steps) |
| One-time signature chains | 57: 54 for the signed node, 3 for the checksum |
| Message label | ASCII `ZPQ-SHA2-160/FORS/v1`, 20 bytes, no terminator |
| Public key | 40 bytes |
| Signature | 20 + 16·200 + 4·1140 + 29·20 = 8,360 bytes |

## 3. Hashes and addresses

`||` concatenates bytes. `first20` keeps the first 20 bytes. `be32(x)` is x as four big-endian bytes. S is the public seed, the first half of the public key.

An address A is 22 bytes: a one-byte layer, an eight-byte big-endian tree number, a one-byte type, then three four-byte big-endian words (a, b, c). Unused words are zero. It is the compressed address of FIPS 205 with the same type numbers.

| Type | Used for | (a, b, c) |
| --- | --- | --- |
| 0 | One-time signature chain step | (leaf, chain, step) |
| 1 | Chain ends to one-time public key | (leaf, 0, 0) |
| 2 | Hypertree parent node | (0, height, index) |
| 3 | FORS leaf or parent node | (hypertree leaf, height, index) |
| 4 | FORS roots to FORS public key | (hypertree leaf, 0, 0) |
| 5 | One-time signature secret | (leaf, chain, 0) |
| 6 | FORS secret | (hypertree leaf, 0, index) |

FORS node indices count across all sixteen trees: the node at height j and position i of tree t has index t·2^(9−j) + i.

- **F**(A, X) = first20(SHA-256(S || 44 zero bytes || A || X)), for a 20-byte X.
- **T**(A, X) = first20(SHA-512(S || 108 zero bytes || A || X)), for X of any whole number of nodes. A Merkle parent is T over its left child followed by its right child. A node with an even index is a left child.
- **Message digest.** I = SHA-512(R || public key || label || M), then D = SHA-512(R || S || I || four zero bytes). Read the bits of D most significant first within each byte. Bits [0, 144) are sixteen nine-bit FORS leaf indices. Bits [144, 152) are the grinding bits. Bits [152, 181) are the 29-bit hypertree index J. Later bits are unused.
- **Position.** At layer ℓ with height h, a 29-bit or shorter index J names tree J >> h and leaf J mod 2^h. Layer 0 is the bottom layer.

## 4. Key generation

The signing key is three 20-byte seeds: SK.seed generates every secret, SK.prf generates randomizers, and S is public.

1. A one-time signature secret is F(A, SK.seed) with A of type 5 for that layer, tree, leaf and chain.
2. A one-time public key is computed from its 57 secrets. Advance each secret through seven chain steps, where step s (0 to 6) applies F with type 0 and words (leaf, chain, s). Hash the 57 chain ends in order with T at type 1. The result is a leaf of the hypertree.
3. Build the top tree (layer 3, tree 0) from its 512 leaves with T at type 2. Its root is PK.root.
4. The public key is S || PK.root.

## 5. Signing

To sign a message M of any length:

1. **Randomizer.** For c = 0, 1, 2, … compute R = first20(HMAC-SHA-512 keyed by SK.prf over S || label || M || be32(c)). Compute the message digest for R and stop at the first c whose grinding bits are all zero. About one candidate in 256 is accepted.
2. **FORS.** Let the FORS key be at layer 0, tree J >> 7, hypertree leaf J mod 128. For tree t = 0 … 15 with leaf index i_t from the digest, the secret at index x = 512·t + i is F(A, SK.seed) with type 6, and its leaf is F over that secret with type 3 and height 0. Output the chosen secret, then the nine siblings on the path from that leaf to the tree's root, lowest first. Hash the sixteen roots in order with T at type 4. This FORS public key is the first node to be signed, V.
3. **Hypertree.** For layer ℓ = 0, 1, 2, 3 with height h: take the tree and leaf of J at this layer. Compute the 57 digits of V (below). For each chain, output its secret advanced by as many steps as its digit. Then output the h siblings on the path from this leaf to the tree's root, lowest first. Set V to that root and J to the tree number.

The signature is R, the sixteen FORS proofs, then for each layer its one-time signature and its path.

**Digits of a node.** Append two zero bits to the 160 bits of V and split the 162 bits into 54 three-bit digits, most significant first. The checksum is the sum over those digits of (7 − digit), at most 378. Its three base-8 digits, most significant first, are digits 54 to 56. This is the checksum of FIPS 205 Algorithm 7 for three-bit digits.

Signing is deterministic. A verifier cannot tell which counter was used and accepts any R that meets the grinding rule.

## 6. Verification

Given a public key, a message M and a signature:

1. Reject unless the public key is exactly 40 bytes and the signature exactly 8,360 bytes.
2. Read R and compute the message digest. Reject unless the eight grinding bits are zero.
3. For each FORS tree t, hash the supplied secret with F at type 3, height 0, index 512·t + i_t. Fold in the nine siblings with T at type 3 and heights 1 to 9: at each height, the current index's low bit orders the computed node and the sibling, then the index shifts right one bit to give the parent's index. Hash the sixteen roots with T at type 4 to get V.
4. For each layer from the bottom, compute the digits of V. Advance each supplied chain value from its digit to step 7 with F at type 0. Hash the 57 chain ends with T at type 1. Fold in the h siblings with T at type 2 in the same way as step 3, starting from the leaf index. Set V to the result and J to the tree number.
5. Accept only if V after the fourth layer equals PK.root.

Verification reads every byte of the signature exactly once and takes at most 1,556 calls of F.

## 7. Signature layout

Offsets are zero-based and end-exclusive. There are no headers, length prefixes, optional fields or trailing bytes.

| Bytes | Field |
| --- | --- |
| 0–20 | Randomizer R |
| 20–3220 | Sixteen FORS proofs of 200 bytes: a secret, then nine siblings |
| 3220–4360 | Layer 0 one-time signature: 57 chain values |
| 4360–4500 | Layer 0 path: 7 siblings |
| 4500–5640 | Layer 1 one-time signature |
| 5640–5780 | Layer 1 path: 7 siblings |
| 5780–6920 | Layer 2 one-time signature |
| 6920–7040 | Layer 2 path: 6 siblings |
| 7040–8180 | Layer 3 one-time signature |
| 8180–8360 | Layer 3 path: 9 siblings |

## 8. Departures from FIPS 205

| Topic | FIPS 205 | ZPQ-SHA2-160 |
| --- | --- | --- |
| Node size | 16, 24 or 32 bytes | 20 bytes |
| Hash functions | SHA-256 throughout at 16 bytes; SHA-512 for H, T and the message hash at 24 and 32 bytes | The assignment of the 24- and 32-byte sets, truncated to 20 bytes: SHA-256 for F and secrets, SHA-512 for tree nodes, T and the message hash |
| One-time signature digit | 4 bits | 3 bits, with the signed node padded by two zero bits |
| Hypertree | Layers of equal height | Heights 9, 6, 7, 7 from the top |
| Message digest | All bits select FORS leaves and a hypertree leaf | Eight more bits must be zero, and the signer searches for a randomizer that makes them so |
| Message hash input | R, S, root, message | A fixed label follows the public key, and the fields are packed by bit, not rounded up to bytes |
| Randomizer | HMAC over optional randomness and the message | HMAC over S, the label, the message and a counter; no optional randomness |
| Interface | Context string and pre-hash variants | The caller's exact message bytes; the label is the only separation |

The grinding rule is the one change to the construction. It comes from FORS+C in SPHINCS+C (Hülsing, Kudinov, Ronen and Yogev, [SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost](https://csrc.nist.gov/csrc/media/Events/2022/fourth-pqc-standardization-conference/documents/papers/sphincs-plus-c-pqc2022.pdf), IEEE S&P 2023). FORS+C forces the last tree's index to zero and omits that tree. This scheme opens all sixteen trees and forces eight further digest bits.

Everything else is as in FIPS 205: the one-time signature with its checksum, the Merkle trees, FORS, the address layout and type numbers, and the way each hash is keyed by the public seed padded to one block.

## 9. Test vectors

`vectors/` holds the public key and ten signatures of the firmware's fixture key, with digests in `SHA256SUMS`. `vectors/kat.json` holds labelled cases for other keys and message lengths. Valid cases include the seeds and the values a verifier computes on the way: the FORS leaf indices, the hypertree index, the FORS public key and each layer's root. Invalid cases say why they must be rejected. One of them is a signature in which every hash is consistent and only the grinding bits are wrong, so a verifier that skips that rule accepts it.

All of these files are the output of the reference signer in `src/sign.rs`, and a test fails if they drift from it.
