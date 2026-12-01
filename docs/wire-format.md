# A-g8 wire format

A public key is exactly 40 bytes, the 20-byte public seed S followed by the 20-byte root. A message M is the caller's exact byte string, of any length. A signature is exactly 8,136 bytes. All offsets below are zero-based and end-exclusive. There are no headers, length prefixes, optional fields, or trailing bytes.

| Range | Field |
| --- | --- |
| 0–20 | Randomizer R |
| 20–3220 | Sixteen FORS proofs in increasing tree order, 200 bytes each |
| 3220–4444 | XMSS layer 0, height 7 |
| 4444–5668 | XMSS layer 1, height 7 |
| 5668–6872 | XMSS layer 2, height 6 |
| 6872–8136 | XMSS layer 3, height 9 |

Each FORS proof contains one 20-byte secret followed by nine 20-byte sibling nodes, starting at the leaf. Each XMSS layer contains a four-byte unsigned big-endian WOTS+C counter, 54 consecutive 20-byte chain elements, and one 20-byte sibling at each height, starting at the leaf. The top-first height description is [9, 6, 7, 7]. A-g8 retains every leaf.

The public verifier assumes the caller supplies the intended public key and the exact message to authenticate. The caller defines transaction serialization and replay protection. The research signer uses public fixtures that anyone can reproduce. It authenticates host-supplied paths against its root or its session key. The fixtures demonstrate interoperability and do not establish a forgery bound.

## Hashes and addresses

In the formulas, || concatenates raw bytes and first20 takes the first 20 bytes. ASCII domain strings exclude a terminator. A compressed address A has 22 bytes: a one-byte layer, an eight-byte big-endian tree number, a one-byte type, then three four-byte big-endian unsigned words (a, b, c). Unused fields are zero.

| Type | Purpose | (a, b, c) |
| --- | --- | --- |
| 0 | WOTS chain, also WOTS digit hashing | (leaf, chain, step), with chain and step zero for digit hashing |
| 1 | WOTS endpoints to leaf | (leaf, 0, 0) |
| 2 | XMSS parent | (0, parent height, parent index) |
| 3 | FORS leaf or parent | (XMSS leaf, height, absolute node index) |
| 4 | FORS roots to message | (XMSS leaf, 0, 0) |
| 5 | WOTS secret generation | (leaf, chain, 0) |
| 6 | FORS secret generation | (XMSS leaf, 0, absolute leaf index) |

F(A, X) = first20(SHA-256(S || 44 zero bytes || A || X)). T(A, X) = first20(SHA-512(S || 108 zero bytes || A || X)). A Merkle parent is T over its left child followed by its right child. At each height, use the current index's low bit to order the computed node and its supplied sibling, then shift the index right one bit for the parent address. A node with an even index is the left child.

## Recovering the root

1. Compute I = SHA-512(R || public key || ASCII `M-Balanced/FORS+C/v1` || M), then D = SHA-512(R || S || I || four zero bytes). Read bits most significant first within each byte. Bits [0,144) give sixteen consecutive nine-bit FORS leaf indices. Reject unless bits [144,152) are all zero. Bits [152,181) are a 29-bit unsigned hypertree index J. Ignore later bits.
2. FORS uses layer 0, tree J >> 7 and XMSS leaf J mod 128. For FORS tree t, let i = 512t + its nine-bit index. Hash its supplied secret with F at type 3, height zero and index i. Fold in its nine siblings with T at type 3, heights 1 through 9. Hash all sixteen recovered roots in order with T at type 4. This is the first WOTS message V.
3. Process the XMSS layers from bottom to top. For height h, leaf = J mod 2^h and tree = J >> h. Compute first20(SHA-256(ASCII `M-Balanced/WOTS+C/v1` || S || A || V || counter)), where A has this layer, tree, type 0 and words (leaf, 0, 0). Append **two zero bits on the right** and split the 162 bits into 54 unsigned three-bit digits, most significant first. Reject unless their sum is 229.
4. For chain c with digit d, start at its supplied element and apply F at type 0 with (leaf, c, step) for step d through 6 inclusive. A digit of 7 already identifies the endpoint. Hash the 54 ordered endpoints together with T at type 1. Fold its h siblings using T at type 2. Use the recovered root as V for the next layer and replace J with tree.
5. Accept only if all bytes have been consumed and the root recovered at the fourth layer equals the public-key root.

The research signer searches unsigned 32-bit counters from zero, in big-endian order. Its candidate R is first20(HMAC-SHA-512 keyed by the fixture PRF seed over S || ASCII `M-Balanced/FORS+C/v1` || M || counter). Only R appears in the signature. Separately, it selects the first WOTS counter meeting the digit sum for each layer and serializes that counter. Verification checks the encoded conditions and root. It does not replay the counter searches.
