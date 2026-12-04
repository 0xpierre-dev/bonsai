//! ZPQ-SHA2-160 streaming signature generation for the public Ledger fixture.
use crate::address::{Address, ForsTree, WotsHash};
use core::ops::Range;
use hmac::{Hmac, Mac};
use hybrid_array::Array;
use lean::{FWords, Prefix256, TWords};
use sha2::{Digest, Sha256, Sha512};
use typenum::{U18, U20, U53};
#[cfg(feature = "bench")]
pub mod bench;
mod lean;
mod lower_cache;
pub const N: usize = 20;
type Node = Array<u8, U20>;
const HEIGHTS: [u8; 3] = [8, 8, 16];
/// Height of each layer's live subtree, bottom layer first.
const LIVE_HEIGHTS: [u8; 3] = [7, 7, 9];
const TOTAL_HEIGHT: u32 = 32;
const LIVE_HEIGHT: usize = LIVE_HEIGHTS[HEIGHTS.len() - 1] as usize;
/// Live height of both lower trees. Each has one derived right sibling, at this height.
const LOWER_LIVE_HEIGHT: u32 = LIVE_HEIGHTS[0] as u32;
const FORS_TREES: usize = 18;
const FORS_HEIGHT: u32 = 10;
/// The device does not grind: every randomizer it accepts needs no zero digest bits.
const GRIND_BITS: u32 = 0;
const TOP_HEIGHT: usize = HEIGHTS[HEIGHTS.len() - 1] as usize;
const TOP_LEAVES: u32 = 1 << LIVE_HEIGHT;
const TOP_PATH_BYTES: usize = TOP_HEIGHT * N;
/// 53 base-8 digits and no checksum chains: the digits must add up to a fixed sum.
const WOTS_CHAINS: usize = 53;
const WOTS_DIGIT_BITS: u32 = 3;
/// Leading digit-hash bits that must be zero. [`wots_digits`] skips exactly these.
const WOTS_LEADING_ZERO_BITS: u32 = 1;
const WOTS_STEPS: u32 = 7;
const WOTS_DIGIT_SUM: u32 = 232;
const WOTS_COUNTER_BYTES: usize = 4;
const WOTS_BYTES: usize = WOTS_COUNTER_BYTES + WOTS_CHAINS * N;
/// Bytes of every message the fixture signs.
const MESSAGE_BYTES: usize = 36;
pub const MAX_PIECE_BYTES: usize = WOTS_BYTES;
const MESSAGE_LABEL: &[u8] = b"ZPQ-SHA2-160/FORS/v1";
const DIGEST_LABEL: &[u8] = b"ZPQ-SHA2-160/DGST/v1";
const WOTS_LABEL: &[u8] = b"ZPQ-SHA2-160/WOTS/v1";
const PRUNED_NODE_LABEL: &[u8] = b"ZPQ-SHA2-160/pruned-node/v1";
/// Label of the secret seed derivation. Its version changes with any change to the
/// construction that [`PARAMETER_BLOCK`] does not describe.
const KEY_LABEL: &[u8] = b"ZPQ-SHA2-160/key/v1";

/// Position bits a randomizer must leave zero: in each layer, the bits that would select a
/// leaf outside the live subtree.
const PRUNED_POSITION_BITS: u32 = {
    let mut mask = 0u32;
    let (mut layer, mut shift) = (0, 0);
    while layer < HEIGHTS.len() {
        let mut bit = LIVE_HEIGHTS[layer] as u32;
        while bit < HEIGHTS[layer] as u32 {
            mask |= 1 << (shift + bit);
            bit += 1;
        }
        shift += HEIGHTS[layer] as u32;
        layer += 1;
    }
    mask
};

const _: () = {
    // The digit reader, the randomizer search and the lower-tree code are written for these.
    assert!(GRIND_BITS == 0);
    assert!(WOTS_LEADING_ZERO_BITS == 1 && WOTS_DIGIT_BITS == 3);
    assert!(WOTS_STEPS == (1 << WOTS_DIGIT_BITS) - 1);
    assert!(WOTS_CHAINS as u32 == (8 * N as u32 - WOTS_LEADING_ZERO_BITS) / WOTS_DIGIT_BITS);
    assert!(HEIGHTS[0] == HEIGHTS[1] && LIVE_HEIGHTS[0] == LIVE_HEIGHTS[1]);
    assert!(LIVE_HEIGHTS[0] + 1 == HEIGHTS[0]);
    assert!(PRUNED_POSITION_BITS == 0xFE00_8080);
};

/// The labels in [`PARAMETER_BLOCK`], in order.
const PARAMETER_LABELS: [&[u8]; 4] = [MESSAGE_LABEL, DIGEST_LABEL, WOTS_LABEL, PRUNED_NODE_LABEL];
const PARAMETER_BLOCK_BYTES: usize = {
    let mut bytes = 4 * (5 + 2 * HEIGHTS.len() + 5);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        bytes += 4 + PARAMETER_LABELS[label].len();
        label += 1;
    }
    bytes
};

/// Every parameter and label that decides what a one-time key signs, encoded as in the
/// specification and the reference signer (`src/params.rs`). Seed derivation hashes it. This
/// is the only place the device builds it, and it must equal [`PUBLISHED_PARAMETER_BLOCK`].
const PARAMETER_BLOCK: [u8; PARAMETER_BLOCK_BYTES] = {
    let mut block = BlockWriter {
        bytes: [0; PARAMETER_BLOCK_BYTES],
        len: 0,
    };
    block.integer(N as u32);
    block.integer(FORS_TREES as u32);
    block.integer(FORS_HEIGHT);
    block.integer(GRIND_BITS);
    block.integer(HEIGHTS.len() as u32);
    let mut layer = 0;
    while layer < HEIGHTS.len() {
        block.integer(HEIGHTS[layer] as u32);
        block.integer(LIVE_HEIGHTS[layer] as u32);
        layer += 1;
    }
    block.integer(WOTS_DIGIT_BITS);
    block.integer(WOTS_CHAINS as u32);
    block.integer(WOTS_DIGIT_SUM);
    block.integer(WOTS_LEADING_ZERO_BITS);
    block.integer(WOTS_COUNTER_BYTES as u32);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        block.label(PARAMETER_LABELS[label]);
        label += 1;
    }
    assert!(block.len == PARAMETER_BLOCK_BYTES);
    let mut at = 0;
    while at < PARAMETER_BLOCK_BYTES {
        assert!(block.bytes[at] == PUBLISHED_PARAMETER_BLOCK[at]);
        at += 1;
    }
    block.bytes
};

/// The same bytes as `PUBLISHED_PARAMETER_BLOCK` in the reference signer. If this fails to
/// compile, the device would derive different keys from the reference vectors.
const PUBLISHED_PARAMETER_BLOCK: &[u8; PARAMETER_BLOCK_BYTES] = b"\
    \x00\x00\x00\x14\
    \x00\x00\x00\x12\
    \x00\x00\x00\x0a\
    \x00\x00\x00\x00\
    \x00\x00\x00\x03\
    \x00\x00\x00\x08\
    \x00\x00\x00\x07\
    \x00\x00\x00\x08\
    \x00\x00\x00\x07\
    \x00\x00\x00\x10\
    \x00\x00\x00\x09\
    \x00\x00\x00\x03\
    \x00\x00\x00\x35\
    \x00\x00\x00\xe8\
    \x00\x00\x00\x01\
    \x00\x00\x00\x04\
    \x00\x00\x00\x14ZPQ-SHA2-160/FORS/v1\
    \x00\x00\x00\x14ZPQ-SHA2-160/DGST/v1\
    \x00\x00\x00\x14ZPQ-SHA2-160/WOTS/v1\
    \x00\x00\x00\x1bZPQ-SHA2-160/pruned-node/v1";

struct BlockWriter {
    bytes: [u8; PARAMETER_BLOCK_BYTES],
    len: usize,
}

impl BlockWriter {
    const fn integer(&mut self, value: u32) {
        let bytes = value.to_be_bytes();
        let mut i = 0;
        while i < bytes.len() {
            self.bytes[self.len] = bytes[i];
            self.len += 1;
            i += 1;
        }
    }

    const fn label(&mut self, label: &[u8]) {
        self.integer(label.len() as u32);
        let mut i = 0;
        while i < label.len() {
            self.bytes[self.len] = label[i];
            self.len += 1;
            i += 1;
        }
    }
}

/// The digit of every chain, read from the first 160 bits of a digit hash.
fn wots_digits(digest: &[u8]) -> [u32; WOTS_CHAINS] {
    let mut bytes = digest[1..N].iter();
    let mut buffer = u32::from(digest[0] & 0x7f);
    let mut held = 7;
    core::array::from_fn(|_| {
        if held < 3 {
            buffer = (buffer << 8) | u32::from(*bytes.next().unwrap());
            held += 8;
        }
        held -= 3;
        (buffer >> held) & WOTS_STEPS
    })
}

/// The tree hashes of one key. F is SHA-256 and H and T are SHA-512, each over the public seed
/// padded to a block, then an address and nodes. The seed block is compressed once, here, and
/// the rest runs on word blocks through [`lean`].
struct TreeHash {
    /// The SHA-256 state after the seed block.
    short: [u32; 8],
    /// The SHA-512 state after the seed block.
    long: [u64; 8],
}

impl TreeHash {
    fn new(seed: &[u8; N]) -> Self {
        let mut padded = [0; 128];
        padded[..N].copy_from_slice(seed);
        let (mut short, mut long) = (lean::SHA256_IV, lean::SHA512_IV);
        lean::compress256(
            &mut short,
            &lean::be32(padded[..64].try_into().unwrap()),
            &mut [0; 64],
        );
        lean::compress512(&mut long, &lean::be64(&padded), &mut [0; 80]);
        Self { short, long }
    }

    /// F over a block of words, with `w` as schedule scratch.
    fn f(&self, block: &FWords, w: &mut [u32; 64]) -> [u32; 5] {
        let mut state = self.short;
        lean::compress256(&mut state, &block.0, w);
        lean::f_output(&state)
    }

    /// F at each step of `steps` along chain `chain`, from `value`, with `w` as schedule
    /// scratch. Each step writes its number and the previous output into `block`, a chain
    /// address. Chain and step numbers stay below 2^16, so the block's first five words hold
    /// only address bytes and one [`Prefix256`] serves every step.
    fn chain(
        &self,
        block: &mut FWords,
        chain: u32,
        mut value: [u32; 5],
        steps: Range<u32>,
        w: &mut [u32; 64],
    ) -> [u32; 5] {
        block.set(chain, steps.start, &value);
        let prefix = Prefix256::new(&self.short, &block.0);
        for step in steps {
            block.set(chain, step, &value);
            value = lean::f_output(&prefix.compress(&block.0, w));
        }
        value
    }

    /// H over a two-node block of words, with `w` as schedule scratch.
    fn h(&self, block: &TWords, w: &mut [u64; 80]) -> [u32; 5] {
        let mut state = self.long;
        lean::compress512(&mut state, &block.0, w);
        lean::t_output(&state)
    }

    /// T: the hash of `nodes` at `address`, streamed through 128-byte blocks.
    fn t(&self, address: &impl Address, nodes: &[Node]) -> Node {
        let (mut state, mut w) = (self.long, [0; 80]);
        let mut block = [0; 128];
        block[..22].copy_from_slice(&address.compressed());
        let mut len = 22;
        for node in nodes {
            let mut rest = &node[..];
            while !rest.is_empty() {
                let take = rest.len().min(128 - len);
                block[len..len + take].copy_from_slice(&rest[..take]);
                (len, rest) = (len + take, &rest[take..]);
                if len == 128 {
                    lean::compress512(&mut state, &lean::be64(&block), &mut w);
                    len = 0;
                }
            }
        }
        // The pad byte, then the bit length of the seed block and the input, in the last block.
        block[len..].fill(0);
        block[len] = 0x80;
        if len + 17 > 128 {
            lean::compress512(&mut state, &lean::be64(&block), &mut w);
            block = [0; 128];
        }
        let bits = (128 + 22 + nodes.len() * N) * 8;
        block[112..].copy_from_slice(&(bits as u128).to_be_bytes());
        lean::compress512(&mut state, &lean::be64(&block), &mut w);
        Array(lean::words_node(&lean::t_output(&state)))
    }
}

/// The randomizer digest's first stage for an `M`-byte message: label, randomizer, public
/// seed, root, message. It fits in one block, but its length spills into a second.
struct FirstStage<const M: usize>;

impl<const M: usize> FirstStage<M> {
    const BYTES: usize = MESSAGE_LABEL.len() + 3 * N + M;
    /// The fixed schedule of the block holding only the stage's length.
    const LENGTH_ROUNDS: [u64; 80] = {
        assert!(Self::BYTES < 128 && Self::BYTES + 17 > 128);
        lean::padding_rounds(false, Self::BYTES as u16)
    };
}

/// The fixed schedule of the digest's second-stage padding block. The stage is exactly one
/// block: label, randomizer, public seed, first stage, four zeros.
static SECOND_STAGE_PADDING: [u64; 80] = {
    assert!(DIGEST_LABEL.len() + 2 * N + 64 + 4 == 128);
    lean::padding_rounds(true, 128)
};

/// Tries randomizer counters from zero until the message digest puts the signature in the live
/// subtrees, as the reference signer does. Returns the randomizer, the first 31 digest bytes and
/// how many counters were tried. The HMAC key blocks are hashed once, and each try compresses
/// one block for each HMAC half and two for each digest stage, the second from a fixed schedule.
fn find_randomizer<const M: usize>(
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    root: &[u8; N],
    message: &[u8; M],
) -> Option<([u8; N], [u8; 31], u32)> {
    let mut w = [0; 80];
    let mut key_state = |pad: u8| {
        let mut block = [pad; 128];
        for (byte, key) in block.iter_mut().zip(sk_prf) {
            *byte ^= key;
        }
        let mut state = lean::SHA512_IV;
        lean::compress512(&mut state, &lean::be64(&block), &mut w);
        state
    };
    let (inner, outer) = (key_state(0x36), key_state(0x5c));
    // The HMAC message after the key block: public seed, label, message, counter.
    let counter_at = N + MESSAGE_LABEL.len() + M;
    const { assert!(N + MESSAGE_LABEL.len() + M + 4 + 17 <= 128) };
    let mut candidate = [0; 128];
    candidate[..N].copy_from_slice(pk_seed);
    candidate[N..N + MESSAGE_LABEL.len()].copy_from_slice(MESSAGE_LABEL);
    candidate[N + MESSAGE_LABEL.len()..counter_at].copy_from_slice(message);
    candidate[counter_at + 4] = 0x80;
    candidate[112..].copy_from_slice(&(((128 + counter_at + 4) * 8) as u128).to_be_bytes());
    let mut tag = [0; 128];
    tag[64] = 0x80;
    tag[112..].copy_from_slice(&(((128 + 64) * 8) as u128).to_be_bytes());
    let label = MESSAGE_LABEL.len();
    let mut first = [0; 128];
    first[..label].copy_from_slice(MESSAGE_LABEL);
    first[label + N..label + 2 * N].copy_from_slice(pk_seed);
    first[label + 2 * N..label + 3 * N].copy_from_slice(root);
    first[label + 3 * N..FirstStage::<M>::BYTES].copy_from_slice(message);
    first[FirstStage::<M>::BYTES] = 0x80;
    let mut second = [0; 128];
    second[..label].copy_from_slice(DIGEST_LABEL);
    second[label + N..label + 2 * N].copy_from_slice(pk_seed);
    let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
    for counter in 0..=u32::MAX {
        candidate[counter_at..counter_at + 4].copy_from_slice(&counter.to_be_bytes());
        let mut state = inner;
        lean::compress512(&mut state, &lean::be64(&candidate), &mut w);
        for (bytes, word) in tag.chunks_exact_mut(8).zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        let mut state = outer;
        lean::compress512(&mut state, &lean::be64(&tag), &mut w);
        let randomizer = lean::words_node(&lean::t_output(&state));
        first[label..label + N].copy_from_slice(&randomizer);
        second[label..label + N].copy_from_slice(&randomizer);
        let mut state = lean::SHA512_IV;
        lean::compress512(&mut state, &lean::be64(&first), &mut w);
        lean::finish512(&mut state, &FirstStage::<M>::LENGTH_ROUNDS);
        let stage = &mut second[label + 2 * N..label + 2 * N + 64];
        for (bytes, word) in stage.chunks_exact_mut(8).zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        let mut state = lean::SHA512_IV;
        lean::compress512(&mut state, &lean::be64(&second), &mut w);
        lean::finish512(&mut state, &SECOND_STAGE_PADDING);
        let mut digest = [0; 31];
        for (bytes, word) in digest.chunks_mut(8).zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes()[..bytes.len()]);
        }
        if bits(&digest, fors_bits, TOTAL_HEIGHT as usize) & PRUNED_POSITION_BITS == 0 {
            return Some((randomizer, digest, counter + 1));
        }
    }
    None
}

/// Experimental signer state bound to a seed and its computed public root. Only
/// [`KeySetup::finish`] makes one, so a key always has its root.
pub struct Key {
    sk_seed: Node,
    sk_prf: Node,
    pk_seed: Node,
    root: Node,
    hash: TreeHash,
}

/// A signature in progress that must receive the selected top authentication path.
pub struct Stream {
    randomizer: Node,
    digest: [u8; 31],
    address: u32,
    roots: Array<Node, U18>,
    message: Node,
    top_path: [u8; TOP_PATH_BYTES],
    top_path_received: usize,
    path_accepted: bool,
    piece: usize,
}

/// A key whose top tree is still being computed.
///
/// The device does not keep the top tree, and the host needs its public leaves to supply the
/// sibling path of whichever leaf a signature selects. So the leaves leave the device as they
/// are made, and only the nodes needed to reach the root stay behind.
pub struct KeySetup {
    key: Key,
    /// By height, the root of a finished subtree that still waits for its right sibling.
    waiting: [Node; LIVE_HEIGHT],
    next_leaf: u32,
}

/// SK.seed and SK.prf of a regular key. The HMAC key is both secret inputs, first then second,
/// so changing either changes both secrets. The message is the key label, regular mode (0),
/// the secret role (0 for tree secrets, 1 for randomizers), then the SHA-512 hash of the
/// parameter block.
fn regular_seeds(first: &[u8; N], second: &[u8; N]) -> (Node, Node) {
    let mut key = [0; 2 * N];
    key[..N].copy_from_slice(first);
    key[N..].copy_from_slice(second);
    let parameters = Sha512::digest(PARAMETER_BLOCK);
    let derive = |role: u8| {
        let mut h = Hmac::<Sha512>::new_from_slice(&key).unwrap();
        h.update(KEY_LABEL);
        h.update(&[0, role]);
        h.update(&parameters);
        Array(h.finalize().into_bytes()[..N].try_into().unwrap())
    };
    let seeds = (derive(0), derive(1));
    // Best effort: the firmware does not otherwise wipe key material.
    key.fill(0);
    core::hint::black_box(&key);
    seeds
}

impl KeySetup {
    pub fn new(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        let (sk_seed, sk_prf) = regular_seeds(&sk_seed, &sk_prf);
        Self {
            key: Key {
                sk_seed,
                sk_prf,
                pk_seed: Array(pk_seed),
                root: Node::default(),
                hash: TreeHash::new(&pk_seed),
            },
            waiting: Default::default(),
            next_leaf: 0,
        }
    }

    /// Computes the next top-tree leaves in order, as many as fit in `out`, and returns the
    /// number of bytes written. Zero means every leaf has been produced.
    pub fn next_leaves(&mut self, out: &mut [u8]) -> usize {
        let address = tree_address(self.key.top_layer(), 0);
        let mut written = 0;
        for slot in out.chunks_exact_mut(N) {
            if self.next_leaf == TOP_LEAVES {
                break;
            }
            let mut leaf_address = address.clone();
            leaf_address.key_pair_adrs.set(self.next_leaf);
            let mut node = self.key.wots_public_key(&leaf_address);
            slot.copy_from_slice(&node);
            written += N;

            // A leaf with an odd index completes a subtree: join it with the subtree waiting
            // on its left, and repeat one level up for as long as the result is a right child.
            let mut index = self.next_leaf;
            let mut height = 0;
            while index & 1 == 1 {
                index >>= 1;
                node = self.key.parent(
                    &address,
                    height as u32 + 1,
                    index,
                    &self.waiting[height],
                    &node,
                );
                height += 1;
            }
            if height == LIVE_HEIGHT {
                for h in LIVE_HEIGHT..TOP_HEIGHT {
                    node = self.key.parent(
                        &address,
                        h as u32 + 1,
                        0,
                        &node,
                        &self.key.surrogate(&address, h),
                    );
                }
                self.key.root = node;
            } else {
                self.waiting[height] = node;
            }
            self.next_leaf += 1;
        }
        written
    }

    pub fn is_complete(&self) -> bool {
        self.next_leaf == TOP_LEAVES
    }

    /// The key, once every leaf has been produced.
    pub fn finish(self) -> Option<Key> {
        self.is_complete().then_some(self.key)
    }
}

impl Key {
    fn surrogate(&self, tree: &WotsHash, height: usize) -> Node {
        let mut address = tree.tree_adrs();
        address.tree_height.set(height as u32);
        address.tree_index.set(1);
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.sk_prf).unwrap();
        mac.update(&self.pk_seed);
        mac.update(PRUNED_NODE_LABEL);
        mac.update(&address.compressed());
        Array(mac.finalize().into_bytes()[..N].try_into().unwrap())
    }

    pub fn upper_siblings(&self) -> [u8; (TOP_HEIGHT - LIVE_HEIGHT) * N] {
        let mut out = [0; (TOP_HEIGHT - LIVE_HEIGHT) * N];
        for (i, slot) in out.chunks_exact_mut(N).enumerate() {
            slot.copy_from_slice(
                &self.surrogate(&tree_address(self.top_layer(), 0), LIVE_HEIGHT + i),
            );
        }
        out
    }

    /// Encodes the public seed followed by the top tree root.
    pub fn public_key(&self) -> [u8; 2 * N] {
        let mut output = [0; 2 * N];
        output[..N].copy_from_slice(self.pk_seed.as_slice());
        output[N..].copy_from_slice(&self.root);
        output
    }

    /// Searches randomizers from counter zero for a position in the live subtree.
    pub fn start(&self, message: &[u8; MESSAGE_BYTES]) -> Option<Stream> {
        let (randomizer, digest, _) =
            find_randomizer(&self.sk_prf.0, &self.pk_seed.0, &self.root.0, message)?;
        let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
        Some(Stream {
            randomizer: Array(randomizer),
            address: bits(&digest, fors_bits, TOTAL_HEIGHT as usize),
            digest,
            roots: Array::default(),
            message: Node::default(),
            top_path: [0; TOP_PATH_BYTES],
            top_path_received: 0,
            path_accepted: false,
            piece: 0,
        })
    }

    fn top_height(&self) -> u32 {
        u32::from(HEIGHTS[self.top_layer() as usize])
    }

    fn top_layer(&self) -> u32 {
        (HEIGHTS.len() - 1) as u32
    }

    /// The public leaf of the one-time key at `address`: its 53 chain ends hashed together.
    /// All secrets come first, each in its chain end's slot, so the plain and the prefix
    /// SHA-256 code take turns in the instruction cache once per key, not once per chain.
    fn wots_public_key(&self, address: &WotsHash) -> Node {
        let sk_seed = lean::node_words(&self.sk_seed.0);
        let mut secrets = FWords::new(&address.prf_adrs().compressed().0);
        let mut steps = FWords::new(&address.compressed().0);
        let mut w = [0; 64];
        let mut ends = Array::<Node, U53>::default();
        for (chain, end) in (0..).zip(ends.iter_mut()) {
            secrets.set(chain, 0, &sk_seed);
            *end = Array(lean::words_node(&self.hash.f(&secrets, &mut w)));
        }
        for (chain, end) in (0..).zip(ends.iter_mut()) {
            let secret = lean::node_words(&end.0);
            let value = self
                .hash
                .chain(&mut steps, chain, secret, 0..WOTS_STEPS, &mut w);
            *end = Array(lean::words_node(&value));
        }
        self.hash.t(&address.pk_adrs(), &ends)
    }

    /// Writes the one-time signature of `message` and returns the key's public leaf.
    fn wots_sign(&self, address: &WotsHash, message: &Node, out: &mut [u8]) -> Option<Node> {
        let mut w = [0; 64];
        let (counter, digits) = self.digit_search(address, message, &mut w)?;
        out[..WOTS_COUNTER_BYTES].copy_from_slice(&counter.to_be_bytes());
        let sk_seed = lean::node_words(&self.sk_seed.0);
        let mut secrets = FWords::new(&address.prf_adrs().compressed().0);
        let mut steps = FWords::new(&address.compressed().0);
        let mut ends = Array::<Node, U53>::default();
        let values = out[WOTS_COUNTER_BYTES..WOTS_BYTES].chunks_exact_mut(N);
        for ((chain, end), slot) in (0..).zip(ends.iter_mut()).zip(values) {
            secrets.set(chain, 0, &sk_seed);
            let secret = self.hash.f(&secrets, &mut w);
            let digit = digits[chain as usize];
            let value = self.hash.chain(&mut steps, chain, secret, 0..digit, &mut w);
            slot.copy_from_slice(&lean::words_node(&value));
            let value = self
                .hash
                .chain(&mut steps, chain, value, digit..WOTS_STEPS, &mut w);
            *end = Array(lean::words_node(&value));
        }
        Some(self.hash.t(&address.pk_adrs(), &ends))
    }

    /// The smallest counter whose digit hash of `message` at `address` has a clear leading bit
    /// and digits that add up to the required sum, with those digits; about one in 4,140
    /// qualifies. The 86-byte input spans two blocks and only the second holds the counter, so
    /// the first is compressed once.
    fn digit_search(
        &self,
        address: &WotsHash,
        message: &Node,
        w: &mut [u32; 64],
    ) -> Option<(u32, [u32; WOTS_CHAINS])> {
        const { assert!(WOTS_LABEL.len() + N + 22 + N + WOTS_COUNTER_BYTES == 86) };
        let mut first = [0; 64];
        first[..20].copy_from_slice(WOTS_LABEL);
        first[20..40].copy_from_slice(&self.pk_seed);
        first[40..62].copy_from_slice(&address.compressed());
        first[62..].copy_from_slice(&message[..2]);
        let mut start = lean::SHA256_IV;
        lean::compress256(&mut start, &lean::be32(&first), w);
        let mut last = [0; 64];
        last[..18].copy_from_slice(&message[2..]);
        last[22] = 0x80;
        last[56..].copy_from_slice(&(86u64 * 8).to_be_bytes());
        let mut words = lean::be32(&last);
        // The counter's high half ends word 4 and its low half starts word 5, so one prefix
        // serves each run of 2^16 counters.
        let mut rounds = Prefix256::new(&start, &words);
        for counter in 0..=u32::MAX {
            words[4] = (words[4] & 0xffff_0000) | (counter >> 16);
            words[5] = (counter << 16) | 0x8000;
            if counter != 0 && counter & 0xffff == 0 {
                rounds = Prefix256::new(&start, &words);
            }
            let hash = lean::words_node(&lean::f_output(&rounds.compress(&words, w)));
            if hash[0] & 0x80 != 0 {
                continue;
            }
            let digits = wots_digits(&hash);
            if digits.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                return Some((counter, digits));
            }
        }
        None
    }

    fn xmss_node(&self, address: &WotsHash, height: u32, index: u32) -> Node {
        if height == LOWER_LIVE_HEIGHT && index == 1 {
            return self.surrogate(address, LOWER_LIVE_HEIGHT as usize);
        }
        if height == 0 {
            let mut leaf = address.clone();
            leaf.key_pair_adrs.set(index);
            return self.wots_public_key(&leaf);
        }
        let left = self.xmss_node(address, height - 1, index * 2);
        let right = self.xmss_node(address, height - 1, index * 2 + 1);
        self.parent(address, height, index, &left, &right)
    }

    fn parent(
        &self,
        address: &WotsHash,
        height: u32,
        index: u32,
        left: &Node,
        right: &Node,
    ) -> Node {
        let mut block = TWords::new(&address.tree_adrs().compressed().0);
        block.set(
            height,
            index,
            &lean::node_words(&left.0),
            &lean::node_words(&right.0),
        );
        Array(lean::words_node(&self.hash.h(&block, &mut [0; 80])))
    }

    fn join(
        &self,
        address: &WotsHash,
        height: u32,
        index: u32,
        value: &Node,
        sibling: &Node,
    ) -> Node {
        if index & 1 == 0 {
            self.parent(address, height + 1, index >> 1, value, sibling)
        } else {
            self.parent(address, height + 1, index >> 1, sibling, value)
        }
    }
}

impl Stream {
    /// Returns the selected top leaf whose siblings the host must provide.
    pub fn top_index(&self, key: &Key) -> u16 {
        (self.address >> (TOTAL_HEIGHT - key.top_height())) as u16
    }

    /// Receives one path fragment and authenticates the complete path on the final fragment.
    pub fn accept_top_path(&mut self, key: &Key, chunk: &[u8], more: bool) -> bool {
        if self.piece != 0 {
            return false;
        }
        self.path_accepted = false;
        let path_bytes = key.top_height() as usize * N;
        let end = self.top_path_received + chunk.len();
        if chunk.is_empty() || (more && end >= path_bytes) || (!more && end != path_bytes) {
            self.top_path_received = 0;
            return false;
        }
        self.top_path[self.top_path_received..end].copy_from_slice(chunk);
        if more {
            self.top_path_received = end;
            return true;
        }
        self.top_path_received = 0;

        let mut address = tree_address(key.top_layer(), 0);
        let leaf = u32::from(self.top_index(key));
        address.key_pair_adrs.set(leaf);
        let mut node = key.wots_public_key(&address);
        for (height, sibling) in self.top_path[..path_bytes].chunks_exact(N).enumerate() {
            let height = height as u32;
            node = key.join(
                &address,
                height,
                leaf >> height,
                &node,
                &Node::try_from(sibling).unwrap(),
            );
        }
        self.path_accepted = node == key.root;
        self.path_accepted
    }

    /// Writes the next piece to a buffer of at least [`MAX_PIECE_BYTES`] after path validation.
    pub fn next_piece(&mut self, key: &Key, out: &mut [u8]) -> Option<usize> {
        if !self.path_accepted {
            return None;
        }
        // The randomizer, the FORS proofs, then a one-time signature and a path per layer.
        if self.piece >= 1 + FORS_TREES + 2 * HEIGHTS.len() {
            return Some(0);
        }
        let size = if self.piece == 0 {
            out[..N].copy_from_slice(&self.randomizer);
            N
        } else if self.piece <= FORS_TREES {
            self.fors_piece(key, self.piece - 1, out);
            (FORS_HEIGHT as usize + 1) * N
        } else {
            self.xmss_piece(key, self.piece - FORS_TREES - 1, out)?
        };
        self.piece += 1;
        Some(size)
    }

    /// Writes FORS tree `tree`'s secret for the signed leaf and that leaf's path. The tree's
    /// 1,024 leaves are hashed into a stack of subtree roots as they are made, keeping each path
    /// node as it appears. After the last tree, compresses the roots into the node the bottom
    /// layer signs.
    fn fors_piece(&mut self, key: &Key, tree: usize, out: &mut [u8]) {
        let height = FORS_HEIGHT as usize;
        let leaf = bits(&self.digest, tree * height, height);
        // FORS nodes are numbered across all FORS trees.
        let first = (tree as u32) << FORS_HEIGHT;
        let bottom_height = HEIGHTS[0];
        let tree_index = self.address >> bottom_height;
        let leaf_index = self.address & ((1 << bottom_height) - 1);
        let address = ForsTree::new(tree_index.into(), leaf_index);
        let (hash, sk_seed) = (&key.hash, lean::node_words(&key.sk_seed.0));
        let mut secrets = FWords::new(&address.prf_adrs().compressed().0);
        let mut leaves = FWords::new(&address.compressed().0);
        let mut parents = TWords::new(&address.compressed().0);
        // FORS indices stay below 2^16, so every secret block has the same first five words,
        // and so does every leaf block. Each prefix starts from the block of the first index.
        // The seed in the leaf block is a placeholder that the loop overwrites before hashing.
        secrets.set(0, first, &sk_seed);
        leaves.set(0, first, &sk_seed);
        let secret_rounds = Prefix256::new(&hash.short, &secrets.0);
        let leaf_rounds = Prefix256::new(&hash.short, &leaves.0);
        let (mut w256, mut w512) = ([0; 64], [0; 80]);
        let (secret_out, path) = out.split_at_mut(N);
        let mut stack = [[0; 5]; FORS_HEIGHT as usize + 1];
        let mut depth = 0;
        for i in 0..1 << FORS_HEIGHT {
            secrets.set(0, first + i, &sk_seed);
            let secret = lean::f_output(&secret_rounds.compress(&secrets.0, &mut w256));
            if i == leaf {
                secret_out.copy_from_slice(&lean::words_node(&secret));
            }
            leaves.set(0, first + i, &secret);
            let mut node = lean::f_output(&leaf_rounds.compress(&leaves.0, &mut w256));
            // While the node is a right child, join it with the subtree root on its left.
            let (mut z, mut index) = (0, i);
            loop {
                if index == (leaf >> z) ^ 1 {
                    path[z * N..(z + 1) * N].copy_from_slice(&lean::words_node(&node));
                }
                if index & 1 == 0 {
                    break;
                }
                depth -= 1;
                z += 1;
                index >>= 1;
                parents.set(z as u32, (first >> z) + index, &stack[depth], &node);
                node = hash.h(&parents, &mut w512);
            }
            stack[depth] = node;
            depth += 1;
        }
        self.roots[tree] = Array(lean::words_node(&stack[0]));
        if tree + 1 == FORS_TREES {
            self.message = hash.t(&address.fors_roots(), &self.roots);
        }
    }

    fn xmss_piece(&mut self, key: &Key, layer: usize, out: &mut [u8]) -> Option<usize> {
        // Stream the one-time signature and the sibling path in separate responses.
        let path_piece = layer % 2 == 1;
        let layer = layer / 2;
        let height = u32::from(*HEIGHTS.get(layer)?);
        let shift: u32 = HEIGHTS[..layer].iter().copied().map(u32::from).sum();
        let index = self.address >> shift;
        let leaf = index & ((1 << height) - 1);
        let mut address = tree_address(layer as u32, index >> height);
        address.key_pair_adrs.set(leaf);
        if !path_piece {
            self.message = key.wots_sign(&address, &self.message, &mut out[..WOTS_BYTES])?;
            return Some(WOTS_BYTES);
        }
        let mut node = self.message.clone();
        if layer + 1 == HEIGHTS.len() {
            let bytes = height as usize * N;
            out[..bytes].copy_from_slice(&self.top_path[..bytes]);
        } else {
            for level in 0..height {
                let sibling = key.xmss_node(&address, level, (leaf >> level) ^ 1);
                let offset = level as usize * N;
                out[offset..offset + N].copy_from_slice(&sibling);
                node = key.join(&address, level, leaf >> level, &node, &sibling);
            }
            self.message = node;
        }
        Some(height as usize * N)
    }
}

fn bits(bytes: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |acc, i| {
        (acc << 1) | u32::from((bytes[i / 8] >> (7 - i % 8)) & 1)
    })
}

fn tree_address(layer: u32, tree: u32) -> WotsHash {
    let mut address = WotsHash::default();
    address.layer_adrs.set(layer);
    address.tree_adrs_low.set(tree.into());
    address
}
