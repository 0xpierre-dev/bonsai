//! Hash functions, hash addresses and the Merkle path fold shared by signing and verification.
use crate::params::{
    DIGEST_LABEL, FORS_HEIGHT, FORS_TREES, GRIND_BITS, HEIGHTS, MESSAGE_LABEL, N, PUBLIC_KEY_BYTES,
    TOTAL_HEIGHT,
};
use sha2::{Digest, Sha256, Sha512};

pub(crate) type Node = [u8; N];
pub(crate) type Address = [u8; 22];

/// What a hash call computes, stored in the address. Every tree hash and chain step has its own
/// address. The one exception is the digit hash, which also uses kind 0 with chain and step zero:
/// it is kept apart from chain steps by its label prefix and its input length, not its address.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    WotsChain = 0,
    WotsPublicKey = 1,
    Tree = 2,
    Fors = 3,
    ForsRoots = 4,
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    WotsSecret = 5,
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    ForsSecret = 6,
}

/// One leaf of one hypertree tree: a one-time key, or at the bottom layer also a FORS key.
#[derive(Clone, Copy)]
pub(crate) struct Position {
    pub layer: usize,
    pub tree: u32,
    pub leaf: u32,
}

impl Position {
    /// Splits the index of a node within `layer` into its tree and its leaf in that tree.
    pub(crate) fn new(layer: usize, index: u32) -> Self {
        let height = HEIGHTS[layer];
        Self {
            layer,
            tree: index >> height,
            leaf: index & ((1 << height) - 1),
        }
    }

    /// The 22-byte address: layer, tree as eight bytes, kind, then three big-endian words.
    pub(crate) fn address(self, kind: Kind, words: [u32; 3]) -> Address {
        let mut out = [0; 22];
        out[0] = self.layer as u8;
        out[1..9].copy_from_slice(&u64::from(self.tree).to_be_bytes());
        out[9] = kind as u8;
        for (slot, word) in out[10..].chunks_exact_mut(4).zip(words) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Address of a parent node in this position's tree.
    pub(crate) fn tree_node(self, height: u32, index: u32) -> Address {
        self.address(Kind::Tree, [0, height, index])
    }

    /// Address of a FORS node. `index` counts across all FORS trees at that height.
    pub(crate) fn fors_node(self, height: u32, index: u32) -> Address {
        self.address(Kind::Fors, [self.leaf, height, index])
    }
}

/// The two tree hashes, each started from the public seed padded to one hash block.
#[derive(Clone)]
pub(crate) struct Hashes {
    pub pk_seed: Node,
    short: Sha256,
    long: Sha512,
}

impl Hashes {
    pub(crate) fn new(pk_seed: &Node) -> Self {
        Self {
            pk_seed: *pk_seed,
            short: Sha256::new()
                .chain_update(pk_seed)
                .chain_update([0; 64 - N]),
            long: Sha512::new()
                .chain_update(pk_seed)
                .chain_update([0; 128 - N]),
        }
    }

    /// F: one node to one node, with SHA-256. Used for chain steps, FORS leaves and secrets.
    pub(crate) fn f(&self, address: Address, value: &Node) -> Node {
        truncate(
            &self
                .short
                .clone()
                .chain_update(address)
                .chain_update(value)
                .finalize(),
        )
    }

    /// T: several nodes to one node, with SHA-512.
    pub(crate) fn t(&self, address: Address, nodes: &[Node]) -> Node {
        truncate(
            &self
                .long
                .clone()
                .chain_update(address)
                .chain_update(nodes.as_flattened())
                .finalize(),
        )
    }
}

fn truncate(digest: &[u8]) -> Node {
    let mut node = [0; N];
    node.copy_from_slice(&digest[..N]);
    node
}

/// Reads `count` bits starting at bit `start`, most significant bit of each byte first.
pub(crate) fn bits(data: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |value, bit| {
        (value << 1) | u32::from(data[bit / 8] >> (7 - bit % 8) & 1)
    })
}

/// What the message hash selects: a leaf in each FORS tree and a FORS key in the hypertree.
pub(crate) struct MessageDigest {
    pub fors_leaves: [u32; FORS_TREES],
    /// A signature is valid only if these bits are zero.
    pub grind: u32,
    /// Index of the FORS key among the `2^32` bottom leaves.
    pub index: u32,
}

/// The first stage of the message digest: SHA-512 over the message label, the randomizer, the
/// public key and the message.
pub(crate) fn inner_hash(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> [u8; 64] {
    Sha512::new()
        .chain_update(MESSAGE_LABEL)
        .chain_update(randomizer)
        .chain_update(public_key)
        .chain_update(message)
        .finalize()
        .into()
}

/// The message digest D: SHA-512 over the digest label, the randomizer, the public seed, the
/// first stage and four zero bytes. Its input is always 128 bytes, and its label differs from the
/// first stage's, so the two stages never share an input.
pub(crate) fn message_hash(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> [u8; 64] {
    Sha512::new()
        .chain_update(DIGEST_LABEL)
        .chain_update(randomizer)
        .chain_update(&public_key[..N])
        .chain_update(inner_hash(randomizer, public_key, message))
        .chain_update([0; 4])
        .finalize()
        .into()
}

/// Reads the FORS leaves and the hypertree position from the message digest.
pub(crate) fn message_digest(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> MessageDigest {
    let digest = message_hash(randomizer, public_key, message);
    let fors_bits = FORS_TREES * FORS_HEIGHT;
    MessageDigest {
        fors_leaves: core::array::from_fn(|tree| bits(&digest, tree * FORS_HEIGHT, FORS_HEIGHT)),
        grind: bits(&digest, fors_bits + TOTAL_HEIGHT, GRIND_BITS),
        index: bits(&digest, fors_bits, TOTAL_HEIGHT),
    }
}

/// Recomputes a Merkle root from a node, its index and its sibling path, lowest sibling first.
/// `address_at(height, index)` addresses the parent at that height.
pub(crate) fn fold_path(
    hashes: &Hashes,
    mut node: Node,
    mut index: u32,
    path: &[u8],
    address_at: impl Fn(u32, u32) -> Address,
) -> Node {
    for (height, sibling) in (1..).zip(path.chunks_exact(N)) {
        let sibling = truncate(sibling);
        let pair = if index & 1 == 0 {
            [node, sibling]
        } else {
            [sibling, node]
        };
        index >>= 1;
        node = hashes.t(address_at(height, index), &pair);
    }
    node
}

/// Reads fixed-size fields off the front of a signature.
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        head
    }

    pub(crate) fn node(&mut self) -> Node {
        truncate(self.take(N))
    }
}
