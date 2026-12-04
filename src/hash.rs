//! Hash functions, hash addresses and the Merkle path fold shared by signing and verification.
use crate::backend::{compress, Backend, State};
use crate::params::{
    DIGEST_LABEL, FORS_HEIGHT, FORS_TREES, GRIND_BITS, HEIGHTS, MESSAGE_LABEL, N, PUBLIC_KEY_BYTES,
    TOTAL_HEIGHT,
};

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
pub(crate) struct Hashes<B: Backend> {
    pub pk_seed: Node,
    short: B::Short,
    long: B::Long,
    /// SHA-256 and SHA-512 states after the padded public seed, for the direct paths.
    short_mid: [u32; 8],
    long_mid: [u64; 8],
}

/// Bytes of an address.
const ADDRESS_BYTES: usize = core::mem::size_of::<Address>();
/// Bytes F hashes after the seed block: an address and a node.
const F_TAIL: usize = ADDRESS_BYTES + N;
/// Bytes a tree parent hashes after the seed block: an address and two nodes.
const T2_TAIL: usize = ADDRESS_BYTES + 2 * N;
// Each tail, its 0x80 pad byte and the bit length fit in the one block after the seed block.
const _: () = assert!(F_TAIL + 1 + 8 <= 64 && T2_TAIL + 1 + 16 <= 128);

impl<B: Backend> Hashes<B> {
    pub(crate) fn new(pk_seed: &Node) -> Self {
        let mut short = B::Short::new();
        let mut long = B::Long::new();
        let mut padded = [0; 128];
        padded[..N].copy_from_slice(pk_seed);
        short.update(&padded[..64]);
        long.update(&padded);
        let (mut short_mid, mut long_mid) = (compress::SHA256_IV, compress::SHA512_IV);
        if B::DIRECT {
            compress::sha256(&mut short_mid, padded[..64].try_into().expect("one block"));
            compress::sha512(&mut long_mid, &padded);
        }
        Self {
            pk_seed: *pk_seed,
            short,
            long,
            short_mid,
            long_mid,
        }
    }

    /// F: one node to one node, with SHA-256. Used for chain steps, FORS leaves and secrets.
    pub(crate) fn f(&self, address: Address, value: &Node) -> Node {
        #[cfg(feature = "trace")]
        crate::trace::count_f();
        if B::DIRECT {
            // The input after the seed block is one final block: the address, the value, the
            // 0x80 pad byte and the bit length of everything hashed.
            let mut block = [0; 64];
            block[..ADDRESS_BYTES].copy_from_slice(&address);
            block[ADDRESS_BYTES..F_TAIL].copy_from_slice(value);
            block[F_TAIL] = 0x80;
            block[56..].copy_from_slice(&(((64 + F_TAIL) * 8) as u64).to_be_bytes());
            let mut state = self.short_mid;
            compress::sha256(&mut state, &block);
            return compress::node256(&state);
        }
        truncate(&self.short.clone().hash(&[&address, value]))
    }

    /// T: several nodes to one node, with SHA-512.
    pub(crate) fn t(&self, address: Address, nodes: &[Node]) -> Node {
        #[cfg(feature = "trace")]
        crate::trace::count_t(address.len() + nodes.len() * N);
        if B::DIRECT && nodes.len() == 2 {
            // A tree parent is one final block after the seed block, laid out as in `f`.
            let mut block = [0; 128];
            block[..ADDRESS_BYTES].copy_from_slice(&address);
            block[ADDRESS_BYTES..ADDRESS_BYTES + N].copy_from_slice(&nodes[0]);
            block[ADDRESS_BYTES + N..T2_TAIL].copy_from_slice(&nodes[1]);
            block[T2_TAIL] = 0x80;
            block[112..].copy_from_slice(&(((128 + T2_TAIL) * 8) as u128).to_be_bytes());
            let mut state = self.long_mid;
            compress::sha512(&mut state, &block);
            return compress::node512(&state);
        }
        truncate(&self.long.clone().hash(&[&address, nodes.as_flattened()]))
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
pub(crate) fn inner_hash<B: Backend>(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> [u8; 64] {
    B::Long::new().hash(&[MESSAGE_LABEL, randomizer, public_key, message])
}

/// The message digest D: SHA-512 over the digest label, the randomizer, the public seed, the
/// first stage and four zero bytes. Its input is always 128 bytes, and its label differs from the
/// first stage's, so the two stages never share an input.
pub(crate) fn message_hash<B: Backend>(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> [u8; 64] {
    B::Long::new().hash(&[
        DIGEST_LABEL,
        randomizer,
        &public_key[..N],
        &inner_hash::<B>(randomizer, public_key, message),
        &[0; 4],
    ])
}

/// Reads the FORS leaves and the hypertree position from the message digest.
pub(crate) fn message_digest<B: Backend>(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> MessageDigest {
    #[cfg(feature = "trace")]
    crate::trace::count_message_digest();
    let digest = message_hash::<B>(randomizer, public_key, message);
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
    hashes: &Hashes<impl Backend>,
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
