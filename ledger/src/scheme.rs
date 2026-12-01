//! A-g8 streaming signature generation for the public Ledger fixture.
use crate::address::{Address, ForsTree, WotsHash};
use hmac::{Hmac, Mac};
use hybrid_array::{Array, ArraySize};
use sha2::{Digest, Sha256, Sha512};
use typenum::{Unsigned, U16, U20, U3, U54};
mod fixed_sha512;
mod lower_cache;
mod thumb2;
pub const N: usize = 20;
type Node = Array<u8, U20>;
const HEIGHTS: [u8; 4] = [7, 7, 6, 9];
const TOTAL_HEIGHT: u32 = 29;
const GRIND_BITS: usize = 8;
const FORS_TREES: usize = 16;
const FORS_HEIGHT: u32 = 9;
const TOP_PATH_BYTES: usize = 9 * N;
const WOTS_BYTES: usize = 4 + 54 * N;
pub const MAX_PIECE_BYTES: usize = WOTS_BYTES;
// The measured signer includes this internal layout byte in its cache authenticator.
const CACHE_LAYOUT_ID: u8 = 15;
const WOTS_DOMAIN: &[u8] = b"M-Balanced/WOTS+C/v1";
const FORS_DOMAIN: &[u8] = b"M-Balanced/FORS+C/v1";
// Algorithm 3
pub fn base_2b<OutLen: ArraySize, B: Unsigned>(x: &[u8]) -> Array<u16, OutLen> {
    debug_assert!(x.len() >= (OutLen::USIZE * B::USIZE + 7) / 8);
    debug_assert!(B::USIZE <= 16);

    let mut bits = 0usize;
    let mut i = 0;
    let mut total = 0usize;

    Array::<u16, OutLen>::from_fn(|_: usize| {
        while bits < B::USIZE {
            total = (total << 8) + x[i] as usize;
            bits += 8;
            i += 1;
        }
        bits -= B::USIZE;
        let out = (total >> bits) & ((1 << B::U8) - 1);
        total &= (1 << bits) - 1; // Deviation from spec pseudocode - clear used component to prevent usize overflow
        out.try_into().expect("B is less than 16")
    })
}

struct TreeHash {
    short: thumb2::Seeded,
    parent: fixed_sha512::ParentHash,
    long: Sha512,
}
impl TreeHash {
    fn new(seed: &[u8; N]) -> Self {
        let mut prefix = [0; 64];
        prefix[..N].copy_from_slice(seed);
        Self {
            short: thumb2::Seeded::new(prefix),
            parent: fixed_sha512::ParentHash::new(seed),
            long: Sha512::new().chain_update(seed).chain_update([0; 128 - N]),
        }
    }
    fn prf_sk(&self, seed: &Node, address: &impl Address) -> Node {
        self.f(address, seed)
    }
    fn f(&self, address: &impl Address, value: &Node) -> Node {
        Array(self.short.f(&address.compressed(), value))
    }
    fn h(&self, address: &impl Address, left: &Node, right: &Node) -> Node {
        Array(self.parent.hash(&address.compressed(), left, right))
    }
    fn t<L: ArraySize>(&self, address: &impl Address, nodes: &Array<Node, L>) -> Node {
        let mut state = self.long.clone().chain_update(address.compressed());
        for node in nodes {
            state.update(node.as_slice());
        }
        Array(state.finalize()[..N].try_into().unwrap())
    }
    fn wots_chain(&self, x: &Node, i: u32, s: u32, adrs: &crate::address::WotsHash) -> Node {
        debug_assert!(i + s < 8, "Invalid wots_chain index");

        let mut tmp = x.clone();
        let mut adrs = adrs.clone();
        for j in i..(i + s) {
            adrs.hash_adrs.set(j);
            tmp = self.f(&adrs, &tmp);
        }
        tmp
    }

    fn fors_sk_gen(&self, sk_seed: &Node, adrs: &crate::address::ForsTree, idx: u32) -> Node {
        let mut adrs = adrs.prf_adrs();
        adrs.tree_index.set(idx);
        self.prf_sk(sk_seed, &adrs)
    }

    fn fors_node(&self, sk_seed: &Node, i: u32, z: u32, adrs: &crate::address::ForsTree) -> Node {
        debug_assert!(z <= FORS_HEIGHT);
        debug_assert!(i < ((FORS_TREES as u32) << (FORS_HEIGHT - z)));
        let mut adrs = adrs.clone();
        if z == 0 {
            let sk = self.fors_sk_gen(sk_seed, &adrs, i);
            adrs.tree_height.set(0);
            adrs.tree_index.set(i);
            self.f(&adrs, &sk)
        } else {
            let lnode = self.fors_node(sk_seed, 2 * i, z - 1, &adrs);
            let rnode = self.fors_node(sk_seed, 2 * i + 1, z - 1, &adrs);
            adrs.tree_height.set(z);
            adrs.tree_index.set(i);
            self.h(&adrs, &lnode, &rnode)
        }
    }
}
/// Experimental signer state bound to a seed and its computed public root.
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
    roots: Array<Node, U16>,
    message: Node,
    top_path: [u8; TOP_PATH_BYTES],
    top_path_received: usize,
    path_accepted: bool,
    piece: usize,
}

impl Key {
    /// Builds the top tree and binds the supplied test seeds to its root.
    pub fn new(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        let mut key = Self {
            sk_seed: Array(sk_seed),
            sk_prf: Array(sk_prf),
            pk_seed: Array(pk_seed),
            root: Node::default(),
            hash: TreeHash::new(&pk_seed),
        };
        key.root = key.xmss_node(&tree_address(key.top_layer(), 0), key.top_height(), 0);
        key
    }

    /// Encodes the public seed followed by the top tree root.
    pub fn public_key(&self) -> [u8; 2 * N] {
        let mut output = [0; 2 * N];
        output[..N].copy_from_slice(self.pk_seed.as_slice());
        output[N..].copy_from_slice(&self.root);
        output
    }

    pub fn start(&self, message: &[u8; 36]) -> Option<Stream> {
        let mut hmac = fixed_sha512::HmacBlocks::new(self, message);
        let mut hash = fixed_sha512::PublicBlocks::new(self, message, true);
        self.search_with_hashes(|counter| hmac.candidate(counter), |r| hash.digest(r))
    }

    fn search_with_hashes(
        &self,
        mut make_randomizer: impl FnMut([u8; 4]) -> Node,
        mut hash: impl FnMut(&Node) -> [u8; 31],
    ) -> Option<Stream> {
        let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
        let grind_bits = GRIND_BITS;
        let height = TOTAL_HEIGHT as usize;
        for counter in 0..=u32::MAX {
            let randomizer = make_randomizer(counter.to_be_bytes());
            let digest = hash(&randomizer);
            if bits(&digest, fors_bits, grind_bits) != 0 {
                continue;
            }
            let address = bits(&digest, fors_bits + grind_bits, height);
            return Some(Stream {
                randomizer,
                address,
                digest,
                roots: Array::default(),
                message: Node::default(),
                top_path: [0; TOP_PATH_BYTES],
                top_path_received: 0,
                path_accepted: false,
                piece: 0,
            });
        }
        None
    }

    fn top_height(&self) -> u32 {
        u32::from(HEIGHTS[self.top_layer() as usize])
    }

    fn top_layer(&self) -> u32 {
        (HEIGHTS.len() - 1) as u32
    }

    fn wots_public_key(&self, address: &WotsHash) -> Node {
        let mut chain_address = address.clone();
        let mut seed_address = address.prf_adrs();
        let endpoints = Array::<Node, U54>::from_fn(|chain| {
            let index = chain as u32;
            chain_address.chain_adrs.set(index);
            seed_address.chain_adrs.set(index);
            let seed = self.hash.prf_sk(&self.sk_seed, &seed_address);
            self.hash.wots_chain(&seed, 0, 7, &chain_address)
        });
        self.hash.t(&address.pk_adrs(), &endpoints)
    }

    fn wots_sign(&self, address: &WotsHash, message: &Node, out: &mut [u8]) -> Option<Node> {
        let check = |counter, digest: &[u8]| {
            // Right-pad the 160-bit digest for the final base-8 digit.
            let mut padded = [0; N + 1];
            padded[..N].copy_from_slice(&digest[..N]);
            let digits = base_2b::<U54, U3>(&padded);
            (digits.iter().sum::<u16>() == 229).then_some((counter, digits))
        };
        let compressed = address.compressed();
        let input: [&[u8]; 4] = [
            WOTS_DOMAIN,
            self.pk_seed.as_slice(),
            &compressed,
            message.as_slice(),
        ];
        let mut prefix = Sha256::new();
        for part in input {
            prefix.update(part);
        }
        let (counter, digits) = (0..=u32::MAX).find_map(|counter| {
            let mut hash = prefix.clone();
            hash.update(counter.to_be_bytes());
            check(counter, &hash.finalize())
        })?;

        out[..4].copy_from_slice(&counter.to_be_bytes());
        let mut chain_address = address.clone();
        let mut seed_address = address.prf_adrs();
        let last_step = 7;
        let endpoints = Array::<Node, U54>::from_fn(|chain| {
            let index = chain;
            chain_address.chain_adrs.set(index as u32);
            seed_address.chain_adrs.set(index as u32);
            let seed = self.hash.prf_sk(&self.sk_seed, &seed_address);
            let steps = u32::from(digits[index]);
            let value = self.hash.wots_chain(&seed, 0, steps, &chain_address);
            let offset = 4 + chain * N;
            out[offset..offset + N].copy_from_slice(&value);
            self.hash
                .wots_chain(&value, steps, last_step - steps, &chain_address)
        });
        Some(self.hash.t(&address.pk_adrs(), &endpoints))
    }

    fn xmss_node(&self, address: &WotsHash, height: u32, index: u32) -> Node {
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
        let mut hash_address = address.tree_adrs();
        hash_address.tree_height.set(height);
        hash_address.tree_index.set(index);
        self.hash.h(&hash_address, left, right)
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
        // One randomizer, sixteen FORS proofs, then two pieces per XMSS layer.
        if self.piece == 1 + FORS_TREES + 2 * HEIGHTS.len() {
            return Some(0);
        }
        let fors_trees = FORS_TREES;
        let size = if self.piece == 0 {
            out[..N].copy_from_slice(&self.randomizer);
            N
        } else if self.piece <= fors_trees {
            self.fors_piece(key, self.piece - 1, out);
            (FORS_HEIGHT as usize + 1) * N
        } else {
            self.xmss_piece(key, self.piece - fors_trees - 1, out)?
        };
        self.piece += 1;
        Some(size)
    }

    fn fors_piece(&mut self, key: &Key, tree: usize, out: &mut [u8]) {
        let fors_height = FORS_HEIGHT;
        let leaf = bits(
            &self.digest,
            tree * fors_height as usize,
            fors_height as usize,
        );
        let absolute = ((tree as u32) << fors_height) + leaf;
        let bottom_height = HEIGHTS[0];
        let tree_index = self.address >> bottom_height;
        let leaf_index = self.address & ((1 << bottom_height) - 1);
        let mut address = ForsTree::new(tree_index.into(), leaf_index);
        let secret = key.hash.fors_sk_gen(&key.sk_seed, &address, absolute);
        out[..N].copy_from_slice(&secret);
        address.tree_index.set(absolute);
        let mut node = key.hash.f(&address, &secret);
        for height in 0..fors_height {
            let index = absolute >> height;
            let sibling = key
                .hash
                .fors_node(&key.sk_seed, index ^ 1, height, &address);
            let offset = (height as usize + 1) * N;
            out[offset..offset + N].copy_from_slice(&sibling);
            address.tree_height.set(height + 1);
            address.tree_index.set(index >> 1);
            node = if index & 1 == 0 {
                key.hash.h(&address, &node, &sibling)
            } else {
                key.hash.h(&address, &sibling, &node)
            };
        }
        self.roots[tree] = node;
        if tree + 1 == FORS_TREES {
            let roots_address = address.fors_roots();
            self.message = key.hash.t(&roots_address, &self.roots);
        }
    }

    fn xmss_piece(&mut self, key: &Key, layer: usize, out: &mut [u8]) -> Option<usize> {
        // Stream the Winternitz values and authentication nodes in separate responses.
        let path_piece = layer % 2 == 1;
        let layer = layer / 2;
        let heights = HEIGHTS;
        let height = u32::from(*heights.get(layer)?);
        let shift: u32 = heights[..layer].iter().copied().map(u32::from).sum();
        let index = self.address >> shift;
        let leaf = index & ((1 << height) - 1);
        let mut address = tree_address(layer as u32, index >> height);
        address.key_pair_adrs.set(leaf);
        let split = WOTS_BYTES;
        if !path_piece {
            self.message = key.wots_sign(&address, &self.message, &mut out[..split])?;
            return Some(split);
        }
        let mut node = self.message.clone();
        if layer + 1 == heights.len() {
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
