//! ZPQ-SHA2-160 streaming signature generation for the public Ledger fixture.
use crate::address::{Address, ForsTree, WotsHash};
use hmac::{Hmac, Mac};
use hybrid_array::{Array, ArraySize};
use sha2::{Digest, Sha256, Sha512};
use typenum::{U18, U20, U53};
mod fixed_sha512;
mod lower_cache;
mod thumb2;
pub const N: usize = 20;
type Node = Array<u8, U20>;
const HEIGHTS: [u8; 3] = [8, 8, 16];
const TOTAL_HEIGHT: u32 = 32;
const LIVE_HEIGHT: usize = 9;
const FORS_TREES: usize = 18;
const FORS_HEIGHT: u32 = 10;
const TOP_HEIGHT: usize = HEIGHTS[HEIGHTS.len() - 1] as usize;
const TOP_LEAVES: u32 = 1 << LIVE_HEIGHT;
const TOP_PATH_BYTES: usize = TOP_HEIGHT * N;
/// 53 base-8 digits and no checksum chains: the digits must add up to a fixed sum.
const WOTS_CHAINS: usize = 53;
const WOTS_STEPS: u32 = 7;
const WOTS_DIGIT_SUM: u32 = 232;
const WOTS_COUNTER_BYTES: usize = 4;
const WOTS_BYTES: usize = WOTS_COUNTER_BYTES + WOTS_CHAINS * N;
pub const MAX_PIECE_BYTES: usize = WOTS_BYTES;
const MESSAGE_LABEL: &[u8] = b"ZPQ-SHA2-160/FORS/v1";
const WOTS_LABEL: &[u8] = b"ZPQ-SHA2-160/WOTS/v1";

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
        debug_assert!(i + s <= WOTS_STEPS, "Invalid wots_chain index");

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
    buff: [u8; 48],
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

/// Regular mode (0), followed by the secret role (0 for tree secrets, 1 for randomizers).
fn regular_seed(input: &[u8; N], role: u8) -> Node {
    let mut h = Hmac::<Sha512>::new_from_slice(input).unwrap();
    h.update(b"ZPQ-SHA2-160/7860/key/v1");
    h.update(&[0, role]);
    Array(h.finalize().into_bytes()[..N].try_into().unwrap())
}

impl KeySetup {
    pub fn new(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        Self {
            key: Key {
                sk_seed: regular_seed(&sk_seed, 0),
                sk_prf: regular_seed(&sk_prf, 1),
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
        mac.update(b"ZPQ-SHA2-160/pruned-node/v3");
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
    pub fn start(&self, message: &[u8; 36]) -> Option<Stream> {
        let buff = sha2::Sha384::new()
            .chain_update(b"ZPQ-SHA2-160/BUFF/v1")
            .chain_update(self.public_key())
            .chain_update(message)
            .finalize()
            .into();
        let mut hmac = fixed_sha512::HmacBlocks::new(self, &buff);
        let mut hash = fixed_sha512::PublicBlocks::new(self, &buff);
        let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
        for counter in 0..=u32::MAX {
            let randomizer = hmac.candidate(counter.to_be_bytes());
            let digest = hash.digest(&randomizer);
            let address = bits(&digest, fors_bits, TOTAL_HEIGHT as usize);
            if address >> (TOTAL_HEIGHT - (TOP_HEIGHT - LIVE_HEIGHT) as u32) != 0
                || address & 0x8080 != 0
            {
                continue;
            }
            return Some(Stream {
                buff,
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
        let endpoints = Array::<Node, U53>::from_fn(|chain| {
            let index = chain as u32;
            chain_address.chain_adrs.set(index);
            seed_address.chain_adrs.set(index);
            let seed = self.hash.prf_sk(&self.sk_seed, &seed_address);
            self.hash.wots_chain(&seed, 0, WOTS_STEPS, &chain_address)
        });
        self.hash.t(&address.pk_adrs(), &endpoints)
    }

    /// Writes the one-time signature of `message` and returns the key's public leaf.
    fn wots_sign(&self, address: &WotsHash, message: &Node, out: &mut [u8]) -> Option<Node> {
        let mut prefix = Sha256::new();
        prefix.update(WOTS_LABEL);
        prefix.update(self.pk_seed.as_slice());
        prefix.update(address.compressed());
        prefix.update(message.as_slice());
        // Counters from zero: about one in 4,140 gives digits with the required sum.
        let (counter, digits) = (0..=u32::MAX).find_map(|counter| {
            let counter = counter.to_be_bytes();
            let hash = prefix.clone().chain_update(counter).finalize();
            if hash[0] & 0x80 != 0 {
                return None;
            }
            let digits = wots_digits(&hash);
            (digits.iter().sum::<u32>() == WOTS_DIGIT_SUM).then_some((counter, digits))
        })?;
        out[..WOTS_COUNTER_BYTES].copy_from_slice(&counter);
        let mut chain_address = address.clone();
        let mut seed_address = address.prf_adrs();
        let endpoints = Array::<Node, U53>::from_fn(|chain| {
            chain_address.chain_adrs.set(chain as u32);
            seed_address.chain_adrs.set(chain as u32);
            let seed = self.hash.prf_sk(&self.sk_seed, &seed_address);
            let steps = digits[chain];
            let value = self.hash.wots_chain(&seed, 0, steps, &chain_address);
            let offset = WOTS_COUNTER_BYTES + chain * N;
            out[offset..offset + N].copy_from_slice(&value);
            self.hash
                .wots_chain(&value, steps, WOTS_STEPS - steps, &chain_address)
        });
        Some(self.hash.t(&address.pk_adrs(), &endpoints))
    }

    fn xmss_node(&self, address: &WotsHash, height: u32, index: u32) -> Node {
        if height == 7 && index == 1 {
            return self.surrogate(address, 7);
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
        // The binding digest follows the final XMSS path.
        let trailer = 1 + FORS_TREES + 2 * HEIGHTS.len();
        if self.piece == trailer {
            out[..self.buff.len()].copy_from_slice(&self.buff);
            self.piece += 1;
            return Some(self.buff.len());
        }
        if self.piece > trailer {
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

    fn fors_piece(&mut self, key: &Key, tree: usize, out: &mut [u8]) {
        let fors_height = FORS_HEIGHT;
        let leaf = bits(
            &self.digest,
            tree * fors_height as usize,
            fors_height as usize,
        );
        // FORS nodes are numbered across all FORS trees.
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
