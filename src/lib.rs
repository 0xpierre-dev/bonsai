//! Portable verifier for the experimental A-g8 hash-based signature scheme.
use sha2::{Digest, Sha256, Sha512};

type Node = [u8; 20];
const HEIGHTS: [u32; 4] = [7, 7, 6, 9];

fn address(layer: u8, tree: u32, kind: u8, a: u32, b: u32, c: u32) -> [u8; 22] {
    let mut out = [0; 22];
    out[0] = layer;
    out[1..9].copy_from_slice(&u64::from(tree).to_be_bytes());
    out[9] = kind;
    for (slot, x) in out[10..].chunks_exact_mut(4).zip([a, b, c]) {
        slot.copy_from_slice(&x.to_be_bytes());
    }
    out
}
fn take_bits(data: &[u8], offset: &mut usize, n: u32) -> u32 {
    let mut value = 0;
    for _ in 0..n {
        value = (value << 1)
            | u32::from(data.get(*offset / 8).copied().unwrap_or(0) >> (7 - *offset % 8) & 1);
        *offset += 1;
    }
    value
}
fn hash<D: Digest + Clone>(prefix: &D, addr: [u8; 22], pieces: &[&[u8]]) -> Node {
    let mut h = prefix.clone();
    h.update(addr);
    for piece in pieces {
        h.update(piece);
    }
    h.finalize()[..20].try_into().unwrap()
}
/// Verifies a 40-byte public key and an 8,136-byte signature over the exact message bytes.
pub fn verify(pk: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if pk.len() != 40 || signature.len() != 8136 {
        return false;
    }
    let mut short = Sha256::new();
    short.update(&pk[..20]);
    short.update([0; 44]);
    let mut long = Sha512::new();
    long.update(&pk[..20]);
    long.update([0; 108]);
    let mut sig = signature;
    let r = sig.split_off(..20).unwrap();
    let inner = Sha512::new()
        .chain_update(r)
        .chain_update(pk)
        .chain_update(b"M-Balanced/FORS+C/v1")
        .chain_update(message)
        .finalize();
    let digest = Sha512::new()
        .chain_update(r)
        .chain_update(&pk[..20])
        .chain_update(inner)
        .chain_update([0; 4])
        .finalize();
    let mut offset = 0;
    let indices: Vec<_> = (0..16)
        .map(|_| take_bits(&digest, &mut offset, 9))
        .collect();
    if take_bits(&digest, &mut offset, 8) != 0 {
        return false;
    }
    let mut index = take_bits(&digest, &mut offset, 29);
    let tree = index >> HEIGHTS[0];
    let leaf = index % (1 << HEIGHTS[0]);
    let mut roots = Vec::new();
    for (i, relative) in indices.into_iter().enumerate() {
        let mut idx = ((i as u32) << 9) + relative;
        let mut v = hash(
            &short,
            address(0, tree, 3, leaf, 0, idx),
            &[sig.split_off(..20).unwrap()],
        );
        for h in 1..=9 {
            let sibling = sig.split_off(..20).unwrap();
            let pair: [&[u8]; 2] = if idx & 1 == 1 {
                [sibling, &v]
            } else {
                [&v, sibling]
            };
            idx >>= 1;
            v = hash(&long, address(0, tree, 3, leaf, h, idx), &pair);
        }
        roots.extend(v);
    }
    let mut v = hash(&long, address(0, tree, 4, leaf, 0, 0), &[&roots]);
    for (layer, &h) in HEIGHTS.iter().enumerate() {
        let layer = layer as u8;
        let mut leaf = index % (1 << h);
        let tree = index >> h;
        let digits = Sha256::new()
            .chain_update(b"M-Balanced/WOTS+C/v1")
            .chain_update(&pk[..20])
            .chain_update(address(layer, tree, 0, leaf, 0, 0))
            .chain_update(v)
            .chain_update(sig.split_off(..4).unwrap())
            .finalize();
        let mut offset = 0;
        let mut sum = 0;
        let mut ends = Vec::new();
        for chain in 0..54 {
            let d = take_bits(&digits[..20], &mut offset, 3);
            sum += d;
            let mut elem: Node = sig.split_off(..20).unwrap().try_into().unwrap();
            for step in d..(1 << 3) - 1 {
                elem = hash(&short, address(layer, tree, 0, leaf, chain, step), &[&elem]);
            }
            ends.extend(elem);
        }
        if sum != 229 {
            return false;
        }
        v = hash(&long, address(layer, tree, 1, leaf, 0, 0), &[&ends]);
        for level in 1..=h {
            let sibling = sig.split_off(..20).unwrap();
            let pair: [&[u8]; 2] = if leaf & 1 == 1 {
                [sibling, &v]
            } else {
                [&v, sibling]
            };
            leaf >>= 1;
            v = hash(&long, address(layer, tree, 2, 0, level, leaf), &pair);
        }
        index = tree;
    }
    sig.is_empty() && v == pk[20..]
}
