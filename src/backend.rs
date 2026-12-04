//! Hash backends for the shared signer and verifier algorithms.
pub(crate) trait Backend {
    type Short: State<32>;
    type Long: State<64>;
    /// Whether F, two-node T and the signer's digit search may call [`compress`] directly on
    /// prepared midstates instead of going through `Short` and `Long`. The output is the same.
    const DIRECT: bool = false;
}

pub(crate) trait State<const SIZE: usize>: Clone {
    fn new() -> Self;
    fn update(&mut self, input: &[u8]);
    fn finish(self) -> [u8; SIZE];

    fn hash(mut self, parts: &[&[u8]]) -> [u8; SIZE] {
        for part in parts {
            self.update(part);
        }
        self.finish()
    }
}

#[cfg(feature = "ring-verifier")]
pub(crate) use accelerated::Verifier;
#[cfg(all(test, feature = "sign"))]
pub(crate) use portable::Sha512Core;
#[cfg(not(feature = "ring-verifier"))]
pub(crate) use portable::Signer as Verifier;
#[cfg(feature = "sign")]
pub(crate) use portable::Signer;

/// HMAC over a backend's 64-byte hash. The signer uses it with its own SHA-512, so on 32-bit
/// ARM signing never runs `sha2`'s SHA-512 code.
#[cfg(feature = "sign")]
#[derive(Clone)]
pub(crate) struct Hmac<L: State<64>> {
    inner: L,
    outer: L,
}

#[cfg(feature = "sign")]
impl<L: State<64>> Hmac<L> {
    /// Starts an HMAC under `key`. A key longer than the 128-byte block is hashed first. The
    /// key buffers are wiped before returning.
    pub(crate) fn new(key: &[u8]) -> Self {
        use zeroize::Zeroize;
        let mut block = [0u8; 128];
        if key.len() > block.len() {
            block[..64].copy_from_slice(&L::new().hash(&[key]));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let (mut inner, mut outer) = (L::new(), L::new());
        let mut pad = [0u8; 128];
        for (out, byte) in pad.iter_mut().zip(&block) {
            *out = byte ^ 0x36;
        }
        inner.update(&pad);
        for (out, byte) in pad.iter_mut().zip(&block) {
            *out = byte ^ 0x5c;
        }
        outer.update(&pad);
        block.zeroize();
        pad.zeroize();
        Self { inner, outer }
    }

    pub(crate) fn update(&mut self, input: &[u8]) {
        self.inner.update(input);
    }

    pub(crate) fn finalize(self) -> [u8; 64] {
        let mut outer = self.outer;
        outer.update(&self.inner.finish());
        outer.finish()
    }
}

/// Raw SHA-2 compression functions and initial states for the direct hash paths.
pub(crate) mod compress {
    use crate::hash::Node;
    use crate::params::N;
    use sha2::digest::generic_array::GenericArray;

    /// SHA-256 initial state.
    pub(crate) const SHA256_IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    /// SHA-512 initial state.
    pub(crate) const SHA512_IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];

    /// Compresses one 64-byte block into a SHA-256 state.
    pub(crate) fn sha256(state: &mut [u32; 8], block: &[u8; 64]) {
        sha2::compress256(
            state,
            core::slice::from_ref(GenericArray::from_slice(block)),
        );
    }

    /// Compresses one 128-byte block into a SHA-512 state. On 32-bit ARM it uses Bonsai's
    /// compact loop, which stays small enough for a microcontroller's flash cache, or
    /// lib25519's Cortex-M4 assembly with `sha512-m4-asm`. Other targets use `sha2`.
    pub(crate) fn sha512(state: &mut [u64; 8], block: &[u8; 128]) {
        #[cfg(all(
            feature = "sha512-m4-asm",
            target_arch = "arm",
            target_endian = "little"
        ))]
        crate::lib25519_sha512::compress512(state, block);
        #[cfg(all(
            target_arch = "arm",
            not(all(
                feature = "sha512-m4-asm",
                target_arch = "arm",
                target_endian = "little"
            ))
        ))]
        crate::sha512::compress(state, block);
        #[cfg(not(target_arch = "arm"))]
        sha2::compress512(
            state,
            core::slice::from_ref(GenericArray::from_slice(block)),
        );
    }

    /// The first [`N`] bytes of the SHA-256 digest held in `state`.
    pub(crate) fn node256(state: &[u32; 8]) -> Node {
        let mut node = [0; N];
        for (chunk, word) in node.chunks_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
        node
    }

    /// The first [`N`] bytes of the SHA-512 digest held in `state`.
    pub(crate) fn node512(state: &[u64; 8]) -> Node {
        let mut node = [0; N];
        for (chunk, word) in node.chunks_mut(8).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
        node
    }
}

#[cfg(feature = "ring-verifier")]
mod accelerated {
    use super::{Backend, State};
    pub(crate) struct Verifier;
    impl Backend for Verifier {
        type Short = ring::digest::Context;
        type Long = ring::digest::Context;
    }

    macro_rules! ring_state {
        ($size:literal, $algorithm:ident) => {
            impl State<$size> for ring::digest::Context {
                fn new() -> Self {
                    Self::new(&ring::digest::$algorithm)
                }
                fn update(&mut self, input: &[u8]) {
                    Self::update(self, input);
                }
                fn finish(self) -> [u8; $size] {
                    Self::finish(self)
                        .as_ref()
                        .try_into()
                        .expect("digest length matches algorithm")
                }
            }
        };
    }
    ring_state!(32, SHA256);
    ring_state!(64, SHA512);
}

#[cfg(any(feature = "sign", not(feature = "ring-verifier")))]
mod portable {
    #[cfg(any(target_arch = "arm", test))]
    use super::compress;
    use super::{Backend, State};
    pub(crate) struct Signer;
    impl Backend for Signer {
        type Short = RustCrypto<sha2::Sha256>;
        /// On 32-bit ARM, [`compress::sha512`]'s core. Other targets keep `sha2`'s streaming,
        /// which hands its SIMD code several blocks at once.
        #[cfg(target_arch = "arm")]
        type Long = Sha512Core;
        #[cfg(not(target_arch = "arm"))]
        type Long = RustCrypto<sha2::Sha512>;
        const DIRECT: bool = true;
    }

    /// SHA-512 over [`compress::sha512`], so on 32-bit ARM the signer's multi-node T, message
    /// digest and HMAC use the same core as its direct paths.
    #[cfg(any(target_arch = "arm", test))]
    #[derive(Clone)]
    pub(crate) struct Sha512Core {
        state: [u64; 8],
        block: [u8; 128],
        /// Bytes waiting in `block`, always below 128.
        filled: usize,
        /// Whole blocks compressed so far.
        blocks: u64,
    }

    #[cfg(any(target_arch = "arm", test))]
    impl State<64> for Sha512Core {
        fn new() -> Self {
            Self {
                state: compress::SHA512_IV,
                block: [0; 128],
                filled: 0,
                blocks: 0,
            }
        }

        fn update(&mut self, mut input: &[u8]) {
            if self.filled > 0 {
                let take = (128 - self.filled).min(input.len());
                self.block[self.filled..self.filled + take].copy_from_slice(&input[..take]);
                self.filled += take;
                input = &input[take..];
                if self.filled < 128 {
                    return;
                }
                compress::sha512(&mut self.state, &self.block);
                self.blocks += 1;
                self.filled = 0;
            }
            // Whole blocks are compressed straight from `input` and never copied into `block`,
            // so the padded key an HMAC starts with stays out of the state it keeps and clones.
            let mut blocks = input.chunks_exact(128);
            for block in &mut blocks {
                compress::sha512(&mut self.state, block.try_into().expect("one block"));
                self.blocks += 1;
            }
            let rest = blocks.remainder();
            self.block[..rest.len()].copy_from_slice(rest);
            self.filled = rest.len();
        }

        fn finish(mut self) -> [u8; 64] {
            let bits = (u128::from(self.blocks) * 128 + self.filled as u128) * 8;
            self.block[self.filled] = 0x80;
            self.block[self.filled + 1..].fill(0);
            // The 16-byte length needs bytes 112..128 of the last block.
            if self.filled >= 112 {
                compress::sha512(&mut self.state, &self.block);
                self.block = [0; 128];
            }
            self.block[112..].copy_from_slice(&bits.to_be_bytes());
            compress::sha512(&mut self.state, &self.block);
            let mut digest = [0; 64];
            for (chunk, word) in digest.chunks_exact_mut(8).zip(self.state) {
                chunk.copy_from_slice(&word.to_be_bytes());
            }
            digest
        }
    }

    #[cfg(all(test, feature = "sign"))]
    mod tests {
        use super::Sha512Core;
        use crate::backend::Hmac;

        /// The padded keys go straight into the compression, so the states an HMAC keeps and
        /// clones hold no key bytes.
        #[test]
        fn hmac_state_holds_no_key_bytes() {
            let hmac = Hmac::<Sha512Core>::new(&[0xa7; 40]);
            assert!(hmac.inner.block == [0; 128] && hmac.outer.block == [0; 128]);
        }
    }

    #[derive(Clone)]
    pub(crate) struct RustCrypto<D>(D);

    impl<D, const SIZE: usize> State<SIZE> for RustCrypto<D>
    where
        D: sha2::Digest + Clone,
        sha2::digest::Output<D>: Into<[u8; SIZE]>,
    {
        fn new() -> Self {
            Self(D::new())
        }
        fn update(&mut self, input: &[u8]) {
            self.0.update(input);
        }
        fn finish(self) -> [u8; SIZE] {
            self.0.finalize().into()
        }
    }
}
