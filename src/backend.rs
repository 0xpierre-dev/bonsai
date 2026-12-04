//! Hash backends for the shared signer and verifier algorithms.
pub(crate) trait Backend {
    type Short: State<32>;
    type Long: State<64>;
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
#[cfg(not(feature = "ring-verifier"))]
pub(crate) use portable::Signer as Verifier;
#[cfg(feature = "sign")]
pub(crate) use portable::Signer;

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
    use super::{Backend, State};
    pub(crate) struct Signer;
    impl Backend for Signer {
        type Short = RustCrypto<sha2::Sha256>;
        type Long = RustCrypto<sha2::Sha512>;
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
