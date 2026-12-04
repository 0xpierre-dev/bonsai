//! Bonsai (ZPQ-SHA2-160), an experimental hash-based signature scheme proposed for Zcash transparent
//! outputs. See `docs/spec.md` for the full definition.
//!
//! [`verify`] needs no allocation and no standard library. [`SigningKey`] is the reference
//! signer, behind the default `sign` feature.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "sign")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod backend;
mod fors;
mod hash;
pub mod params;
#[cfg(any(target_arch = "arm", test))]
mod sha512;
#[cfg(feature = "sign")]
mod sign;
#[cfg(all(test, feature = "sign"))]
mod tests;
#[cfg(feature = "trace")]
pub mod trace;
#[cfg(not(feature = "trace"))]
mod trace;
mod verify;
mod wots;

pub use params::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{KeyMode, SigningKey};
pub use verify::verify;
