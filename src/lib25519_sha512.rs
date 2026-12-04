//! lib25519's Cortex-M4 SHA-512 compression, for 32-bit ARM signers that enable `sha512-m4-asm`.
//! `asm/README.md` records the file's source, its CC0-1.0 license and how it was prepared.
//!
//! It is about 3.8 KB of Thumb-2 code, small enough to stay in a microcontroller's flash cache.
//! On a Keystone 3 it runs a block in 46 µs against 71 µs for the compact Rust loop. It is for
//! Cortex-M4 and M7 only. A Cortex-M0 can't assemble its Thumb-2 code, and on a Cortex-M3 its
//! long multiplies take data-dependent time.
#![allow(unsafe_code)]

core::arch::global_asm!(
    include_str!("../asm/lib25519-sha512-m4nofpu.s"),
    options(raw)
);

extern "C" {
    fn crypto_hashblocks_sha512_m4nofpu_inner(
        state: *mut u8,
        blocks: *const u8,
        len: u32,
        constants: *const u64,
    ) -> i32;
}

#[repr(align(8))]
struct Aligned<const L: usize>([u8; L]);

/// Compresses one block into `state`, with the same result as `sha2::compress512`.
///
/// The assembly takes a big-endian byte state and whole blocks, so both are copied into 8-byte
/// aligned buffers first. That keeps every load aligned whatever the caller's buffers are.
pub(crate) fn compress512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut bytes = Aligned([0u8; 64]);
    for (chunk, word) in bytes.0.chunks_exact_mut(8).zip(state.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    let input = Aligned(*block);
    // SAFETY: `bytes` and `input` are valid, 8-byte aligned and exactly one state and one block
    // long, and `crate::sha512::K` holds the 80 round constants the routine reads. The routine
    // saves and restores r4-r11 and lr and uses no FPU registers.
    unsafe {
        crypto_hashblocks_sha512_m4nofpu_inner(
            bytes.0.as_mut_ptr(),
            input.0.as_ptr(),
            128,
            crate::sha512::K.as_ptr(),
        );
    }
    for (word, chunk) in state.iter_mut().zip(bytes.0.chunks_exact(8)) {
        *word = u64::from_be_bytes(chunk.try_into().expect("eight bytes"));
    }
}
