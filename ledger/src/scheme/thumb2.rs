//! The fixed-length hash F, using a Thumb-2 SHA-256 compression function in assembly.
use core::arch::global_asm;

// Supply ledger-app/src/crypto/sha256_thumb2.S from hardware-wallet-benchmark
// 75209fc via ZPQ_SHA256_ASM at build time.
global_asm!(
    include_str!(env!("ZPQ_SHA256_ASM")),
    ".text",
    ".thumb_func",
    ".global zpq_sha256_k",
    "zpq_sha256_k:",
    "adr.w r0, sha256_k",
    "bx lr",
    options(raw)
);

unsafe extern "C" {
    fn zpq_sha256_k() -> *const [u32; 65];
    fn sha256_compress_asm(state: *mut u32, block: *const u32, constants: *const u32);
}

#[repr(align(4))]
struct Block([u8; 64]);

#[derive(Clone, Debug)]
pub(super) struct Seeded {
    state: [u32; 8],
    constants: [u32; 65],
}

impl Seeded {
    pub(super) fn new(prefix: [u8; 64]) -> Self {
        let mut state = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        // The assembly returns its PC-relative, aligned 65-word constants table.
        let constants = unsafe { *zpq_sha256_k() };
        Self::compress(&mut state, &Block(prefix), &constants);
        Self { state, constants }
    }

    fn compress(state: &mut [u32; 8], block: &Block, constants: &[u32; 65]) {
        // Sizes and alignment match the ABI. Only the eight-word state is written.
        unsafe {
            sha256_compress_asm(
                state.as_mut_ptr(),
                block.0.as_ptr().cast(),
                constants.as_ptr(),
            )
        }
    }

    pub(super) fn f(&self, address: &[u8], value: &[u8]) -> [u8; 20] {
        let mut block = Block([0; 64]);
        block.0[..22].copy_from_slice(address);
        block.0[22..42].copy_from_slice(value);
        block.0[42] = 0x80;
        block.0[56..].copy_from_slice(&(106u64 * 8).to_be_bytes());
        let mut state = self.state;
        Self::compress(&mut state, &block, &self.constants);
        let mut output = [0; 20];
        for (bytes, word) in output.chunks_exact_mut(4).zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        output
    }
}
