//! zkVM guest: commit -> verify TPM quote -> replay and appraise IMA log -> parse
//! -> evaluate -> disclose -> commit journal.
//!
//! Everything proven is in `zkaudit_core::statement::run`; this file only wires
//! it to the zkVM's I/O and accelerated SHA-256 / P-256.

#![no_main]

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::SHA256_INIT;
use risc0_zkvm_platform::syscall::sys_sha_buffer;
use zkaudit_core::statement::{self, Crypto, GuestInput, InputHeader};

risc0_zkvm::guest::entry!(main);

/// The padding buffer every hash reuses.
///
/// `risc0_zkvm::sha::Impl::hash_bytes` allocates a fresh padding buffer and a
/// boxed digest per call. The guest's allocator never frees, so every call
/// touches new memory, and new pages cost proving cycles. Replaying an IMA log
/// takes two hashes per entry, thousands in all, and that allocation dominated
/// the replay. This does the same SHA-256 on the same accelerator
/// (`sys_sha_buffer`), with the same padding, in one buffer.
static mut SCRATCH: Vec<u32> = Vec::new();

fn sha256(bytes: &[u8]) -> [u8; 32] {
    // Message, 0x80, zero fill, 64-bit big-endian bit length: whole 64-byte blocks.
    let words = (bytes.len() + 1 + 8).div_ceil(64) * 16;
    // SAFETY: the guest is single-threaded and SCRATCH is used only here.
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(SCRATCH) };
    buf.clear();
    buf.resize(words, 0);
    // SAFETY: a u32 buffer viewed as bytes, same length in bytes.
    let padded = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), words * 4) };
    padded[..bytes.len()].copy_from_slice(bytes);
    padded[bytes.len()] = 0x80;
    padded[words * 4 - 8..].copy_from_slice(&((bytes.len() as u64) * 8).to_be_bytes());
    let mut state = [0u32; 8];
    // SAFETY: state and SHA256_INIT are 8 words; buf holds words/16 whole blocks.
    unsafe {
        sys_sha_buffer(&mut state, SHA256_INIT.as_words().as_ptr().cast(), buf.as_ptr().cast(), (words / 16) as u32);
    }
    // The accelerator keeps state words in digest byte order.
    // SAFETY: [u32; 8] and [u8; 32] have the same size and no invalid values.
    unsafe { core::mem::transmute::<[u32; 8], [u8; 32]>(state) }
}

struct GuestCrypto;

impl Crypto for GuestCrypto {
    fn sha256(&self, bytes: &[u8]) -> [u8; 32] {
        sha256(bytes)
    }

    fn verify_p256(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (VerifyingKey::from_sec1_bytes(key), Signature::from_slice(signature)) else {
            return false;
        };
        key.verify(message, &signature).is_ok()
    }

    /// Cumulative cycle count at each phase boundary, on the guest's stderr.
    fn mark(&self, phase: &'static str) {
        eprintln!("zkaudit-phase {phase} {}", env::cycle_count());
    }
}

/// A length-prefixed raw byte frame, as the host's `write_frame` writes it.
fn read_frame() -> Vec<u8> {
    let mut len: u32 = 0;
    env::read_slice(core::slice::from_mut(&mut len));
    let mut bytes = vec![0u8; len as usize];
    env::read_slice(&mut bytes);
    bytes
}

/// Input transports, selected by a leading word so the RQ6 ablation can
/// measure both with one guest image. The proven statement is identical.
const TRANSPORT_SERDE: u32 = 0;
const TRANSPORT_FRAMES: u32 = 1;

fn main() {
    let mut transport: u32 = 0;
    env::read_slice(core::slice::from_mut(&mut transport));
    let input = match transport {
        TRANSPORT_SERDE => env::read::<GuestInput>(),
        TRANSPORT_FRAMES => {
            let header: InputHeader = env::read();
            GuestInput::from_parts(header, read_frame)
        }
        other => panic!("unknown input transport {other}"),
    };
    env::commit(&statement::run(&input, &GuestCrypto));
    GuestCrypto.mark("commit-journal");
}
