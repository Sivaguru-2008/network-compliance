//! zkVM guest for fleet attestation (C5).
//!
//! Verifies one per-device proof for every device in the inventory (RISC Zero
//! proof composition: `env::verify` records an assumption the prover must
//! discharge with the device receipt), then applies `fleet::run`, which is what
//! enforces coverage of the whole inventory.

#![no_main]

use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Digest, Impl, Sha256};
use zkaudit_core::fleet::{self, FleetHeader};
use zkaudit_core::statement::Journal;

risc0_zkvm::guest::entry!(main);

fn read_frame() -> Vec<u8> {
    let mut len: u32 = 0;
    env::read_slice(core::slice::from_mut(&mut len));
    let mut bytes = vec![0u8; len as usize];
    env::read_slice(&mut bytes);
    bytes
}

fn main() {
    let header: FleetHeader = env::read();
    let device_image_id = Digest::from(header.device_image_id);

    let mut journals: Vec<Journal> = Vec::with_capacity(header.devices as usize);
    for _ in 0..header.devices {
        // The bytes are the device receipt's journal verbatim, so the
        // assumption covers exactly the journal that is then inspected.
        let journal_bytes = read_frame();
        env::verify(device_image_id, journal_bytes.as_slice()).expect("per-device proof does not verify");
        journals.push(risc0_zkvm::serde::from_slice(&journal_bytes).expect("per-device journal does not decode"));
    }

    let sha256 = |bytes: &[u8]| {
        let mut out = [0u8; 32];
        out.copy_from_slice(Impl::hash_bytes(bytes).as_bytes());
        out
    };
    match fleet::run(&header, &journals, &sha256) {
        Ok(journal) => env::commit(&journal),
        Err(error) => panic!("fleet statement rejected: {}", error.0),
    }
}
