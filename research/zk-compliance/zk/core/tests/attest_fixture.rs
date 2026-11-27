//! Task 1 acceptance: the in-proof relation against a real quote and a real log.
//!
//! The fixture in `tests/fixtures/attest/` was exported from the testbed VM
//! (nos/vm/) by the measured exporter: a TPMS_ATTEST and TPMT_SIGNATURE from
//! the VM's TPM 2.0 (swtpm), the VM's own post-boot IMA measurement list, the
//! FRRouting running config it attests, and the golden policy built from a
//! *different* (reference) boot of the same image. `nos/vm/export_fixture.sh`
//! regenerates it.
//!
//! The statement is run natively with real SHA-256 and P-256 -- the same code
//! the zkVM guest runs. One honest run must be accepted; each tampering must be
//! rejected, by the check named in the expected panic message.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use zkaudit_core::eval::RulePack;
use zkaudit_core::ima::{self, GoldenPolicy};
use zkaudit_core::statement::{self, Crypto, DeviceEvidence, EvidenceHeader, GuestInput, Policy};
use zkaudit_core::{rulepack, tpm};

struct RealCrypto;

impl Crypto for RealCrypto {
    fn sha256(&self, bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }
    fn verify_p256(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (VerifyingKey::from_sec1_bytes(key), Signature::from_slice(signature)) else {
            return false;
        };
        key.verify(message, &signature).is_ok()
    }
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/attest")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The honest input, exactly as the host's `--evidence` loader builds it.
fn honest() -> GuestInput {
    let json: serde_json::Value = serde_json::from_slice(&fs::read(dir().join("evidence.json")).unwrap()).unwrap();
    let text = |k: &str| json[k].as_str().unwrap().to_owned();
    let pack_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../reference/rulepack_cis_cisco_ios.json");
    let pack: RulePack = serde_json::from_slice(&fs::read(pack_path).unwrap()).unwrap();
    GuestInput {
        rulepack: rulepack::compile(&pack).unwrap(),
        config: fs::read(dir().join("running.conf")).unwrap(),
        salt: unhex(&text("salt")).try_into().unwrap(),
        policy: Policy::Threshold { min_pass_percent: 60, critical: vec!["high".into()] },
        evidence: Some(DeviceEvidence {
            header: EvidenceHeader {
                ak_key: unhex(&text("ak_key")),
                nonce: unhex(&text("nonce")).try_into().unwrap(),
                timestamp: json["timestamp"].as_u64().unwrap(),
                quote_signature: tpm::ecdsa_signature_rs(&unhex(&text("signature"))).unwrap().to_vec(),
                ima_digest_len: json["ima_digest_len"].as_u64().unwrap() as u32,
            },
            attest: unhex(&text("attest")),
            ima_log: fs::read(dir().join(text("ima_log"))).unwrap(),
            golden_policy: fs::read(dir().join(text("golden_policy"))).unwrap(),
        }),
    }
}

/// Run the statement; `Err(message)` if it refused (panicked).
fn run(input: &GuestInput) -> Result<statement::Journal, String> {
    catch_unwind(AssertUnwindSafe(|| statement::run(input, &RealCrypto))).map_err(|e| {
        e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default()
    })
}

fn evidence(input: &mut GuestInput) -> &mut DeviceEvidence {
    input.evidence.as_mut().unwrap()
}

#[test]
fn honest_vm_evidence_is_accepted() {
    let input = honest();
    let journal = run(&input).expect("honest evidence must verify");
    let claim = journal.device.unwrap();
    let e = input.evidence.as_ref().unwrap();
    assert_eq!(claim.ak_key, e.header.ak_key);
    assert_eq!(claim.golden_policy_sha256, RealCrypto.sha256(&e.golden_policy));
    // A realistic post-boot log, not a toy one.
    let entries = ima::parse_log(&e.ima_log, e.header.ima_digest_len as usize).unwrap();
    assert!(entries.len() > 100, "only {} IMA entries", entries.len());
}

#[test]
fn tampered_extra_data_is_rejected() {
    // Rewrite extraData inside the signed TPMS_ATTEST: the AK signature breaks.
    let mut input = honest();
    let at = {
        let attest = &evidence(&mut input).attest;
        let signer = u16::from_be_bytes([attest[6], attest[7]]) as usize;
        8 + signer + 2
    };
    evidence(&mut input).attest[at] ^= 1;
    let err = run(&input).unwrap_err();
    assert!(err.contains("AK signature does not verify"), "{err}");
}

#[test]
fn a_validly_signed_quote_over_another_commitment_is_rejected() {
    // The quote is genuine, but q was computed over a different config (the
    // forged-com shape): extraData != q for the config actually proved.
    let mut input = honest();
    input.config.extend_from_slice(b"aaa new-model\n");
    let err = run(&input).unwrap_err();
    assert!(err.contains("extraData is not q"), "{err}");
    // Same with the salt: com binds it.
    let mut input = honest();
    input.salt[0] ^= 1;
    assert!(run(&input).unwrap_err().contains("extraData is not q"));
}

#[test]
fn tampered_log_entry_is_rejected() {
    // Flip one byte of the last entry's file-name field: every digest is still
    // allowlisted, but the entry's template hash changes, so the replay misses.
    let mut input = honest();
    let e = evidence(&mut input);
    let len = e.ima_log.len();
    e.ima_log[len - 2] ^= 0x20;
    let err = run(&input).unwrap_err();
    assert!(err.contains("replayed PCR 10 does not match the quote"), "{err}");
}

#[test]
fn log_pcr_mismatch_is_rejected() {
    // Drop the last entry (what a prover hiding one late exec would do).
    let mut input = honest();
    let e = evidence(&mut input);
    let entries = ima::parse_log(&e.ima_log, 20).unwrap();
    let last = entries.last().unwrap();
    let last_len = 4 + 20 + 4 + last.template_name.len() + 4 + last.template_data.len();
    let keep = e.ima_log.len() - last_len;
    e.ima_log.truncate(keep);
    let err = run(&input).unwrap_err();
    assert!(err.contains("replayed PCR 10 does not match the quote"), "{err}");
}

#[test]
fn an_entry_not_in_the_golden_policy_is_rejected() {
    // Remove one measured binary from the allowlist: that binary is now
    // unapproved software on the device.
    let mut input = honest();
    let e = evidence(&mut input);
    let mut golden = GoldenPolicy::decode(&e.golden_policy).unwrap();
    let entries = ima::parse_log(&e.ima_log, 20).unwrap();
    let victim = entries
        .iter()
        .map(|x| x.digest)
        .find(|d| !golden.mac_policy.contains(d) && !golden.exporter.contains(d) && !golden.reload.contains(d))
        .unwrap();
    golden.allowed.retain(|d| *d != victim);
    e.golden_policy = golden.encode();
    let err = run(&input).unwrap_err();
    assert!(err.contains("NotInPolicy"), "{err}");
}

#[test]
fn quote_metadata_never_reaches_the_journal() {
    let input = honest();
    let journal = run(&input).unwrap();
    // Structural: DeviceClaim has no field that could hold them. Byte-level: no
    // 8-byte window of clockInfo or firmwareVersion occurs in the encoding.
    let encoded = postcard::to_allocvec(&journal).unwrap();
    let attest = &input.evidence.as_ref().unwrap().attest;
    // clockInfo (17 bytes) and firmwareVersion (8 bytes) follow extraData.
    let signer = u16::from_be_bytes([attest[6], attest[7]]) as usize;
    let extra = u16::from_be_bytes([attest[8 + signer], attest[9 + signer]]) as usize;
    let meta = &attest[10 + signer + extra..10 + signer + extra + 25];
    assert!(!encoded.windows(8).any(|w| meta.windows(8).any(|m| m == w)));
}
