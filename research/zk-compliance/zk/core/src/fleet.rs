//! Fleet attestation (C5): one proof covering every device in an inventory.
//!
//! A per-device proof answers "is this device compliant?". An operator with a
//! thousand routers could answer it only for the compliant ones, so the fleet
//! statement adds coverage (threat T4):
//!
//! * the verifier publishes an **inventory root** `ρ`, a Merkle root over
//!   leaves `SHA-256(Dom_leaf ‖ pk_AK)`, one per enrolled device, sorted by key;
//! * the fleet proof carries one verified per-device proof for each device, in
//!   ascending key order, and recomputes `ρ` from the attestation keys in the
//!   member journals.
//!
//! Recomputing the root is what makes omission impossible: drop a device, or
//! swap in one that is not enrolled, and the root no longer matches, so no proof
//! exists. Ascending order also rules out padding the fleet with duplicates.
//!
//! Every public parameter of a member proof that changes what "compliant"
//! means must be pinned across members, or the prover picks the weakest one per
//! device. There are four: the rule pack `H(R)`, the disclosure policy `D`, the
//! golden software policy `H(P_golden)`, and the freshness window `W`. The fleet
//! public statement is therefore `(ρ, k, H(R), H(P_golden), D, W)`.
//!
//! Each device must disclose a [`Disclosure::Threshold`] bit (its own minimum
//! disclosure), and the fleet journal reveals either one bit for the whole fleet
//! or the number of compliant devices, per [`FleetPolicy`].
//!
//! The leaf commits to the attestation key alone because the AK is the device's
//! only key in the relation; the per-device ECDSA key `pk_d` was removed
//! (DECISIONS.md, D1), and with it the `pk_d`/`pk_AK` pairing.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::statement::{Disclosure, Journal, Policy};

/// Domain separators keep leaf hashes from being read as internal nodes, and
/// fleet leaves from being confused with any other hash in the system.
pub const LEAF_DOMAIN: &[u8] = b"zkNetAudit/fleet-leaf/v2";
const NODE_TAG: u8 = 0x01;

/// How much the fleet proof discloses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetPolicy {
    /// One bit: every enrolled device is compliant.
    AllSatisfied,
    /// How many of the enrolled devices are compliant.
    CountSatisfied,
}

/// Public inputs of the fleet statement, written by the host.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FleetHeader {
    /// Image ID of the per-device guest whose proofs are being aggregated.
    pub device_image_id: [u32; 8],
    pub rulepack_sha256: [u8; 32],
    /// The golden software policy every member's IMA log was appraised against.
    pub golden_policy_sha256: [u8; 32],
    pub inventory_root: [u8; 32],
    /// Device exports must be quoted within this window (unix seconds).
    pub window: (u64, u64),
    pub policy: FleetPolicy,
    /// The per-device policy every member proof must have used.
    ///
    /// Without this the fleet statement would be vacuous: a prover could prove
    /// each device against `Threshold { min_pass_percent: 0, critical: [] }`,
    /// which nothing can fail, and still obtain an honest-looking "all
    /// satisfied" fleet proof.
    pub device_policy: Policy,
    pub devices: u32,
}

/// What a fleet proof reveals: `(ρ, k, H(R), H(P_golden), D, W)` and the result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetJournal {
    pub device_image_id: [u32; 8],
    pub rulepack_sha256: [u8; 32],
    pub golden_policy_sha256: [u8; 32],
    pub inventory_root: [u8; 32],
    pub window: (u64, u64),
    /// The per-device policy the member proofs were held to; a verifier must
    /// check this is the standard it asked for.
    pub device_policy: Policy,
    pub devices: u32,
    pub all_satisfied: bool,
    /// Disclosed only under [`FleetPolicy::CountSatisfied`], else `None`.
    pub satisfied: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetError(pub String);

/// `SHA-256(Dom_leaf ‖ pk_AK)`.
pub fn leaf(ak_key: &[u8], sha256: &impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(LEAF_DOMAIN.len() + ak_key.len());
    preimage.extend_from_slice(LEAF_DOMAIN);
    preimage.extend_from_slice(ak_key);
    sha256(&preimage)
}

/// Merkle root over the leaves of the given attestation keys, which must
/// already be sorted and distinct.
pub fn inventory_root(ak_keys: &[Vec<u8>], sha256: &impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = ak_keys.iter().map(|key| leaf(key, sha256)).collect();
    if level.is_empty() {
        return sha256(LEAF_DOMAIN);
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 1 {
                // Odd node is promoted unchanged; with a fixed device count and
                // sorted keys this stays collision-free.
                next.push(pair[0]);
                continue;
            }
            let mut node = Vec::with_capacity(65);
            node.push(NODE_TAG);
            node.extend_from_slice(&pair[0]);
            node.extend_from_slice(&pair[1]);
            next.push(sha256(&node));
        }
        level = next;
    }
    level[0]
}

/// Check the verified per-device journals against the fleet statement.
///
/// The caller (the guest) must already have verified each journal's proof; this
/// function decides what the journals are allowed to mean.
pub fn run(
    header: &FleetHeader,
    journals: &[Journal],
    sha256: &impl Fn(&[u8]) -> [u8; 32],
) -> Result<FleetJournal, FleetError> {
    if journals.len() as u32 != header.devices || journals.is_empty() {
        return Err(FleetError("device count does not match the header".into()));
    }

    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(journals.len());
    let mut satisfied = 0u32;
    for journal in journals {
        if journal.rulepack_sha256 != header.rulepack_sha256 {
            return Err(FleetError("a device was audited against a different rule pack".into()));
        }
        let device = journal.device.as_ref().ok_or_else(|| FleetError("device proof is not bound to a device".into()))?;
        if device.golden_policy_sha256 != header.golden_policy_sha256 {
            return Err(FleetError("a device was appraised against a different golden policy".into()));
        }
        if device.timestamp < header.window.0 || device.timestamp > header.window.1 {
            return Err(FleetError("a device export falls outside the freshness window".into()));
        }
        if journal.policy != header.device_policy {
            return Err(FleetError("a device was audited under a different policy than the fleet requires".into()));
        }
        match journal.disclosure {
            Disclosure::Threshold { satisfied: ok } => satisfied += u32::from(ok),
            _ => return Err(FleetError("fleet aggregation requires per-device threshold disclosure".into())),
        }
        if let Some(previous) = keys.last() {
            if device.ak_key.as_slice() <= previous.as_slice() {
                return Err(FleetError("attestation keys are not in strictly ascending order".into()));
            }
        }
        keys.push(device.ak_key.clone());
    }

    if inventory_root(&keys, sha256) != header.inventory_root {
        return Err(FleetError("device set does not match the published inventory root".into()));
    }

    let all_satisfied = satisfied == header.devices;
    if header.policy == FleetPolicy::AllSatisfied && !all_satisfied {
        return Err(FleetError("not every enrolled device is compliant".into()));
    }
    Ok(FleetJournal {
        device_image_id: header.device_image_id,
        rulepack_sha256: header.rulepack_sha256,
        golden_policy_sha256: header.golden_policy_sha256,
        inventory_root: header.inventory_root,
        window: header.window,
        device_policy: header.device_policy.clone(),
        devices: header.devices,
        all_satisfied,
        satisfied: match header.policy {
            FleetPolicy::AllSatisfied => None,
            FleetPolicy::CountSatisfied => Some(satisfied),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::{DeviceClaim, Policy};
    use alloc::vec;

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        // Test-only hash: distinct, order-sensitive, and enough to detect the
        // structural errors these tests are about.
        let mut out = [0u8; 32];
        for (i, byte) in bytes.iter().enumerate() {
            out[i % 32] = out[i % 32].rotate_left(3) ^ byte.wrapping_add(i as u8);
        }
        out
    }

    const GOLDEN: [u8; 32] = [5; 32];

    fn journal(key: &[u8], satisfied: bool, timestamp: u64) -> Journal {
        Journal {
            rulepack_sha256: [7; 32],
            config_commitment: [0; 32],
            device: Some(DeviceClaim { golden_policy_sha256: GOLDEN, ak_key: key.to_vec(), nonce: [1; 32], timestamp }),
            policy: required_policy(),
            disclosure: Disclosure::Threshold { satisfied },
        }
    }

    fn header(keys: &[&[u8]], policy: FleetPolicy) -> FleetHeader {
        let owned: Vec<Vec<u8>> = keys.iter().map(|k| k.to_vec()).collect();
        FleetHeader {
            device_image_id: [9; 8],
            rulepack_sha256: [7; 32],
            golden_policy_sha256: GOLDEN,
            inventory_root: inventory_root(&owned, &sha256),
            window: (100, 200),
            policy,
            device_policy: required_policy(),
            devices: keys.len() as u32,
        }
    }

    /// The per-device standard the fleet demands.
    fn required_policy() -> Policy {
        Policy::Threshold { min_pass_percent: 80, critical: vec!["high".into()] }
    }

    #[test]
    fn a_compliant_fleet_proves() {
        let keys: [&[u8]; 3] = [b"aaa", b"bbb", b"ccc"];
        let journals: Vec<Journal> = keys.iter().map(|k| journal(k, true, 150)).collect();
        let out = run(&header(&keys, FleetPolicy::CountSatisfied), &journals, &sha256).unwrap();
        assert_eq!((out.devices, out.satisfied, out.all_satisfied), (3, Some(3), true));
        assert_eq!(out.golden_policy_sha256, GOLDEN);
    }

    #[test]
    fn omitting_a_device_breaks_the_inventory_root() {
        let enrolled: [&[u8]; 3] = [b"aaa", b"bbb", b"ccc"];
        let mut header = header(&enrolled, FleetPolicy::CountSatisfied);
        header.devices = 2; // T4: show only the two compliant devices
        let journals = vec![journal(b"aaa", true, 150), journal(b"bbb", true, 150)];
        assert!(run(&header, &journals, &sha256).is_err());
    }

    #[test]
    fn duplicates_and_disorder_are_rejected() {
        let keys: [&[u8]; 2] = [b"aaa", b"bbb"];
        let h = header(&keys, FleetPolicy::CountSatisfied);
        assert!(run(&h, &[journal(b"aaa", true, 150), journal(b"aaa", true, 150)], &sha256).is_err());
        assert!(run(&h, &[journal(b"bbb", true, 150), journal(b"aaa", true, 150)], &sha256).is_err());
    }

    #[test]
    fn substituting_an_unenrolled_attestation_key_is_rejected() {
        // Task 2(b) after D1: the AK is the device's only key, so "an AK not
        // paired with its device in the inventory" is an AK not in the tree.
        let enrolled: [&[u8]; 2] = [b"aaa", b"bbb"];
        let h = header(&enrolled, FleetPolicy::CountSatisfied);
        let err = run(&h, &[journal(b"aaa", true, 150), journal(b"bbz", true, 150)], &sha256).unwrap_err();
        assert!(err.0.contains("inventory root"));
    }

    #[test]
    fn a_member_under_a_different_golden_policy_is_rejected() {
        // Task 2(a): the same unconstrained-parameter bug as device_policy. A
        // member appraised against a laxer software policy must not count.
        let keys: [&[u8]; 2] = [b"aaa", b"bbb"];
        let mut lax = journal(b"bbb", true, 150);
        lax.device.as_mut().unwrap().golden_policy_sha256 = [6; 32];
        let err = run(&header(&keys, FleetPolicy::AllSatisfied), &[journal(b"aaa", true, 150), lax], &sha256).unwrap_err();
        assert!(err.0.contains("golden policy"));
    }

    #[test]
    fn a_device_proved_under_a_weaker_policy_is_rejected() {
        // Without this check the fleet statement is vacuous: `threshold:0` with
        // no critical controls is satisfied by every device.
        let keys: [&[u8]; 1] = [b"aaa"];
        let mut weak = journal(b"aaa", true, 150);
        weak.policy = Policy::Threshold { min_pass_percent: 0, critical: vec![] };
        assert!(run(&header(&keys, FleetPolicy::AllSatisfied), &[weak], &sha256).is_err());
    }

    #[test]
    fn stale_export_or_wrong_pack_is_rejected() {
        let keys: [&[u8]; 1] = [b"aaa"];
        let h = header(&keys, FleetPolicy::CountSatisfied);
        assert!(run(&h, &[journal(b"aaa", true, 99)], &sha256).is_err());
        let mut wrong = journal(b"aaa", true, 150);
        wrong.rulepack_sha256 = [8; 32];
        assert!(run(&h, &[wrong], &sha256).is_err());
    }

    #[test]
    fn all_satisfied_policy_hides_the_count_and_refuses_a_bad_fleet() {
        let keys: [&[u8]; 2] = [b"aaa", b"bbb"];
        let h = header(&keys, FleetPolicy::AllSatisfied);
        let good = run(&h, &[journal(b"aaa", true, 150), journal(b"bbb", true, 150)], &sha256).unwrap();
        assert_eq!((good.all_satisfied, good.satisfied), (true, None));
        assert!(run(&h, &[journal(b"aaa", true, 150), journal(b"bbb", false, 150)], &sha256).is_err());
    }
}
