//! The statement the zkVM proves, and the disclosure policies (C3, C4).
//!
//! This is relation (1)-(7) of the paper, section 3.5. Given a private config
//! `C` and salt `s`, and a rule pack `R` and policy `D` the verifier checks
//! against the journal, the guest proves
//!
//! ```text
//!   rp  = SHA-256(R)                                   -- compiled form, see rulepack.rs
//!   com = SHA-256(Dom_c ‖ s ‖ SHA-256(C))              -- hiding (salt), binding (CR hash)
//!   out = D(E(R, P_v(C)))
//! ```
//!
//! and nothing else about the config. With [`DeviceEvidence`] (provenance level
//! L1) it also proves that a TPM whose attestation key is `pk_AK` quoted
//! exactly this commitment from a device whose measured software satisfies the
//! golden policy:
//!
//! ```text
//!   q = SHA-256(Dom_q ‖ N ‖ t ‖ com)
//!   Quote.Vfy(pk_AK, PCR10, q, quote_AK)       -- AK signature over TPMS_ATTEST, extraData == q
//!   IMA.Appraise(L_IMA, PCR10, H(P_golden))    -- replay L_IMA to PCR10, check every entry
//! ```
//!
//! The journal carries `(rp, com, D, out)` and, at L1,
//! `(H(P_golden), pk_AK, N, t)`. The quote, its metadata (`clockInfo`,
//! `firmwareVersion`), the IMA log and the golden policy itself stay private.
//!
//! There is no separate device signature: `com` is computed by the measured
//! exporter and bound by the AK quote, so a signature by a second device key
//! over `SHA-256(C)` added nothing (DECISIONS.md, D1).
//!
//! Hashing and signature verification are parameters ([`Crypto`]) so the guest
//! can use the zkVM's accelerated implementations while the host computes the
//! same journal natively.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::eval::{self, RulePack, Verdict};
use crate::ios::ParseError;
use crate::model::Baseline;
use crate::{ima, ios, junos, rulepack, tpm};

/// Domain separator for the config commitment.
pub const COMMITMENT_DOMAIN: &[u8] = b"zkNetAudit/config-commitment/v1";
/// Domain separator for the TPM quote's qualifying data.
pub const QUOTE_DOMAIN: &[u8] = b"zkNetAudit/quote-qualifying-data/v1";

/// The cryptography the statement needs, supplied by guest or host.
pub trait Crypto {
    fn sha256(&self, bytes: &[u8]) -> [u8; 32];
    /// ECDSA P-256 over SHA-256: `key` is SEC1-encoded, `signature` is the
    /// 64-byte fixed-size `r ‖ s` encoding.
    fn verify_p256(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool;
    /// Profiling hook, called as each phase of [`run`] ends. The guest reports
    /// the zkVM cycle counter here (RQ6); it has no effect on the journal.
    fn mark(&self, _phase: &'static str) {}
}

/// What the device's measured exporter hands the prover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEvidence {
    pub header: EvidenceHeader,
    /// The `TPMS_ATTEST` bytes the AK signed.
    pub attest: Vec<u8>,
    /// `binary_runtime_measurements`, as read from securityfs.
    pub ima_log: Vec<u8>,
    /// The encoded [`ima::GoldenPolicy`].
    pub golden_policy: Vec<u8>,
}

/// The small, fixed-size part of [`DeviceEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceHeader {
    /// SEC1-encoded P-256 attestation-key public key.
    pub ak_key: Vec<u8>,
    /// Verifier-issued freshness challenge.
    pub nonce: [u8; 32],
    /// Export time as the device reports it, seconds since the Unix epoch.
    pub timestamp: u64,
    /// The AK's ECDSA signature over `attest`, as fixed-size `r ‖ s`.
    pub quote_signature: Vec<u8>,
    /// Width of the logged template digest: 20 (legacy list) or 32 (`_sha256` list).
    pub ima_digest_len: u32,
}

/// The public part of an attestation, as it appears in the journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceClaim {
    pub golden_policy_sha256: [u8; 32],
    pub ak_key: Vec<u8>,
    pub nonce: [u8; 32],
    pub timestamp: u64,
}

/// `q = SHA-256(Dom_q ‖ N ‖ t ‖ com)`, the quote's qualifying data.
pub fn qualifying_data(crypto: &impl Crypto, commitment: &[u8; 32], nonce: &[u8; 32], timestamp: u64) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(QUOTE_DOMAIN.len() + 32 + 8 + 32);
    preimage.extend_from_slice(QUOTE_DOMAIN);
    preimage.extend_from_slice(nonce);
    preimage.extend_from_slice(&timestamp.to_be_bytes());
    preimage.extend_from_slice(commitment);
    crypto.sha256(&preimage)
}

/// `com = SHA-256(Dom_c ‖ s ‖ SHA-256(C))`.
pub fn commitment(crypto: &impl Crypto, salt: &[u8; 32], config: &[u8]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(COMMITMENT_DOMAIN.len() + 64);
    preimage.extend_from_slice(COMMITMENT_DOMAIN);
    preimage.extend_from_slice(salt);
    preimage.extend_from_slice(&crypto.sha256(config));
    crypto.sha256(&preimage)
}

/// How much of the verdict vector the verifier may learn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Policy {
    /// Every control's verdict: today's report, minus the config.
    Full,
    /// Only how many controls landed in each verdict.
    Counts,
    /// One bit: every rule whose severity is in `critical` PASSes, and at
    /// least `min_pass_percent` of all rules PASS. NEEDS_REVIEW is not a PASS.
    Threshold { min_pass_percent: u8, critical: Vec<String> },
}

/// What the journal reveals, as chosen by the [`Policy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Disclosure {
    /// The config could not be parsed; a verifier must treat this as non-compliant.
    Unauditable,
    Full(Vec<(String, Verdict)>),
    Counts { pass: u32, fail: u32, needs_review: u32, unsupported: u32 },
    Threshold { satisfied: bool },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuestInput {
    pub rulepack: Vec<u8>,
    pub config: Vec<u8>,
    pub salt: [u8; 32],
    pub policy: Policy,
    /// `None` is provenance level L0: the proof binds verdicts to a committed
    /// config but not to any device.
    pub evidence: Option<DeviceEvidence>,
}

/// Everything in a [`GuestInput`] except the large byte strings.
///
/// Transport only (RQ6): the zkVM's serde codec widens every byte of a
/// `Vec<u8>` to a 32-bit word, so the rule pack, the config and, at L1, the
/// attest, IMA log and golden policy travel as raw length-prefixed frames
/// after this header instead, in that order.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InputHeader {
    pub salt: [u8; 32],
    pub policy: Policy,
    pub evidence: Option<EvidenceHeader>,
}

impl GuestInput {
    pub fn header(&self) -> InputHeader {
        InputHeader {
            salt: self.salt,
            policy: self.policy.clone(),
            evidence: self.evidence.as_ref().map(|e| e.header.clone()),
        }
    }

    /// The raw frames that follow the header, in transport order.
    pub fn frames(&self) -> Vec<&[u8]> {
        let mut frames = Vec::from([self.rulepack.as_slice(), self.config.as_slice()]);
        if let Some(e) = &self.evidence {
            frames.extend([e.attest.as_slice(), e.ima_log.as_slice(), e.golden_policy.as_slice()]);
        }
        frames
    }

    /// Reassemble from a header and a frame reader, called once per frame in order.
    pub fn from_parts(header: InputHeader, mut next_frame: impl FnMut() -> Vec<u8>) -> Self {
        let rulepack = next_frame();
        let config = next_frame();
        let evidence = header.evidence.map(|h| DeviceEvidence {
            header: h,
            attest: next_frame(),
            ima_log: next_frame(),
            golden_policy: next_frame(),
        });
        GuestInput { rulepack, config, salt: header.salt, policy: header.policy, evidence }
    }
}

/// The public output of a proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub rulepack_sha256: [u8; 32],
    pub config_commitment: [u8; 32],
    pub device: Option<DeviceClaim>,
    pub policy: Policy,
    pub disclosure: Disclosure,
}

/// Relations (3)-(6): check the quote and the IMA log, return the public claim.
///
/// Panics -- so that no proof exists -- on any failure. The messages name the
/// check so the attack tests can tell which one fired.
pub fn attest(evidence: &DeviceEvidence, commitment: &[u8; 32], crypto: &impl Crypto) -> DeviceClaim {
    let h = &evidence.header;
    let q = qualifying_data(crypto, commitment, &h.nonce, h.timestamp);
    let quote = tpm::parse_quote(&evidence.attest).unwrap_or_else(|e| panic!("quote rejected: {e}"));
    assert!(
        crypto.verify_p256(&h.ak_key, &evidence.attest, &h.quote_signature),
        "quote rejected: AK signature does not verify"
    );
    assert!(quote.extra_data.as_slice() == q.as_slice(), "quote rejected: extraData is not q");
    crypto.mark("quote");

    let golden_policy_sha256 = crypto.sha256(&evidence.golden_policy);
    let golden =
        ima::GoldenPolicy::decode(&evidence.golden_policy).unwrap_or_else(|e| panic!("golden policy rejected: {e}"));
    crypto.mark("ima:golden");
    let sha = |b: &[u8]| crypto.sha256(b);
    let pcr10 = ima::appraise(&evidence.ima_log, h.ima_digest_len as usize, &golden, &sha)
        .unwrap_or_else(|r| panic!("IMA appraisal rejected: {r:?}"));
    assert!(
        crypto.sha256(&pcr10).as_slice() == quote.pcr_digest.as_slice(),
        "IMA appraisal rejected: replayed PCR 10 does not match the quote"
    );
    crypto.mark("ima");

    DeviceClaim { golden_policy_sha256, ak_key: h.ak_key.clone(), nonce: h.nonce, timestamp: h.timestamp }
}

/// Run the statement. Panics, so that no proof exists, when the evidence does
/// not verify or the rule pack is malformed. Those inputs come from the device
/// and the verifier, and a proof must never paper over them.
pub fn run(input: &GuestInput, crypto: &impl Crypto) -> Journal {
    crypto.mark("input");
    let rulepack_sha256 = crypto.sha256(&input.rulepack);
    let config_commitment = commitment(crypto, &input.salt, &input.config);
    crypto.mark("commit");

    let device = input.evidence.as_ref().map(|evidence| attest(evidence, &config_commitment, crypto));

    let pack: RulePack = rulepack::decode(&input.rulepack).expect("rule pack is not a compiled rule pack");
    crypto.mark("rulepack");
    let text = String::from_utf8_lossy(&input.config);
    crypto.mark("parse:utf8");
    let disclosure = match parse_for(&pack.platform, &text, &|phase| crypto.mark(phase)) {
        Err(_) => {
            crypto.mark("parse");
            Disclosure::Unauditable
        }
        Ok(baseline) => {
            crypto.mark("parse");
            let verdicts = eval::evaluate(&pack, &baseline).expect("rule evaluation failed");
            let disclosure = disclose(&input.policy, &pack, &verdicts);
            crypto.mark("evaluate");
            disclosure
        }
    };

    Journal { rulepack_sha256, config_commitment, device, policy: input.policy.clone(), disclosure }
}

/// The in-proof parser for a rule pack's platform.
///
/// The platform travels inside the rule pack, whose hash is a public input, so
/// the prover cannot choose a more forgiving parser than the verifier expects.
pub fn parse_for(platform: &str, text: &str, mark: &dyn Fn(&'static str)) -> Result<Baseline, ParseError> {
    match platform {
        "cisco_ios" => ios::parse_profiled(text, mark),
        "juniper_junos" => junos::parse_profiled(text, mark),
        other => panic!("no in-proof parser for platform {other:?}"),
    }
}

/// Apply a disclosure policy to a verdict vector (in rule-pack order).
pub fn disclose(policy: &Policy, pack: &RulePack, verdicts: &[Verdict]) -> Disclosure {
    let count = |v: Verdict| verdicts.iter().filter(|x| **x == v).count() as u32;
    match policy {
        Policy::Full => Disclosure::Full(pack.rules.iter().map(|r| r.id.clone()).zip(verdicts.iter().copied()).collect()),
        Policy::Counts => Disclosure::Counts {
            pass: count(Verdict::Pass),
            fail: count(Verdict::Fail),
            needs_review: count(Verdict::NeedsReview),
            unsupported: count(Verdict::Unsupported),
        },
        Policy::Threshold { min_pass_percent, critical } => {
            let critical_pass = pack
                .rules
                .iter()
                .zip(verdicts)
                .filter(|(rule, _)| critical.iter().any(|s| *s == rule.severity))
                .all(|(_, verdict)| *verdict == Verdict::Pass);
            let enough = u64::from(count(Verdict::Pass)) * 100 >= u64::from(*min_pass_percent) * verdicts.len() as u64;
            Disclosure::Threshold { satisfied: critical_pass && enough }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pack() -> RulePack {
        serde_json::from_value(serde_json::json!({
            "framework": "T", "framework_version": "1", "platform": "cisco_ios",
            "rules": [
                {"id": "A", "severity": "high", "condition": {"field": "aaa_enabled", "operator": "is_true"}},
                {"id": "B", "severity": "low", "condition": {"field": "aaa_enabled", "operator": "is_true"}}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn threshold_never_counts_review_as_pass() {
        let p = pack();
        let policy = Policy::Threshold { min_pass_percent: 50, critical: vec!["high".into()] };
        assert_eq!(disclose(&policy, &p, &[Verdict::Pass, Verdict::Fail]), Disclosure::Threshold { satisfied: true });
        assert_eq!(disclose(&policy, &p, &[Verdict::NeedsReview, Verdict::Pass]), Disclosure::Threshold { satisfied: false });
    }

    /// Toy crypto: a weak mixing "hash", and a "signature" that is valid iff it
    /// equals the hash of key ‖ message. Enough to test the statement logic;
    /// `tests/tpm_fixture.rs` runs the same checks with real SHA-256 and P-256
    /// against a quote from a real (software) TPM.
    struct FakeCrypto;

    impl Crypto for FakeCrypto {
        fn sha256(&self, bytes: &[u8]) -> [u8; 32] {
            crate::ima::tests::h(bytes)
        }
        fn verify_p256(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
            signature == fake_sign(key, message)
        }
    }

    fn fake_sign(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut keyed = key.to_vec();
        keyed.extend_from_slice(message);
        FakeCrypto.sha256(&keyed).to_vec()
    }

    fn input() -> GuestInput {
        let rulepack = rulepack::compile(&pack()).unwrap();
        GuestInput { rulepack, config: b"hostname R1\n".to_vec(), salt: [1; 32], policy: Policy::Counts, evidence: None }
    }

    const POLICY_LOAD: [u8; 32] = [3; 32];
    const EXPORTER: [u8; 32] = [4; 32];

    fn golden() -> Vec<u8> {
        ima::GoldenPolicy {
            allowed: vec![[1; 32], POLICY_LOAD, EXPORTER],
            mac_policy: vec![POLICY_LOAD],
            exporter: vec![EXPORTER],
            reload: vec![],
        }
        .encode()
    }

    /// What an honest exporter produces for `input`: a log, a PCR 10 extended
    /// with it, and an AK quote over that PCR with extraData = q.
    fn evidence(input: &GuestInput, key: &[u8]) -> DeviceEvidence {
        let log: Vec<u8> =
            [[1; 32], POLICY_LOAD, EXPORTER].iter().flat_map(|d| ima::tests::entry(*d, b"/bin/x")).collect();
        let golden = golden();
        let decoded = ima::GoldenPolicy::decode(&golden).unwrap();
        let pcr = ima::appraise(&log, 20, &decoded, &|b| FakeCrypto.sha256(b)).unwrap();
        let com = commitment(&FakeCrypto, &input.salt, &input.config);
        let q = qualifying_data(&FakeCrypto, &com, &[7; 32], 1_700_000_000);
        let attest = tpm::tests::quote_bytes(&q, &FakeCrypto.sha256(&pcr), &tpm::PCR10_SELECT);
        DeviceEvidence {
            header: EvidenceHeader {
                ak_key: key.to_vec(),
                nonce: [7; 32],
                timestamp: 1_700_000_000,
                quote_signature: fake_sign(key, &attest),
                ima_digest_len: 20,
            },
            attest,
            ima_log: log,
            golden_policy: golden,
        }
    }

    #[test]
    fn commitment_depends_on_salt() {
        let mut input = input();
        let first = run(&input, &FakeCrypto);
        input.salt = [2; 32];
        assert_ne!(first.config_commitment, run(&input, &FakeCrypto).config_commitment);
    }

    #[test]
    fn attested_config_is_bound_to_the_ak_and_golden_policy() {
        let mut input = input();
        input.evidence = Some(evidence(&input, b"ak-A"));
        let device = run(&input, &FakeCrypto).device.unwrap();
        assert_eq!(device.ak_key, b"ak-A");
        assert_eq!(device.golden_policy_sha256, FakeCrypto.sha256(&golden()));
    }

    #[test]
    fn frames_round_trip() {
        let mut input = input();
        input.evidence = Some(evidence(&input, b"ak-A"));
        let mut frames = input.frames().into_iter().map(<[u8]>::to_vec);
        let back = GuestInput::from_parts(input.header(), || frames.next().unwrap());
        assert_eq!(back.evidence, input.evidence);
        assert_eq!((back.rulepack, back.config), (input.rulepack, input.config));
    }

    #[test]
    #[should_panic(expected = "quote rejected: extraData is not q")]
    fn substituted_config_yields_no_proof() {
        let mut input = input();
        input.evidence = Some(evidence(&input, b"ak-A"));
        input.config = b"hostname CLEAN\naaa new-model\n".to_vec(); // T2: swap in a nicer config
        run(&input, &FakeCrypto);
    }

    #[test]
    #[should_panic(expected = "quote rejected: AK signature does not verify")]
    fn a_quote_from_another_ak_yields_no_proof() {
        let mut input = input();
        let mut e = evidence(&input, b"ak-A");
        e.header.ak_key = b"ak-B".to_vec();
        input.evidence = Some(e);
        run(&input, &FakeCrypto);
    }

    #[test]
    #[should_panic(expected = "IMA appraisal rejected: replayed PCR 10 does not match the quote")]
    fn a_log_that_does_not_replay_to_the_quote_yields_no_proof() {
        let mut input = input();
        let mut e = evidence(&input, b"ak-A");
        // Drop the first entry: the rest still satisfies the policy, but no
        // longer replays to the quoted PCR.
        let first = ima::tests::entry([1; 32], b"/bin/x").len();
        e.ima_log.drain(..first);
        input.evidence = Some(e);
        run(&input, &FakeCrypto);
    }
}
