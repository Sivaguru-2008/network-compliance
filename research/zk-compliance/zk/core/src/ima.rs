//! Linux IMA measurement-log replay and appraisal against a golden policy.
//!
//! `IMA.Appraise(L_IMA, PCR10, H(P_golden))` in the paper is [`appraise`]: it
//! parses the kernel's binary measurement list, recomputes every entry's
//! SHA-256 template hash, extends it into a replayed PCR 10, and checks every
//! entry's file (or buffer) digest against the golden policy. The caller then
//! checks the replayed PCR against the quoted PCR digest; a log the kernel did
//! not write cannot replay to the value the TPM signed.
//!
//! # Log format
//!
//! `binary_runtime_measurements` as the kernel writes it (native byte order,
//! little-endian on every platform we target):
//!
//! ```text
//!   pcr              u32
//!   template digest  [u8; D]   D = 20 in the legacy (SHA-1) list, 32 in the _sha256 list
//!   name length      u32
//!   template name    bytes     "ima-ng", "ima-sig" or "ima-buf"
//!   data length      u32
//!   template data    fields, each u32 length ‖ bytes; the first is d-ng:
//!                    "sha256" ‖ ':' ‖ '\0' ‖ digest(32)
//! ```
//!
//! The logged template digest is **not trusted**: the SHA-256 bank is extended
//! with SHA-256 over the template data (every field as length ‖ bytes), which
//! is recomputed here. The one use of the logged digest is to recognise a
//! *violation* (the kernel logs zeros and extends 0xff..ff); violations mean
//! the kernel could not measure a file it was asked to, so they are rejected.
//!
//! # Golden policy
//!
//! [`GoldenPolicy`] is private input; its SHA-256 is public (journal). It is an
//! allowlist of digests plus three roles, all subsets of the allowlist:
//!
//! * `mac_policy`: digests of approved MAC policy loads (for SELinux, the
//!   kernel's `selinux-policy-hash` critical-data record). Exactly one must
//!   appear. A second policy load of any kind is a reload and is rejected.
//! * `exporter`: digests of the approved exporter binary. One must appear,
//!   after the MAC policy load (so it ran under the locked-down policy).
//! * `reload`: digests whose appearance *after* the policy load means policy
//!   administration happened (a policy loader or `setenforce`-style tool).
//!
//! The appraisal does not ban shells: shells are ordinary allowlisted binaries.
//! What keeps root from quoting a forged commitment is the MAC policy (only the
//! exporter's domain may open the TPM), and what this function checks is that
//! the approved policy is the one loaded and that it was not reloaded.

use alloc::vec::Vec;

/// Domain separator for the golden-policy encoding (and hence `H(P_golden)`).
pub const GOLDEN_MAGIC: &[u8] = b"zkNetAudit/golden-policy/v1\0";

/// The PCR the IMA policy extends.
pub const IMA_PCR: u32 = 10;

/// The approved-software policy the appraisal checks against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoldenPolicy {
    /// Strictly ascending.
    pub allowed: Vec<[u8; 32]>,
    pub mac_policy: Vec<[u8; 32]>,
    pub exporter: Vec<[u8; 32]>,
    pub reload: Vec<[u8; 32]>,
}

impl GoldenPolicy {
    /// Canonical encoding: magic, then four sections, each a little-endian u32
    /// count and that many 32-byte digests in strictly ascending order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = GOLDEN_MAGIC.to_vec();
        for set in [&self.allowed, &self.mac_policy, &self.exporter, &self.reload] {
            out.extend_from_slice(&(set.len() as u32).to_le_bytes());
            for digest in set {
                out.extend_from_slice(digest);
            }
        }
        out
    }

    /// Decode and validate. The encoding is canonical: every set strictly
    /// ascending, every role a subset of `allowed`, no trailing bytes. Two
    /// byte strings therefore never decode to the same policy.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let rest = bytes.strip_prefix(GOLDEN_MAGIC).ok_or("golden policy has the wrong magic")?;
        let mut at = 0usize;
        let mut sets: [Vec<[u8; 32]>; 4] = Default::default();
        for set in sets.iter_mut() {
            let count = rest.get(at..at + 4).ok_or("golden policy is truncated")?;
            let count = u32::from_le_bytes([count[0], count[1], count[2], count[3]]) as usize;
            at += 4;
            let body = rest.get(at..at + count.checked_mul(32).ok_or("golden policy overflow")?).ok_or("golden policy is truncated")?;
            *set = body.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
            at += count * 32;
            if set.windows(2).any(|w| w[0] >= w[1]) {
                return Err("golden policy set is not strictly ascending");
            }
        }
        if at != rest.len() {
            return Err("trailing bytes after golden policy");
        }
        let [allowed, mac_policy, exporter, reload] = sets;
        let policy = GoldenPolicy { allowed, mac_policy, exporter, reload };
        for role in [&policy.mac_policy, &policy.exporter, &policy.reload] {
            if role.iter().any(|d| !policy.is_allowed(d)) {
                return Err("golden policy role digest is not in the allowlist");
            }
        }
        if policy.mac_policy.is_empty() || policy.exporter.is_empty() {
            return Err("golden policy names no MAC policy or no exporter");
        }
        Ok(policy)
    }

    pub fn is_allowed(&self, digest: &[u8; 32]) -> bool {
        contains(&self.allowed, digest)
    }
}

fn contains(sorted: &[[u8; 32]], digest: &[u8; 32]) -> bool {
    sorted.binary_search(digest).is_ok()
}

/// One measurement-list entry, borrowed from the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub pcr: u32,
    pub logged_digest: &'a [u8],
    pub template_name: &'a [u8],
    pub template_data: &'a [u8],
    /// The d-ng field's digest (a file's content hash, or a buffer's).
    pub digest: [u8; 32],
}

fn le_u32(bytes: &[u8], at: usize) -> Result<u32, &'static str> {
    let b = bytes.get(at..at + 4).ok_or("IMA log is truncated")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn slice(bytes: &[u8], at: usize, len: usize) -> Result<&[u8], &'static str> {
    bytes.get(at..at.checked_add(len).ok_or("IMA log length overflow")?).ok_or("IMA log is truncated")
}

/// The d-ng field: "sha256:\0" then 32 bytes. Anything else is rejected, so a
/// log written with another hash algorithm cannot match SHA-256 allowlist
/// entries by accident.
fn d_ng(template_data: &[u8]) -> Result<[u8; 32], &'static str> {
    let len = le_u32(template_data, 0)? as usize;
    let field = slice(template_data, 4, len)?;
    let digest = field.strip_prefix(b"sha256:\0").ok_or("IMA entry digest is not sha256")?;
    digest.try_into().map_err(|_| "IMA sha256 digest has the wrong length")
}

/// Split a binary measurement list into entries.
pub fn parse_log(log: &[u8], digest_len: usize) -> Result<Vec<Entry<'_>>, &'static str> {
    if digest_len != 20 && digest_len != 32 {
        return Err("IMA template digest length must be 20 or 32");
    }
    let mut entries = Vec::new();
    let mut at = 0usize;
    while at < log.len() {
        let pcr = le_u32(log, at)?;
        let logged_digest = slice(log, at + 4, digest_len)?;
        at += 4 + digest_len;
        let name_len = le_u32(log, at)? as usize;
        if name_len > 255 {
            return Err("IMA template name too long");
        }
        let template_name = slice(log, at + 4, name_len)?;
        at += 4 + name_len;
        if !matches!(template_name, b"ima-ng" | b"ima-sig" | b"ima-buf") {
            return Err("IMA template is not ima-ng, ima-sig or ima-buf");
        }
        let data_len = le_u32(log, at)? as usize;
        let template_data = slice(log, at + 4, data_len)?;
        at += 4 + data_len;
        entries.push(Entry { pcr, logged_digest, template_name, template_data, digest: d_ng(template_data)? });
    }
    Ok(entries)
}

/// Why an appraisal failed; each is a distinct attack the tests exercise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Malformed(&'static str),
    WrongPcr,
    Violation,
    NotInPolicy,
    NoMacPolicy,
    PolicyReload,
    NoExporter,
}

/// Replay the log into a SHA-256 PCR 10 and appraise every entry.
///
/// Returns the replayed PCR value; the caller must compare its SHA-256 (the
/// quote's PCR digest over a one-PCR selection) with the quoted digest.
pub fn appraise(
    log: &[u8],
    digest_len: usize,
    policy: &GoldenPolicy,
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<[u8; 32], Rejection> {
    let entries = parse_log(log, digest_len).map_err(Rejection::Malformed)?;
    let mut pcr = [0u8; 32];
    let mut extend = [0u8; 64];
    let mut policy_loaded = false;
    let mut exporter_seen = false;
    for entry in &entries {
        if entry.pcr != IMA_PCR {
            return Err(Rejection::WrongPcr);
        }
        if entry.logged_digest.iter().all(|b| *b == 0) {
            return Err(Rejection::Violation);
        }
        extend[..32].copy_from_slice(&pcr);
        extend[32..].copy_from_slice(&sha256(entry.template_data));
        pcr = sha256(&extend);

        if !policy.is_allowed(&entry.digest) {
            return Err(Rejection::NotInPolicy);
        }
        let is_policy_load = contains(&policy.mac_policy, &entry.digest);
        if policy_loaded && (is_policy_load || contains(&policy.reload, &entry.digest)) {
            return Err(Rejection::PolicyReload);
        }
        policy_loaded |= is_policy_load;
        if policy_loaded && contains(&policy.exporter, &entry.digest) {
            exporter_seen = true;
        }
    }
    if !policy_loaded {
        return Err(Rejection::NoMacPolicy);
    }
    if !exporter_seen {
        return Err(Rejection::NoExporter);
    }
    Ok(pcr)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// Test-only mixing hash; appraisal logic does not depend on SHA-256.
    pub(crate) fn h(bytes: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in bytes.iter().enumerate() {
            out[i % 32] = out[i % 32].rotate_left(3) ^ byte.wrapping_add(i as u8);
        }
        out
    }

    /// One ima-ng entry with the given d-ng digest and file name.
    pub(crate) fn entry(digest: [u8; 32], name: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&40u32.to_le_bytes());
        data.extend_from_slice(b"sha256:\0");
        data.extend_from_slice(&digest);
        data.extend_from_slice(&(name.len() as u32 + 1).to_le_bytes());
        data.extend_from_slice(name);
        data.push(0);
        let mut out = Vec::new();
        out.extend_from_slice(&IMA_PCR.to_le_bytes());
        out.extend_from_slice(&[0x5a; 20]);
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(b"ima-ng");
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&data);
        out
    }

    const BOOT: [u8; 32] = [1; 32];
    const SHELL: [u8; 32] = [2; 32];
    const POLICY: [u8; 32] = [3; 32];
    const EXPORTER: [u8; 32] = [4; 32];
    const LOADER: [u8; 32] = [5; 32];
    const POLICY_B: [u8; 32] = [6; 32];

    fn golden() -> GoldenPolicy {
        GoldenPolicy {
            allowed: vec![BOOT, SHELL, POLICY, EXPORTER, LOADER, POLICY_B],
            mac_policy: vec![POLICY, POLICY_B],
            exporter: vec![EXPORTER],
            reload: vec![LOADER],
        }
    }

    fn log(digests: &[[u8; 32]]) -> Vec<u8> {
        digests.iter().flat_map(|d| entry(*d, b"/x")).collect()
    }

    #[test]
    fn a_clean_boot_appraises_and_replays() {
        let pcr = appraise(&log(&[BOOT, LOADER, POLICY, SHELL, EXPORTER]), 20, &golden(), &h).unwrap();
        assert_ne!(pcr, [0; 32]);
        // Shells are not banned: SHELL after the policy load is fine.
    }

    #[test]
    fn replay_is_order_sensitive() {
        let a = appraise(&log(&[BOOT, POLICY, SHELL, EXPORTER]), 20, &golden(), &h).unwrap();
        let b = appraise(&log(&[BOOT, POLICY, EXPORTER, SHELL]), 20, &golden(), &h).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn each_policy_violation_is_rejected() {
        let g = golden();
        assert_eq!(appraise(&log(&[BOOT, POLICY, [9; 32], EXPORTER]), 20, &g, &h), Err(Rejection::NotInPolicy));
        assert_eq!(appraise(&log(&[BOOT, EXPORTER]), 20, &g, &h), Err(Rejection::NoMacPolicy));
        assert_eq!(appraise(&log(&[BOOT, POLICY, SHELL]), 20, &g, &h), Err(Rejection::NoExporter));
        // An exporter run *before* the lock-down does not count.
        assert_eq!(appraise(&log(&[BOOT, EXPORTER, POLICY]), 20, &g, &h), Err(Rejection::NoExporter));
        assert_eq!(appraise(&log(&[BOOT, POLICY, LOADER, EXPORTER]), 20, &g, &h), Err(Rejection::PolicyReload));
        // Reloading a *different approved* policy is still a reload.
        assert_eq!(appraise(&log(&[BOOT, POLICY, POLICY_B, EXPORTER]), 20, &g, &h), Err(Rejection::PolicyReload));
    }

    #[test]
    fn violations_wrong_pcr_and_truncation_are_rejected() {
        let g = golden();
        let mut bad = log(&[BOOT, POLICY, EXPORTER]);
        bad[4..24].fill(0);
        assert_eq!(appraise(&bad, 20, &g, &h), Err(Rejection::Violation));
        let mut bad = log(&[BOOT, POLICY, EXPORTER]);
        bad[0] = 11;
        assert_eq!(appraise(&bad, 20, &g, &h), Err(Rejection::WrongPcr));
        let good = log(&[BOOT, POLICY, EXPORTER]);
        assert!(matches!(appraise(&good[..good.len() - 1], 20, &g, &h), Err(Rejection::Malformed(_))));
    }

    #[test]
    fn golden_policy_encoding_is_canonical() {
        let g = golden();
        let mut sorted = g.clone();
        sorted.allowed.sort();
        sorted.mac_policy.sort();
        assert_eq!(GoldenPolicy::decode(&sorted.encode()).unwrap(), sorted);
        let mut unsorted = sorted.clone();
        unsorted.allowed.swap(0, 1);
        assert!(GoldenPolicy::decode(&unsorted.encode()).is_err());
        let mut rogue = sorted.clone();
        rogue.exporter = vec![[0xee; 32]];
        assert!(GoldenPolicy::decode(&rogue.encode()).is_err());
    }
}
