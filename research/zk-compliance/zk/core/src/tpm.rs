//! TPM 2.0 quote parsing: the `TPMS_ATTEST` structure a `TPM2_Quote` signs.
//!
//! The guest verifies the AK signature over these bytes, then uses exactly two
//! fields: `extraData` (the qualifying data, which must equal `q`) and the
//! quoted PCR digest (which must equal the digest of the PCR 10 value the IMA
//! log replays to). Everything else -- `qualifiedSigner`, `clockInfo`,
//! `firmwareVersion` -- is parsed only to find those two fields and never
//! leaves this module, so it cannot reach the journal.
//!
//! Layout (TPM 2.0 Part 2, 10.12.12 and 10.12.1; all integers big-endian):
//!
//! ```text
//!   magic            u32   TPM_GENERATED_VALUE = 0xff544347
//!   type             u16   TPM_ST_ATTEST_QUOTE = 0x8018
//!   qualifiedSigner  TPM2B_NAME     (u16 size ‖ bytes)
//!   extraData        TPM2B_DATA     (u16 size ‖ bytes)
//!   clockInfo        TPMS_CLOCK_INFO  (u64 clock ‖ u32 resetCount ‖ u32 restartCount ‖ u8 safe)
//!   firmwareVersion  u64
//!   attested.quote   TPMS_QUOTE_INFO
//!       pcrSelect    TPML_PCR_SELECTION (u32 count ‖ count × (u16 hash ‖ u8 size ‖ size bytes))
//!       pcrDigest    TPM2B_DIGEST
//! ```

use alloc::vec::Vec;

pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
pub const TPM_ALG_SHA256: u16 = 0x000b;
pub const TPM_ALG_ECDSA: u16 = 0x0018;

/// The only PCR selection the relation accepts: SHA-256 bank, PCR 10 alone.
/// PCR 10 is bit 2 of the second select byte.
pub const PCR10_SELECT: [u8; 3] = [0x00, 0x04, 0x00];

/// The two fields of a quote the relation uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteInfo {
    pub extra_data: Vec<u8>,
    pub pcr_digest: Vec<u8>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.at.checked_add(n).ok_or("TPMS_ATTEST length overflow")?;
        let out = self.bytes.get(self.at..end).ok_or("TPMS_ATTEST is truncated")?;
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn tpm2b(&mut self) -> Result<&'a [u8], &'static str> {
        let size = self.u16()? as usize;
        self.take(size)
    }
}

/// Parse a `TPMS_ATTEST` produced by `TPM2_Quote` over SHA-256 PCR 10.
///
/// Rejects anything else: another attestation type, another PCR selection,
/// or trailing bytes (so one signature cannot be read as two structures).
pub fn parse_quote(attest: &[u8]) -> Result<QuoteInfo, &'static str> {
    let mut r = Reader { bytes: attest, at: 0 };
    if r.u32()? != TPM_GENERATED_VALUE {
        return Err("TPMS_ATTEST magic is not TPM_GENERATED_VALUE");
    }
    if r.u16()? != TPM_ST_ATTEST_QUOTE {
        return Err("TPMS_ATTEST is not a quote");
    }
    r.tpm2b()?; // qualifiedSigner
    let extra_data = r.tpm2b()?.to_vec();
    r.take(8 + 4 + 4 + 1)?; // clockInfo: private, never inspected
    r.take(8)?; // firmwareVersion: private, never inspected
    if r.u32()? != 1 {
        return Err("quote must select exactly one PCR bank");
    }
    if r.u16()? != TPM_ALG_SHA256 {
        return Err("quote must be over the SHA-256 PCR bank");
    }
    let size = r.u8()? as usize;
    if r.take(size)? != PCR10_SELECT.as_slice() {
        return Err("quote must select PCR 10 and nothing else");
    }
    let pcr_digest = r.tpm2b()?.to_vec();
    if pcr_digest.len() != 32 {
        return Err("quoted PCR digest is not a SHA-256 digest");
    }
    if r.at != attest.len() {
        return Err("trailing bytes after TPMS_ATTEST");
    }
    Ok(QuoteInfo { extra_data, pcr_digest })
}

/// Convert a marshalled `TPMT_SIGNATURE` (ECDSA, SHA-256) to fixed `r ‖ s`.
///
/// Host-side helper: `tpm2_quote -s` writes this structure. The guest takes
/// the fixed form, since the AK signature is checked over the attest bytes
/// either way.
pub fn ecdsa_signature_rs(tpmt_signature: &[u8]) -> Result<[u8; 64], &'static str> {
    let mut r = Reader { bytes: tpmt_signature, at: 0 };
    if r.u16()? != TPM_ALG_ECDSA || r.u16()? != TPM_ALG_SHA256 {
        return Err("signature is not ECDSA over SHA-256");
    }
    let mut out = [0u8; 64];
    for half in 0..2 {
        let value = r.tpm2b()?;
        let value = &value[value.iter().take_while(|b| **b == 0).count()..];
        if value.len() > 32 {
            return Err("ECDSA scalar longer than 32 bytes");
        }
        out[half * 32 + 32 - value.len()..half * 32 + 32].copy_from_slice(value);
    }
    if r.at != tpmt_signature.len() {
        return Err("trailing bytes after TPMT_SIGNATURE");
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// A quote with the given extraData and PCR digest, in wire format.
    pub(crate) fn quote_bytes(extra: &[u8], digest: &[u8], select: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        out.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
        out.extend_from_slice(&34u16.to_be_bytes());
        out.extend_from_slice(&[0xaa; 34]);
        out.extend_from_slice(&(extra.len() as u16).to_be_bytes());
        out.extend_from_slice(extra);
        out.extend_from_slice(&[0x11; 17]);
        out.extend_from_slice(&[0x22; 8]);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        out.push(select.len() as u8);
        out.extend_from_slice(select);
        out.extend_from_slice(&(digest.len() as u16).to_be_bytes());
        out.extend_from_slice(digest);
        out
    }

    #[test]
    fn parses_the_two_fields_it_needs() {
        let q = parse_quote(&quote_bytes(&[5; 32], &[6; 32], &PCR10_SELECT)).unwrap();
        assert_eq!((q.extra_data, q.pcr_digest), (vec![5; 32], vec![6; 32]));
    }

    #[test]
    fn rejects_other_selections_and_trailing_bytes() {
        assert!(parse_quote(&quote_bytes(&[5; 32], &[6; 32], &[0xff, 0x04, 0x00])).is_err());
        let mut long = quote_bytes(&[5; 32], &[6; 32], &PCR10_SELECT);
        long.push(0);
        assert!(parse_quote(&long).is_err());
        assert!(parse_quote(&long[..20]).is_err());
    }

    #[test]
    fn tpmt_signature_to_fixed_rs() {
        let mut sig = vec![0x00, 0x18, 0x00, 0x0b, 0x00, 0x21, 0x00];
        sig.extend_from_slice(&[1; 32]);
        sig.extend_from_slice(&[0x00, 0x1f]);
        sig.extend_from_slice(&[2; 31]);
        let rs = ecdsa_signature_rs(&sig).unwrap();
        assert_eq!(&rs[..32], &[1; 32]);
        assert_eq!(rs[32], 0);
        assert_eq!(&rs[33..], &[2; 31]);
    }
}
