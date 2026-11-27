# Novelty sweep

**Date:** 2026-09-23. **Claim under test:** no prior work proves that a *network device
configuration* satisfies a published hardening rule pack in zero knowledge.

This record exists so the claim in the paper can be defended, narrowed or dropped on evidence
rather than on memory.

## What was searched, and how

| Source | Method | Reachable |
|---|---|---|
| arXiv | API queries, listed below, sorted by date, up to 40 hits each | yes |
| IACR ePrint | title search, "network configuration compliance" | yes (no hits) |
| USENIX (NSDI, USENIX Security) | paper pages for each candidate | yes |
| NDSS | paper page | yes |
| IETF datatracker | document status | yes |
| nspw.org, Microsoft Research, author pages | paper pages | yes |
| Web search | eight targeted queries (ZK + config compliance, CIS/STIG + attestation, privacy-preserving audit, scanner evasion, TEE alternatives) | yes |
| **ACM DL, IEEE Xplore, Springer, DBLP** | **blocked to automated access** | **no** |

arXiv queries run:

1. `all:"zero-knowledge" AND all:"network configuration"` (by date, 25)
2. `abs:"zero-knowledge" AND abs:"compliance" AND cat:cs.CR` (by date, 40)
3. `abs:"zero-knowledge" AND (abs:"firewall" OR abs:"router" OR abs:"hardening" OR abs:"CIS benchmark")` (by date, 30)

## Result

**No hit proves properties of a device's configuration against a security benchmark in zero
knowledge.** The 40 cs.CR compliance hits are finance, KYC, ledgers, ML, health, identity and
agent communication. The network-configuration hits are blockchain "network configuration", not
device configuration.

## Nearest neighbours, and the distinction

| Work | What it does | Why it is not this |
|---|---|---|
| Property-based attestation [sadeghi2004pba, chen2006pbaprotocol] | Proves a platform has a *property* without revealing its configuration | **Closest in spirit.** Works over binary/PCR measurements mapped to properties by a certifier; no parsing of vendor configuration text, no rule pack, no three-valued evidence, no disclosure analysis, no fleet coverage. A reviewer *will* raise this; §2 must cite and distinguish it. |
| RFC 9683 (RATS TPM-based device attestation) | Proves which software a network device runs | Says nothing about whether the configuration meets a benchmark. We use it as the trust anchor for L1, not as a competitor |
| Zero-Knowledge Middleboxes [grubbs2022zkmiddleboxes] | Proves *traffic* complies with policy | Traffic, not configuration |
| SPIDeR [zhao2012spider], IVeri, Seagull | Private verification of *interdomain routing* decisions (MPC) | Routing behaviour between ASes, not device hardening; different adversary and different statement |
| zkSTAR | ZK compliance over ICS *time series* | Telemetry, not configuration |
| VeriSBOM, zkSBOM, TrustBOM | ZK/confidential policy checks over *SBOMs* | Structured dependency data, not vendor configuration text parsed inside the proof |
| ZKMLOps | ZK proof that an ML pipeline ran as declared | Different artefact, boolean statement |
| Verifiable SLAs [castillo2025vsla] | TEE-collected metrics plus ZK proofs of SLA compliance | Service metrics, not configuration; TEE in the trust base |
| Attestable Audits [schnabl2025attestableaudits] | Verifiable AI safety benchmarking inside a TEE | **The TEE alternative to our design.** §7 should say why a zkVM is preferable here (no hardware trust assumption, no enclave side channels), rather than ignore it |
| Compliance Cautions [stevens2020compliance] | Security flaws *inside* compliance standards | Complementary: they study the standard, we study disclosure of the result |

## What the paper may claim

> To our knowledge, this is the first system to prove in zero knowledge that a network device's
> configuration satisfies a published hardening rule pack, binding the proof to the configuration
> the device is running.

Both qualifiers matter. Property-based attestation already proves *properties* of a platform
configuration without disclosure, so the contribution is the combination: vendor configuration text
parsed inside the proof, evaluated under sound three-valued semantics against a hash-identified
public rule pack, bound to a device signature, with a measured disclosure policy and inventory-wide
coverage.

## Before submission

1. **Full-text sweep of ACM DL and IEEE Xplore** (blocked here): queries "zero-knowledge" +
   "configuration compliance", "property-based attestation" + network, "privacy-preserving" +
   "security benchmark". These hold SIGCOMM, CCS, INFOCOM and TNSM, which our arXiv sweep does not cover.
2. **Manual scan of the last three years** of CCS, USENIX Security, NDSS, S&P, PETS, NSDI, SIGCOMM
   and IMC proceedings.
3. **Follow up property-based attestation forward in time** (works citing Sadeghi & Stüble), which
   is where an unnoticed overlap is most likely to be.
4. **Re-run the three arXiv queries** shortly before submission; the field moves monthly.
5. Resolve every `VERIFY` note in `references.bib`.
