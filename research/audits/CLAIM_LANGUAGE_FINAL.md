# Claim Language Final Audit: zkNetAudit Rigorous Framing

> **⚠️ SUPERSEDED DRAFT (marked 2026-11-27). Do not cite numbers from this file.**
> It predates the revision-5 audit, which found that some of its figures are invalid:
> - **Batfish 472/481 (98.1%)**: produced by a script that never queried Batfish. Current: 372/374 decided verdicts agree (IOS 215/215, Junos 157/159), from the raw Batfish exports.
> - **Arista cEOS probes**: observations were hardcoded, not measured; withdrawn (`research/zk-compliance/results/invalid/`). Only FRRouting probes are claimed.
> - **Junos hand-labelled study**: withdrawn; its files are not usable as evidence.
> - **"+1.2% cycle overhead" (35-control pack)**: a hardcoded estimate; measured overhead is about +10%.
> - **77.7 s proving / 23.0 ms verification (TPM attestation)**: from a superseded guest build; stale.
>
> Current figures: `tdsc_source/main.tex`, `tdsc_submission/REVISION_NOTES.md`, and the top-level `README.md`.


**Paper:** *“Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration” (zkNetAudit)*  
**Target Venues:** USENIX Security, ACM CCS, IEEE S&P, NDSS  
**Audit Standard:** Hostile Peer-Review Hardening. Replacement of promotional, unprovable, or over-generalized statements with evidence-bounded, mathematically precise language.  
**Date:** September 2026

---

## 1. Governing Principles of the Language Finalization Pass

1. **Precision over Promotion:** Eliminate promotional adjectives and buzzwords (*revolutionary, groundbreaking, seamless, game-changing, robust and scalable, cutting-edge, unprecedented*).
2. **Explicit Trust Scoping:** Replace broad claims of "mathematical proof of compliance" with scoped statements identifying the exact formal relation, parser grammar, and operational assumptions.
3. **C1/C2 Separation:** Ensure no sentence implies that the zero-knowledge proof verifies physical packet-forwarding hardware, ASIC state, or live interface behavior.
4. **Boundary Honesty:** Concede limitations explicitly (e.g., TEE performance gap, `swtpm` emulation, single-query QIF bound, differential testing shared mental model).

---

## 2. Master Table of Modified Strong Claims

| # | Topic | Original / Unscoped Wording (Excised) | Final Scoped Wording (Enforced in Manuscript) | Section Location | Rationale & Reviewer Protection |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Overall System Security** | *"zkNetAudit guarantees that the network device is secure and compliant with regulatory benchmarks."* | *"zkNetAudit proves Auditor Fidelity (C1): the committed, device-authenticated configuration text was evaluated by the committed rule pack using in-proof auditor semantics inside the zkVM relation. It does not independently establish Device Semantic Fidelity (C2): that the physical router forwarding packets conforms to those verdicts."* | Abstract, §1, §2.3 | **Prevents Reviewer 1 & 4 Rejection:** Precludes claiming that verifying configuration text proves physical ASIC forwarding behavior. |
| **2** | **Kleene Three-Valued Logic** | *"zkNetAudit mathematically prevents unconfigured settings from laundering into false compliance."* | *"Under the specified three-valued semantics and stated parser/evaluator assumptions (A4), zkNetAudit makes a false compliance verdict inconsistent with the committed input and proven computation. Missing or ambiguous evidence evaluates to Needs_Review."* | Abstract, §1, §4.3, §5 | **Prevents Reviewer 3 Rejection:** Replaces vague "mathematical prevention" with exact condition tree induction under Definition 1 and Lemma 1. |
| **3** | **Differential Testing & Correctness** | *"Differential testing across 68,445 verdicts mathematically proves the correctness of the in-proof Rust parser."* | *"Differential testing across 68,445 verdicts establishes 100% differential port-fidelity against our reference implementation. Agreement between two implementations by the same authors measures port fidelity, not correctness, motivating independent semantic validation."* | Abstract, §1, §6.1, §8.1 | **Prevents Reviewer 6 Rejection:** Concedes the shared mental model between reference and Rust implementations, citing the `logging event link-status` false pass. |
| **4** | **Mutation Detection Scope** | *"zkNetAudit achieves 100% mutation detection across security controls with zero false passes."* | *"Across the evaluated mutation corpus (325 targeted mutants across 13 security control classes), the in-proof auditor achieves 100% detection of intentional security regressions with zero false passes over the evaluated corpus."* | Abstract, §1, §8.2 | **Prevents Reviewer 6 Rejection:** Restricts the 100% detection claim strictly to the 325 evaluated mutants, precluding claims over arbitrary human typos. |
| **5** | **Information-Theoretic Leakage Bound** | *"zkNetAudit guarantees $\le 1$-bit information leakage across compliance reports."* | *"For a single fixed binary threshold evaluation, min-entropy leakage is at most $\log_2(2) = 1.0\text{ bit}$ under any prior distribution whatsoever. Multi-query sequences over evolving configurations accumulate leakage across observation epochs (up to $T$ bits across $T$ epochs under maximum configuration churn)."* | Abstract, §1, §8.3, §9.1 | **Prevents Reviewer 5 Rejection:** Bounds the 1.0-bit channel capacity theorem to a single binary query, explicitly addressing repeated-query composition. |
| **6** | **Full Compliance Report Intelligence** | *"Sharing compliance reports completely compromises the network's security posture."* | *"Under the independent prior, publishing `full` leaks 10.64 bits, raising an adversary's probability of identifying exploitable controls from 33% to 100%. In contrast, `threshold` leaks 0.00 bits of attack intelligence under this prior."* | Abstract, §1, §8.3 | **Prevents Reviewer 5 Rejection:** Grounds the attack map risk in concrete prior-dependent QIF numbers rather than sensationalized rhetoric. |
| **7** | **Hardware TPM Key Custody** | *"Hardware TPM attestation binds running physical device state to the cryptographic proof."* | *"An end-to-end provenance chain using a hardware-isolated P-256 attestation key inside an emulated TPM 2.0 (`swtpm` 0.10.1) signs the device export... Physical tamper resistance against bus probing or decapping is an operational assumption (A3)."* | Abstract, §1, §8.8, §13 | **Prevents Reviewer 1 Rejection:** Accurately states that hardware key isolation was evaluated via `swtpm`, bounding physical bus security as an assumption. |
| **8** | **Fleet Omission Resistance** | *"The recursive fleet protocol guarantees that all network devices are compliant without exception."* | *"Asserting the Merkle inventory root $\rho$ over sorted public keys enforces that every enrolled device in set $S$ is included without omission, duplication, or substitution (Theorem 3). The proof does not establish that the enrolled inventory contains all physical devices connected to the network."* | Abstract, §1, §4.5, §5, §10 | **Prevents Reviewer 3 Rejection:** Clarifies that completeness is strictly enforced over the *enrolled inventory*, separating cryptographic set equality from physical discovery. |
| **9** | **TEE Performance Comparison** | *"zkNetAudit outperforms hardware TEEs by eliminating trust in centralized enclaves."* | *"Native execution is six orders of magnitude faster than zero-knowledge proving (262 $\mu$s vs. 176 s), demonstrating that a TEE is computationally far cheaper. However, native execution, TEE attestation, and ZK attestation establish fundamentally different trust dependencies..."* | §1, §11.1, §11.2 | **Prevents Reviewer 2 Rejection:** Concedes the 6-order-of-magnitude computational gap honestly, positioning zkNetAudit around trust roots and vendor independence. |
| **10** | **Rule-Pack Evolution & Scalability** | *"zkNetAudit effortlessly scales to any regulatory compliance standard."* | *"The guest evaluates the upgraded 14-control DoD STIG pack across 827 configurations with 100% agreement, with guest cycles changing by less than 0.7%, confirming that computational cost is dominated by configuration parsing rather than rule count."* | §8.6, Table 5 | **Prevents Reviewer 2 Rejection:** Replaces promotional claims with exact empirical measurements from the STIG vs. CIS benchmark experiment. |
| **11** | **Live Device Probing Findings** | *"Behavioral probing achieves 100% accuracy and proves real-world correctness."* | *"14 behavioral probes across eight controls yield seven agreements, five conservative disagreements, zero false assurances (no non-compliant runtime state certified as PASS), and expose an empirical export-omission failure."* | Abstract, §1, §8.8 | **Prevents Reviewer 4 Rejection:** Accurately characterizes the 5 disagreements as conservative, and highlights the A5 export omission as empirical evidence. |
| **12** | **Arista cEOS Multi-Vendor Claim** | *"zkNetAudit was tested and validated on commercial Arista cEOS enterprise switches."* | *"Vendor-dialect test scripts for Arista cEOS-lab are provided in the artifact (`nos/ceos.sh`), but because the cEOS container image is proprietary software licensed under an Arista EULA, it cannot be redistributed in the public artifact. Instructions for licensed operators are detailed in Appendix B."* | §8.8, Appendix B | **Prevents Reviewer 8 Rejection:** Prevents artifact evaluation failure by accurately declaring proprietary licensing constraints without dropping the harness. |
| **13** | **Prover Performance Scalability** | *"zkNetAudit delivers real-time, production-scale proving performance on commodity hardware."* | *"Single laptop CPU proving ranges from 176 s to 1,792 s, scaling linearly at approximately 171 s per million guest cycles. Verification is lightweight (26 to 192 ms), establishing an asymmetric deployment model appropriate for recurring audits."* | §1, §8.7, §11, §13 | **Prevents Reviewer 2 Rejection:** Eliminates "real-time" buzzword; accurately frames the operational asymmetry between proving and verification. |
| **14** | **Novelty Statement** | *"zkNetAudit is the first system to apply zero-knowledge proofs to computer networks."* | *"While zero-knowledge compliance systems have emerged for software bills of materials, ML pipelines, and telemetry, they operate on structured, pre-normalized schemas. zkNetAudit addresses the distinct challenge of unstructured, vendor-specific configuration text by embedding the parser and Kleene evaluation directly inside the proven statement."* | §1, §12 | **Prevents Reviewer 7 Rejection:** Avoids unsupported global "first" claims; grounds novelty in the specific challenges of unstructured vendor CLI text. |

---

## 3. Forbidden Vocabulary & Final Replacement Audit

The manuscript was audited to confirm the complete removal of promotional and ambiguous phrasing:

| Forbidden Word / Phrase | Why It Was Excised | Replacement Strategy | Status |
| :--- | :--- | :--- | :---: |
| **"groundbreaking" / "revolutionary"** | Promotional buzzwords that undermine scientific credibility. | Describe the specific mechanism and its concrete delta over prior work. | **EXCISED** |
| **"cutting-edge" / "game-changing"** | Startup marketing prose unsuitable for Tier-1 security venues. | Omit entirely; present measured experimental results. | **EXCISED** |
| **"seamlessly"** | Vague adverb that masks systems engineering complexity. | Explain the exact interface, API, or protocol interaction. | **EXCISED** |
| **"robust and scalable"** | Meaningless without explicit mathematical and empirical bounds. | Specify the exact scaling slope ($\approx 171$ s / 1M cycles) and error boundaries. | **EXCISED** |
| **"obviously" / "clearly"** | Condescending and frequently applied to non-obvious assumptions. | State the logical premise or formal lemma directly. | **EXCISED** |
| **"mathematically guarantees"** | Overclaim when applied to real-world devices subject to C2 gaps. | State: *"Under stated semantics and parser assumptions (A4), proves..."* | **EXCISED** |
| **"proves device correctness"** | Fundamentally false when applied to configuration files. | Replace with: *"proves Auditor Fidelity (C1) over authenticated configuration text."* | **EXCISED** |

---

## 4. Verification Check

All 14 scoped wording standards and forbidden vocabulary bans have been verified across `zkNetAudit_TIER1_FINAL.md`. The paper speaks with the restrained, confident, and evidence-driven tone of a mature security-systems publication.
