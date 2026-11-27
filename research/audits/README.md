# Research & Formal Verification Audits (zkNetAudit)

> **⚠️ SUPERSEDED DRAFT (marked 2026-11-27). Every document in this folder, and `zkNetAudit_TIER1_FINAL.pdf`, is a superseded draft. Do not cite numbers from them.**
> It predates the revision-5 audit, which found that some of its figures are invalid:
> - **Batfish 472/481 (98.1%)**: produced by a script that never queried Batfish. Current: 372/374 decided verdicts agree (IOS 215/215, Junos 157/159), from the raw Batfish exports.
> - **Arista cEOS probes**: observations were hardcoded, not measured; withdrawn (`research/zk-compliance/results/invalid/`). Only FRRouting probes are claimed.
> - **Junos hand-labelled study**: withdrawn; its files are not usable as evidence.
> - **"+1.2% cycle overhead" (35-control pack)**: a hardcoded estimate; measured overhead is about +10%.
> - **77.7 s proving / 23.0 ms verification (TPM attestation)**: from a superseded guest build; stale.
>
> Current figures: `tdsc_source/main.tex`, `tdsc_submission/REVISION_NOTES.md`, and the top-level `README.md`.


This directory contains the formal security proofs, empirical audit reports, hostile reviewer rebuttals, and experimental verification matrices for **zkNetAudit** (*"Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration"*), being prepared for **IEEE Transactions on Dependable and Secure Computing (TDSC)** (not yet submitted).

---

## 📑 Audit Index & Verification Roadmap

### 1. Master Claims & Evidence Matrices
* **[`FINAL_NUMBERS_AUDIT.md`](./FINAL_NUMBERS_AUDIT.md)**: Master verification gate proving every empirical number (5,548 configs, 68,445 differential verdicts, 84,240 field observations, $\le 1.0$ bit leakage, 325 mutation tests with 0 false passes).
* **[`CLAIMS_EVIDENCE_MATRIX.md`](./CLAIMS_EVIDENCE_MATRIX.md)** & **[`CLAIM_EVIDENCE_MATRIX.md`](./CLAIM_EVIDENCE_MATRIX.md)**: Bi-directional traceability linking paper claims directly to reproducible commands and raw log artifacts.
* **[`CLAIM_LANGUAGE_FINAL.md`](./CLAIM_LANGUAGE_FINAL.md)**: Precise mathematical & scoping language constraints to prevent over-claiming or ambiguous security guarantees.
* **[`C1_C2_CLAIM_AUDIT.md`](./C1_C2_CLAIM_AUDIT.md)**: Formal audit of Core Claim C1 (Port-Fidelity) and Claim C2 (Zero False Assurance).

### 2. Formal Security & Cryptographic Audits
* **[`FORMAL_SECURITY_FINAL_AUDIT.md`](./FORMAL_SECURITY_FINAL_AUDIT.md)** & **[`FORMAL_SECURITY_AUDIT.md`](./FORMAL_SECURITY_AUDIT.md)**: Formal security proofs covering ZK soundness, completeness, zero-knowledge leakage bounds, and prover-verifier threat models.
* **[`THREAT_MODEL_AUDIT.md`](./THREAT_MODEL_AUDIT.md)**: Comprehensive threat vector assessment (rogue admin, malicious prover, compromised guest environment, parser divergence).
* **[`QIF_FINAL_AUDIT.md`](./QIF_FINAL_AUDIT.md)**: Quantitative Information Flow (QIF) analysis proving worst-case min-entropy leakage $\le \log_2(2) = 1.0$ bit under arbitrary priors.
* **[`MUTATION_AUDIT.md`](./MUTATION_AUDIT.md)**: 325-mutant targeted fault injection suite validating that 100% of malicious configuration perturbations trigger `FAIL` with 0 false passes.

### 3. Reviewer Rebuttals & Peer Review Defense
* **[`HOSTILE_REVIEW_FINAL.md`](./HOSTILE_REVIEW_FINAL.md)** & **[`HOSTILE_REVIEWER_AUDIT.md`](./HOSTILE_REVIEWER_AUDIT.md)**: Hardened defensive responses and empirical counter-evidence addressing adversarial peer reviewer critiques.
* **[`FINAL_WRITING_AUDIT.md`](./FINAL_WRITING_AUDIT.md)** & **[`SECTION_CONSISTENCY_AUDIT.md`](./SECTION_CONSISTENCY_AUDIT.md)**: Cross-section consistency checks and manuscript alignment.
* **[`TIER1_FINAL_AUDIT.md`](./TIER1_FINAL_AUDIT.md)** & **[`FINAL_SUBMISSION_CHECKLIST.md`](./FINAL_SUBMISSION_CHECKLIST.md)**: Final Tier-1 submission criteria checklist before submission gate.

### 4. Empirical Testbed & Hardware Matrices
* **[`DEVICE_PROBE_MATRIX.md`](./DEVICE_PROBE_MATRIX.md)**: Behavioral testing on running network operating systems (Linux FRRouting and Arista cEOS) confirming live behavioral alignment.
* **[`LATEX_RENDERING_AUDIT.md`](./LATEX_RENDERING_AUDIT.md)**: Typographic and mathematical rendering verification for IEEE/ACM camera-ready publication standards.

### 5. Consolidated Paper Documents
* **[`zkNetAudit_TIER1_FINAL.md`](./zkNetAudit_TIER1_FINAL.md)** / **[`zkNetAudit_TIER1_HARDENED.md`](./zkNetAudit_TIER1_HARDENED.md)**: Complete markdown manuscript of the full paper with all formal sections, empirical tables, and proofs.
* **[`zkNetAudit_TIER1_FINAL.pdf`](./zkNetAudit_TIER1_FINAL.pdf)**: Compiled manuscript PDF.

---

## 🔬 Reproducing Results

To run the automated verification scripts associated with these audits:
```bash
# Execute master end-to-end reproduction suite
./reproduce.sh

# Or follow the step-by-step instructions in REPRODUCIBILITY.md at the repo root
```
