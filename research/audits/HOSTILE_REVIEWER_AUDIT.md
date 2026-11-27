# Hostile Reviewer Attack Audit: zkNetAudit Pre-Submission Defense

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
**Audit Standard:** Hostile Peer-Review Simulation by Lead Security-Systems Reviewers  
**Date:** September 2026

---

## 1. Executive Reviewer Defense Overview

To ensure the manuscript survives the most skeptical Tier-1 program committee, we simulate eight distinct hostile reviewer profiles representing the core subdisciplines:
1. **Reviewer 1 (Security Architecture):** False assurance risks, physical key custody, bypass attacks.
2. **Reviewer 2 (Systems Performance):** Practicality of proving overhead, scalability to operational backbones.
3. **Reviewer 3 (Formal Methods & Logic):** Theorem scoping, quantifiers, assumptions, Kleene monotonicity.
4. **Reviewer 4 (Networking & Operations):** Configuration vs. runtime ASIC forwarding, running vs. startup state.
5. **Reviewer 5 (Zero-Knowledge & Privacy):** Channel capacity bounds, adaptive query leakage, side channels.
6. **Reviewer 6 (Experimental Methodology):** Differential oracle independence, shared bugs, mutation bias.
7. **Reviewer 7 (Novelty Positioning):** zkVM wrapper vs. fundamental research contributions.
8. **Reviewer 8 (Reproducibility & Open Science):** Artifact availability, proprietary code exclusions, dependency tracking.

---

## 2. In-Depth Hostile Reviewer Attack Simulations

### Reviewer 1 (Security Architecture): "Where can zkNetAudit still produce false assurance?"
* **Objection:** *"A cryptographic proof gives an illusion of absolute security. An operator can present a clean proof while running a backdoored router. Where does the chain break, and where can the system still certify a non-compliant network as PASS?"*
* **Severity:** **Critical / Decisive.**
* **Manuscript Location:** Abstract, Section 2.3, Section 2.4, Section 3.2 (Assumptions), Section 8.8 (Probe 12), Section 13 (Limitations 1, 2, 6, 7).
* **Whether Manuscript Already Addresses It:** **Yes.** Addressed via the explicit **C1/C2 trust boundary**.
* **Technical Defense & Final Resolution:**
  1. The proof establishes **Auditor Fidelity (C1)**, not physical hardware state. A false PASS cannot occur *inside* the proof under A1–A4 (Theorem 1).
  2. False assurance can occur *only* across the C2 operational boundary:
     - **Exporter Omission (A5):** An operational CLI export command drops an active directive (demonstrated in Probe 12 on FRRouting).
     - **Compromised Exporter / Rootkit (A6):** An infected control plane generates a benign configuration for signing while executing a malicious kernel.
     - **Physical Key Extraction (A3):** Software-emulated TPM keys (`swtpm`) compromised via bus probing or memory acquisition.
     - **Shared Specification Flaw (A4):** Both reference and guest misinterpret syntax (demonstrated in the `logging event link-status` incident).
  3. The paper is strengthened by never claiming that zkNetAudit "proves device correctness", stating plainly that all existing scanners suffer from C2, while zkNetAudit isolates and bounds it.

---

### Reviewer 2 (Systems Performance): "Minutes per device does not scale to real networks. Is this practical?"
* **Objection:** *"At 176 s to 1,792 s per device, proving a network of 1,000 routers takes weeks of CPU time. You evaluated only 8 devices in your fleet test. This is an academic toy that cannot be deployed."*
* **Severity:** **High.**
* **Manuscript Location:** Section 1, Section 8.4, Section 8.7, Table 6, Section 11, Section 13 (Limitation 3).
* **Whether Manuscript Already Addresses It:** **Yes.** Scoped using the asymmetric verification model.
* **Technical Defense & Final Resolution:**
  1. **Asymmetric Deployment Architecture:** Proving is executed once per audit epoch (e.g., monthly or quarterly) by the operator, and is embarrassingly parallel across devices. Verification by the external auditor takes **11.6 to 12.4 ms** total for the entire fleet receipt.
  2. **Predictable Linear Cost Model:** Prover cost is strictly linear at $\approx 171$ s per million guest cycles on commodity laptop CPU (AMD Ryzen 7 250).
  3. **Succinct Receipt Invariance:** Fleet proofs are constant at **222,668 bytes** and verify in ~12 ms regardless of whether the fleet contains 2, 4, or 8 devices.
  4. The manuscript explicitly concedes that zkNetAudit is designed for periodic compliance audits, not sub-second line-rate monitoring (Limitation 3).

---

### Reviewer 3 (Formal Methods): "Are your theorems proving actual security, or just internal consistency?"
* **Objection:** *"Theorem 1 assumes Leaf Soundness (A4). If leaf observations are wrong, Theorem 1 is vacuous. Theorem 3 forces the proven keys to equal the enrolled keys, which does not prevent an operator from hiding routers by not enrolling them."*
* **Severity:** **High.**
* **Manuscript Location:** Section 2.1, Section 2.3, Section 5, Section 10, Appendix A.
* **Whether Manuscript Already Addresses It:** **Yes.** Hypotheses and scopes are rigorously defined.
* **Technical Defense & Final Resolution:**
  1. **Theorem 1 Scoping:** Theorem 1 explicitly conditions on Leaf Soundness under A4: it proves that *given* sound leaf classifications, Kleene three-valued connectives preserve truth monotonically and prevent laundering ambiguous or missing data into PASS. Monotonicity is formally proven via Lemma 1.
  2. **Theorem 3 Scoping:** The inventory root $\rho$ is published **by the verifier** over enrolled keys $S$. The proof guarantees exact set equality $\mathrm{Keys}(\Pi) = S$ over the enrolled inventory. The paper explicitly clarifies that physical device discovery (un-enrolled routers on the datacenter floor) is an asset management problem outside the cryptographic boundary.

---

### Reviewer 4 (Networking & Operations): "Configuration text does not equal physical routing behavior."
* **Objection:** *"Any network engineer knows that `show running-config` does not reflect the TCAM tables or hardware forwarding state. You've built a zero-knowledge proof about a text file."*
* **Severity:** **Critical.**
* **Manuscript Location:** Section 2.3, Section 2.4, Section 8.8, Table 7, Section 13 (Limitation 1).
* **Whether Manuscript Already Addresses It:** **Yes.** Elevated into a primary conceptual contribution.
* **Technical Defense & Final Resolution:**
  1. The paper leads with this distinction in Section 2.3, listing the **Ten Operational Discrepancies** between configuration text and runtime forwarding state.
  2. Today's commercial auditing paradigm (sending cleartext configs to auditors) operates entirely over configuration text while exposing sensitive secrets. zkNetAudit eliminates configuration exposure while preserving the identical compliance evaluation semantics.
  3. Section 8.8 directly measures this gap against live FRRouting 10.5.1 daemons: 14 probes across 8 controls resulted in 7 agreements, 5 conservative disagreements, **zero false assurance**, and uncovered an empirical A5 export omission.

---

### Reviewer 5 (Zero-Knowledge & Privacy): "What information is leaked? A threshold policy does not guarantee $\le 1$ bit forever."
* **Objection:** *"Claiming that threshold policies leak $\le 1$ bit of information is false in practice. An adversary issuing repeated queries over time or adaptive queries across multiple thresholds extracts multiple bits."*
* **Severity:** **Critical.**
* **Manuscript Location:** Abstract, Section 4.5, Section 8.3, Section 9, Section 13 (Limitation 4).
* **Whether Manuscript Already Addresses It:** **Yes.** Strictly scoped to single binary queries; temporal composition analyzed.
* **Technical Defense & Final Resolution:**
  1. The $\le 1.0$-bit bound is derived from the deterministic channel capacity theorem ($\log_2 |\mathcal{Y}| = \log_2(2) = 1.0$) and is strictly scoped in the manuscript to **a single fixed binary threshold evaluation under any prior**.
  2. The paper explicitly includes Section 9.2 and Figure 3 analyzing **multi-epoch temporal leakage**: across 12 monthly audits, static devices leak exactly 0.966 bits (identical to a single query), while configuration churn ($\rho$) reveals change points bounded by trajectory entropy (up to $T$ bits across $T$ epochs under maximum churn).

---

### Reviewer 6 (Experimental Methodology): "Your differential oracle was written by the same authors. Both implementations could share bugs."
* **Objection:** *"Reporting 100% agreement across 68,445 verdicts is meaningless because your reference Python auditor and your Rust guest were written by the same research group. You admitted finding a shared false-pass bug."*
* **Severity:** **High.**
* **Manuscript Location:** Section 1, Section 6.1, Section 6.2, Section 8.1, Section 8.2.
* **Whether Manuscript Already Addresses It:** **Yes.** Conceded honestly and framed as a methodological contribution.
* **Technical Defense & Final Resolution:**
  1. The paper explicitly relabels the 68,445-verdict test as **"Differential Port Fidelity"**, acknowledging that agreement between two author-written implementations cannot prove correctness.
  2. The paper highlights the `logging event link-status` shared defect as empirical proof of this limitation, using it to justify the necessity of **Layer 3 (325 targeted compliance mutants with 0 false passes)** and **Layer 4 (14 live device behavioral probes)**.
  3. Ground-truth correctness is rested on the mutation and behavioral probing layers, not differential testing.

---

### Reviewer 7 (Novelty Positioning): "This is just a zkVM wrapper around a compliance scanner. Where is the research?"
* **Objection:** *"RISC Zero executes arbitrary Rust. Porting a parser to RISC Zero is an engineering task. What is the fundamental research contribution beyond using off-the-shelf ZK?"*
* **Severity:** **Decisive.**
* **Manuscript Location:** Section 1, Section 2.3, Section 4.2, Section 4.3, Section 6, Section 11, Section 12.
* **Whether Manuscript Already Addresses It:** **Yes.** Framed around the unique nature of unstructured vendor configuration.
* **Technical Defense & Final Resolution:**
  1. Prior ZK compliance systems (VeriSBOM, zkML, zkSTAR) operate on clean, structured schemas (JSON, tensors, logs). Network configuration is **unstructured, heterogeneous vendor CLI text**.
  2. This forces the parser directly into the proven statement, generating four fundamental research problems that structured systems never face:
     - **In-Proof Semantic Grounding:** How to prove that an uninspected text input was correctly parsed (resolved via the Four-Layer Auditing Methodology).
     - **Soundness of Missing Evidence:** How to evaluate absent directives without laundering them into false passes (resolved via Kleene three-valued semantics and Theorem 1).
     - **Cryptographic Provenance Binding:** How to bind text proofs to physical infrastructure (resolved via TPM-backed L1 attestation and Theorem 2).
     - **Quantified Attack-Surface Leakage:** How to bound the intelligence released by compliance verdicts (resolved via QIF analysis).

---

### Reviewer 8 (Reproducibility & Open Science): "Can another researcher reproduce the main claims?"
* **Objection:** *"You evaluated 5,548 configurations, but do we have access to proprietary enterprise datasets? Can we run the live device probes?"*
* **Severity:** **Medium.**
* **Manuscript Location:** Appendix B, Appendix C, Section 8.1, Section 8.8.
* **Whether Manuscript Already Addresses It:** **Yes.** Full reproducibility package provided.
* **Technical Defense & Final Resolution:**
  1. **All 5,548 configurations are included in the public artifact repository.** They consist of publicly available academic datasets (Stanford HSA campus backbone, Internet2 Config2Spec), network fixtures, and synthetic mutants. No proprietary enterprise data was used.
  2. **Device Probing Reproducibility:** Behavioral probing uses open-source FRRouting 10.5.1 in Linux network namespaces; the complete automated test harness (`nos/probe.sh`) executes in ~3 minutes on any Linux/WSL2 system.
  3. **Hardware Independence:** All benchmarks reproduce on commodity x86 CPUs without requiring physical TPMs, discrete GPUs, or proprietary TEE hardware. Proprietary Arista cEOS images are explicitly declared as distribution-restricted under vendor EULA.

---

## 3. Hostile Reviewer Objection Resolution Matrix

| Reviewer Profile | Primary Objection | Severity | Addressed in Manuscript | Strengthened Location | Final Outcome |
| :--- | :--- | :---: | :---: | :--- | :---: |
| **Rev 1: Security** | False assurance via exporter subversion or key theft | Decisive | Yes | §2.3, §2.4, §8.8 (Probe 12), §13 | Defended via explicit C1/C2 boundary |
| **Rev 2: Systems** | Prover runtime (~171 s / 1M cycles) unscalable to fleets | High | Yes | §1, §8.4, §8.7, §11, §13 | Defended via asymmetric audit model |
| **Rev 3: Formal** | Theorems assume Leaf Soundness and enrolled inventory | High | Yes | §2.1, §5, §10, Appendix A | Defended via strict conditional scoping |
| **Rev 4: Network** | Text does not match runtime ASIC forwarding | Critical | Yes | §2.3, §2.4, §8.8, Table 7, §13 | Defended via 10 discrepancies & probes |
| **Rev 5: ZK/QIF** | Threshold leakage bound fails under multi-query composition | Critical | Yes | Abstract, §4.5, §8.3, §9, §13 | Defended via single-query scope & sequence model |
| **Rev 6: Methods** | Differential testing biased by shared author mental model | High | Yes | §1, §6.1, §6.2, §8.1, §8.2 | Defended via port fidelity & 325 mutants |
| **Rev 7: Novelty** | Engineering wrapper around RISC Zero | Decisive | Yes | §1, §2.3, §4.2, §4.3, §6, §12 | Defended via unstructured text challenges |
| **Rev 8: Repro** | Reproducibility and proprietary dataset access | Medium | Yes | Appendix B, Appendix C, §8.8 | Defended via open science artifact package |
