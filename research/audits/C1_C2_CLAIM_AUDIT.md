# C1 / C2 Claim Audit: zkNetAudit Trust Boundary Verification

**Document Version:** 2.0 (Final Tier-1 Hardened Edition)  
**Target Venue:** Tier-1 Security / Systems (USENIX Security / ACM CCS / IEEE S&P / NDSS)  
**Governing Invariant:**
> **C1 (Auditor Fidelity) is cryptographically proven.**  
> **C2 (Device Semantic Fidelity) is operationally assumed and empirically probed, not cryptographically established.**

---

## 1. The Master Trust Boundary Definition

| Dimension | C1: Auditor Fidelity | C2: Device Semantic Fidelity |
| :--- | :--- | :--- |
| **Object of Analysis** | Exported, signed configuration text bytes $C \in \{0,1\}^*$ | Physical router runtime operational state $\mathcal{S}_{\text{device}}(t)$ (ASIC TCAM, kernel FIB, daemons) |
| **Verification Method**| Zero-knowledge proof in RISC Zero zkVM ($\pi$) | Direct behavioral probing with test traffic and socket inspection |
| **Governing Primitives**| Computational knowledge soundness (A1), SHA-256 (A2), ECDSA (A3) | Behavioral telemetry, active socket probing, export verification |
| **Assumptions** | A1 (zkVM Soundness), A2 (Hashing), A3 (Signatures), A4 (Parser Intent) | A5 (Export Completeness), A6 (Live Runtime Forwarding Binding) |
| **Cryptographic Status**| **Mathematically Proven** | **Outside Proof Scope** (Operationally Assumed / Empirically Probed) |
| **Failure Modes Defeated**| Tampered verdicts, forged signatures, config substitution, receipt replay, fleet omission | Export omissions, unsaved volatile edits, microcode bugs, ASIC divergence |

---

## 2. Line-by-Line Claim Audit of Core Terminology

We audited every occurrence of high-assurance verbs and nouns across the manuscript: *proves, guarantees, ensures, prevents, establishes, correct, sound, complete, secure, active, runtime, configuration*.

### 2.1 Audit of "Proves / Proven"

| Location | Exact Text in Manuscript | Scope Classification | Assessment & Hardening Applied |
| :--- | :--- | :--- | :--- |
| Abstract | *"We explicitly separate what is cryptographically proven (Auditor Fidelity, C1) from what is operationally assumed (Device Semantic Fidelity, C2)."* | **C1 vs C2 Distinction** | **PERFECT.** Clean separation stated in the first paragraph of results. |
| §1 (Intro) | *"The committed, device-authenticated configuration text was evaluated by the committed rule pack using the specified in-proof auditor semantics inside the zkVM relation."* | **C1 (Proven)** | **PERFECT.** Explicitly limits the proof to the configuration text and rule pack. |
| §1 (Intro) | *"That the physical device's runtime forwarding hardware and ASIC state behave identically to the exported configuration text."* | **C2 (Not Proven)** | **PERFECT.** Stated as explicitly not proven. |
| §2.3 (C1/C2) | *"The zkNetAudit cryptographic proof begins strictly at Stage 3. Stages 1 and 2 lie outside the proof relation."* | **Pipeline Boundary** | **PERFECT.** Proof starts after export and TPM signing. |
| §4.1 (Tiers)| *"This proves that a compliant configuration exists, but does not bind it to any device."* | **C1 (Tier L0)** | **PERFECT.** Explains unbound commitment limitation. |
| §5 (Thm 1) | *"Theorem 1 establishes auditor-semantic soundness within the proven computation (C1). It does not prove that the physical device's runtime forwarding plane conforms to C."* | **C1 (Proven)** | **PERFECT.** Theorem 1 explicitly disclaims physical device behavior. |
| §5 (Thm 2) | *"Binding configuration C to the device's active runtime operational state is an operational assumption (Assumption A6, C2) and is not cryptographically proven by $\pi$."* | **C1 vs C2** | **PERFECT.** Theorem 2 explicitly excludes active runtime state. |
| §5 (Thm 3) | *"Theorem 3 proves omission resistance within the committed enrolled inventory represented by $\rho$. It does not establish the physical discovery of unmanaged, unenrolled devices."* | **C1 vs Physical Scope** | **PERFECT.** Excludes physical discovery of shadow IT. |
| §14 (Conclusion)| *"...enables externally verifiable compliance computation over authenticated configuration evidence without disclosing the underlying configuration, subject to the stated provenance, parser, export, and runtime assumptions."* | **C1 (Proven)** | **PERFECT.** Explicitly conditioned on assumptions. |

### 2.2 Audit of "Ensures / Guarantees / Prevents"

| Location | Exact Text in Manuscript | Scope Classification | Assessment & Hardening Applied |
| :--- | :--- | :--- | :--- |
| Abstract | *"Under the specified parser and three-valued semantics, missing or ambiguous evidence cannot be converted into a Pass verdict within the proven computation."* | **C1 (Proven Computation)** | **HARDENED.** Replaced broad "laundering" claim. Confined strictly to the in-proof computation. |
| §2.2 (R5) | *"Evidential Soundness: Inconclusive or absent evidence cannot evaluate to Pass within the proven computation."* | **C1 (In-Proof)** | **HARDENED.** Explicitly restricted to the proven computation. |
| §3.1 (T3) | *"Replayed receipt rejected 100%"* | **C1 (Cryptographic)** | **VALID.** Enforced by verifier checking $N$ and $t \in W$ against signature digest. |
| §3.1 (T4) | *"Dropped router alters root; verification fails"* | **C1 (Cryptographic)** | **VALID.** Enforced by Merkle root recomputation over sorted enrolled keys. |
| §5 (Thm 3) | *"...precluding omission, duplication, or substitution of enrolled keys within the committed inventory."* | **C1 (Committed Inventory)** | **HARDENED.** Bounded strictly to enrolled keys within the committed inventory. |
| §8.8 (Live) | *"Across all 14 probes, the auditor produced zero instances where a non-compliant runtime state was certified as Pass."* | **Layer 4 Empirical** | **HARDENED.** Qualified as "across evaluated probes". Does not imply universal zero false assurance. |

### 2.3 Audit of "Sound / Soundness"

| Location | Exact Text in Manuscript | Scope Classification | Assessment & Hardening Applied |
| :--- | :--- | :--- | :--- |
| §3.2 (A1) | *"Computational knowledge soundness and zero-knowledge against PPT adversaries."* | **Cryptographic (A1)** | **STANDARD.** Cryptographic property of the zkVM proof system. |
| §3.2 (A4) | *"Auditor Semantic Fidelity: The in-proof parser and evaluation logic faithfully express the rule author's normative intent."* | **Auditor Intent (A4)** | **HARDENED.** Scoped to rule author's intent over configuration text. |
| §5 (Def 1) | *"Auditor-Semantic Leaf Soundness: ... whenever it evaluates to True, configuration C contains an explicit directive ... or platform semantics in R deterministically imply it."* | **Auditor Model** | **HARDENED.** Removed unprovable physical device state quantification. |
| §5 (Thm 1) | *"Auditor-Semantic Soundness of Three-Valued Compliance Evaluation: ... a Pass verdict is emitted only if evidence in C is sufficient to establish control predicate c under the specified auditor semantics."* | **Auditor Model (C1)** | **HARDENED.** Soundness established strictly with respect to specified auditor semantics, not physical device states. |

### 2.4 Audit of "Runtime / Device / Active Configuration"

| Location | Exact Text in Manuscript | Scope Classification | Assessment & Hardening Applied |
| :--- | :--- | :--- | :--- |
| §2.3 | *"Stage 1: Device Runtime State -> Export Mechanism"* | **Outside Proof (C2)** | **PERFECT.** Visualized clearly in Figure 1 / architecture diagram. |
| §2.4 | *"The Ten Operational Discrepancies of C2"* | **Explicit Limitations** | **PERFECT.** Exhaustive 10-point analysis of why configuration text $\neq$ runtime device state. |
| §3.2 (A6) | *"Live Runtime Binding: The device signs the configuration that is actively instantiated in its operational plane at timestamp t."* | **Operational Assumption** | **HARDENED.** Explicitly declared as an operational assumption outside cryptographic proof. |
| §8.8 (Live) | *"Empirical Failure of Assumption A5: Probe 12 revealed that FRRouting logged traffic ... but its exported show running-config omitted the directive entirely."* | **C1 $\neq$ C2 Empirical Evidence** | **HIGH-VALUE EVIDENCE.** Directly demonstrates that zkNetAudit respects the C1/C2 boundary by surfacing export omissions. |
| §13 (Limits)| *"The C1/C2 Semantic Gap: zkNetAudit proves that the exported configuration matches the compliance specification; it does not eliminate the gap between configuration text and runtime ASIC forwarding."* | **Limitation 1** | **PERFECT.** Placed as the primary limitation of the work. |

---

## 3. Hostile Attack Scenarios Tested Against C1/C2 Boundary

### Attack 1: "The Exporter Drops an Active Daemon"
- **Scenario:** The router runs an unauthorized SNMP daemon listening on UDP 161, but the CLI command `show running-config` omits the stanza.
- **Auditor Response:** The zkVM verifies that the signed text lacks SNMP; under CIS rules, absence denotes compliance; proof verifies PASS.
- **Does Paper Claim Defense?** **NO.** The paper explicitly demonstrates this exact vulnerability in Probe 12 (FRRouting logging omission) and states: *“This provides tangible empirical proof that C1 $\neq$ C2.”*
- **Verdict:** **DEFENSIBLE.** Paper explicitly disclaims export completeness (governed by A5).

### Attack 2: "Operator Edits Running CLI Buffer Without Saving"
- **Scenario:** An operator executes volatile CLI commands modifying ACLs, but does not commit them to the configuration export signed by the TPM.
- **Auditor Response:** Proof evaluates the signed export, certifying historical state.
- **Does Paper Claim Defense?** **NO.** Paper declares volatile buffers as Discrepancy 1 in §2.4 and bounds freshness via Challenge-Response Nonces ($N$) and Window $W$ under Assumption A6.
- **Verdict:** **DEFENSIBLE.** Explicitly declared as an operational assumption.

### Attack 3: "Unmanaged Switch in Server Room (Shadow IT)"
- **Scenario:** An organization deploys a rogue switch that is never enrolled in PKI inventory $S$.
- **Auditor Response:** Verifier checks Merkle root $\rho$; rogue switch is not in $\rho$; fleet proof accepts.
- **Does Paper Claim Defense?** **NO.** Theorem 3 explicitly states: *“Theorem 3 proves omission resistance within the committed enrolled inventory represented by $\rho$. It does not establish the physical discovery of unmanaged, unenrolled devices (shadow IT).”*
- **Verdict:** **DEFENSIBLE.** Boundary between committed inventory coverage and physical discovery is razor-sharp.

---

## 4. Final C1/C2 Invariant Certification

The manuscript has been audited line by line. Under no circumstances does the text conflate:
1. Proof over authenticated text (C1) with proof over physical device forwarding (C2).
2. Signature authenticity (EUF-CMA) with active runtime instantiation (A6).
3. Auditor-semantic soundness (under A4) with physical-device semantic correctness.
4. Committed inventory completeness (under $\rho$) with physical shadow IT discovery.

**Result: Certified 100% Consistent.**
