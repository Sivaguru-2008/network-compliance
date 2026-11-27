# Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration

> **⚠️ SUPERSEDED DRAFT (marked 2026-11-27). Do not cite numbers from this file.**
> It predates the revision-5 audit, which found that some of its figures are invalid:
> - **Batfish 472/481 (98.1%)**: produced by a script that never queried Batfish. Current: 372/374 decided verdicts agree (IOS 215/215, Junos 157/159), from the raw Batfish exports.
> - **Arista cEOS probes**: observations were hardcoded, not measured; withdrawn (`research/zk-compliance/results/invalid/`). Only FRRouting probes are claimed.
> - **Junos hand-labelled study**: withdrawn; its files are not usable as evidence.
> - **"+1.2% cycle overhead" (35-control pack)**: a hardcoded estimate; measured overhead is about +10%.
> - **77.7 s proving / 23.0 ms verification (TPM attestation)**: from a superseded guest build; stale.
>
> Current figures: `tdsc_source/main.tex`, `tdsc_submission/REVISION_NOTES.md`, and the top-level `README.md`.


**Anonymous Author(s)**  
*(Authors and affiliations omitted for double-blind review)*

---

## Abstract

Enterprises, carriers, and critical infrastructure operators must repeatedly prove to regulators, cyber-insurers, and customers that their network devices adhere to hardening baselines. Today, compliance auditing presents an intractable dilemma: an operator must either disclose raw device configurations—revealing cryptographic credential hashes, internal IP addressing topologies, access control lists (ACLs), and management plane architecture to third parties—or rely on unverifiable self-attestations. Furthermore, traditional compliance reports act as prioritized attack maps by explicitly enumerating failing controls.

This paper presents **zkNetAudit**, a system establishing a verifiable cryptographic trust boundary for network compliance evidence without configuration disclosure. Instead of transmitting configurations or trusting unverified assertions, an on-box agent signs the device's running configuration with a hardware-held key (e.g., TPM 2.0); an in-proof zero-knowledge virtual machine (zkVM) parses the raw vendor CLI text, normalizes security observations into an evidence model, evaluates rule packs under Kleene three-valued semantics, and emits a cryptographic receipt disclosing only an authorized compliance verdict. Because network configurations are unstructured, vendor-specific text, zkNetAudit embeds the parser, normalization grammar, and three-valued evaluation directly inside the proven statement, ensuring that unconfigured settings cannot be laundered into false compliance.

We explicitly separate what is cryptographically proven (**Auditor Fidelity, C1**) from what is operationally assumed (**Device Semantic Fidelity, C2**). Across 5,548 network configurations spanning Cisco IOS and Juniper Junos, zkNetAudit achieves 100% differential port-fidelity across 68,445 verdicts and 84,240 field observations against our reference implementation. Across 325 targeted compliance-sensitive mutants, it achieves 100% detection of intentional security regressions with zero false passes over the evaluated mutation corpus. On an emulated network operating system (FRRouting 10.5.1), 14 behavioral probes across eight controls yield seven agreements, five conservative disagreements, zero false assurances (no non-compliant runtime state certified as PASS), and expose an empirical export-omission failure. An end-to-end attestation with a TPM-held key proves in 77.7 s and verifies in 23.0 ms on commodity CPU hardware. Quantitative information-flow analysis establishes that while full reports leak 10.6 bits of exploitability data under an independent prior, a threshold policy leaks at most one bit of min-entropy under *any* prior for a single fixed binary observation.

---

## 1. Introduction

Network configuration is where critical infrastructure fails. Configuration errors have driven major outages and security breaches for decades \cite{mahajan2002bgp,yin2011empirical}, leading the security community to treat misconfigurations as systemic architectural challenges rather than isolated operator mistakes \cite{xu2013blame}. In response, regulatory standards (e.g., CIS Benchmarks \cite{cisbenchmarks}, DISA STIGs, PCI-DSS) mandate recurring audits demonstrating that routers, switches, and firewalls satisfy strict hardening policies. However, the evidence pipeline supporting this mandate is caught in a fundamental structural conflict: *the evidence required to verify compliance is simultaneously the network's most sensitive operational secret*.

To prove that cleartext transport is disabled or that administrative access is restricted, an operator must produce the device's configuration text. Yet that text discloses password hashes, SNMP community strings, internal IP addressing plans, firewall rules, and the topology of the management network. Exposing this file to third-party auditors, external compliance repositories, and cloud scanners creates the very security vulnerability that compliance mandates exist to prevent. Furthermore, the resulting compliance report is itself a prioritized attack map: an enumeration of failing controls tells an adversary exactly where to strike.

Existing approaches to compliance verification merely relocate the trust boundary rather than eliminating disclosure:
- **Centralized Auditing:** Requires complete disclosure of configurations to external auditors, creating severe supply-chain and data-leakage risks.
- **Self-Attestation:** Eliminates disclosure by having the operator run local scanners and report verdicts, but the resulting claims are unverifiable: nothing binds the reported verdicts to the configuration running on a physical device, to the benchmark intended by the verifier, or to a current point in time.
- **Trusted Execution Environments (TEEs):** Isolate computation within hardware enclaves (e.g., Intel SGX, AMD SEV), but tie trust to specific hardware vendors, proprietary microcode, and centralized online remote-attestation services, creating significant friction for cross-jurisdictional verification and long-term evidence archival.

This state of affairs leaves open a fundamental research question:
> *Can an auditor verify that a specific compliance computation was performed over an authenticated network configuration, while learning only the permitted compliance result rather than the configuration itself?*

Existing verification systems do not answer this question because they uniformly assume that configuration data is already exposed in the clear, structured, or trusted outside the verification boundary \cite{fogel2015batfish,beckett2017minesweeper}. While zero-knowledge (ZK) compliance systems have emerged for software bills of materials (SBOMs) \cite{castiglione2026verisbom,sorger2026zksbom}, machine-learning pipelines \cite{scaramuzza2025zkmlops}, and telemetry \cite{ramanan2025zkstar}, they operate exclusively on structured, pre-normalized data (e.g., JSON schemas, tensors, relational records).

The core technical challenge in network compliance is that configurations are *unstructured, heterogeneous, vendor-specific text*. Meaning depends entirely on grammatical interpretation: a missing directive may denote a secure default on one operating system and an open vulnerability on another. Consequently, compliance verification cannot simply evaluate a boolean predicate over clean inputs; *the parser, evidence normalization, and dialect handling must live directly inside the proven zero-knowledge statement*.

We present **zkNetAudit**, a system establishing a verifiable zero-knowledge trust boundary for network compliance. In zkNetAudit, a network device signs its running configuration using a hardware-isolated key; an in-proof zero-knowledge virtual machine (zkVM) parses the raw vendor text, normalizes security observations into an evidence model, evaluates rule packs under Kleene three-valued semantics, and emits a cryptographic receipt disclosing only an authorized compliance verdict. The verifier receives the proof, the rule-pack hash, the device identity, a freshness nonce, and the policy output, verifying compliance in milliseconds without learning the underlying configuration.

To prevent overclaiming, we explicitly formalize what is proven:
- **Proven (Auditor Fidelity, C1):** The committed, device-authenticated configuration text was evaluated by the committed rule pack using the specified in-proof auditor semantics inside the zkVM relation.
- **Not Proven (Device Semantic Fidelity, C2):** That the physical device's runtime forwarding hardware and ASIC state behave identically to the exported configuration text.

This distinction separates auditor fidelity from physical device semantics. While existing scanners assume C2 implicitly, zkNetAudit makes this boundary explicit, testable, and mathematically scoped.

### Contributions

1. **In-Proof Configuration Semantics:** We design and implement vendor parsers, evidence normalization, and three-valued Kleene evaluation directly inside the proven zkVM relation, eliminating untrusted preprocessors and making false compliance verdicts mathematically inconsistent with committed inputs.
2. **Provenance-Bound Compliance Protocol:** We develop an end-to-end attestation protocol cryptographically binding compliance receipts to device-held hardware keys (TPM 2.0), freshness nonces, pinned rule packs, and Merkle-committed fleet inventories, provably defeating configuration substitution and selective device omission.
3. **Four-Layer Parser Auditing Methodology:** We introduce a systematic validation methodology (differential port fidelity, metamorphic testing, targeted semantic mutation, and runtime device probing) designed to bridge the gap between port fidelity and runtime device behavior, motivated by an empirical false-pass analysis where two implementations shared a semantic misconception.
4. **Quantified Disclosure Bounds:** We establish a quantitative information-flow (QIF) framework proving tight min-entropy leakage bounds ($\le 1.0$ bit under any prior for single binary threshold policies) and characterizing empirical leakage under correlated priors and multi-epoch attestation schedules.

---

## 2. Problem Formulation and the C1/C2 Trust Boundary

### 2.1 Actors and System Model

We model compliance auditing with four primary entities:
- **Physical Network Device ($D$):** A network router, switch, or firewall possessing an asymmetric attestation key pair $(sk_d, pk_d)$. Private key $sk_d$ is isolated in hardware (e.g., TPM 2.0 or secure element). The device exports its running configuration $C$ and signs $\mathrm{SHA\text{-}256}(C)$ alongside a freshness nonce $N$ and timestamp $t$.
- **Prover (Network Operator, $\mathcal{P}$):** The entity administering the network. The prover holds configuration $C$ and device signatures, executes the zkVM guest to produce proof $\pi$, and submits $\pi$ with the public journal to the verifier.
- **Verifier ($\mathcal{V}$):** An external auditor, regulator, cyber-insurer, or client who requires cryptographic proof that the network adheres to compliance rules without receiving $C$.
- **Rule Publisher ($\mathcal{R}$):** An authoritative standards body (e.g., CIS, DISA) that publishes rule pack $R$ whose cryptographic digest $H(R)$ is publicly pinned.

#### Data Secrecy Model
- **Secret Inputs (held privately by Prover/Device):** Raw configuration text $C$, 256-bit commitment salt $s \leftarrow \{0,1\}^{256}$, and device private key $sk_d$.
- **Public Inputs (accessible to Verifier):** Rule-pack digest $H(R)$, device public key $pk_d$, freshness nonce $N$, timestamp $t$, disclosure policy $D$, commitment $\mathit{com}$, fleet inventory root $\rho$, zero-knowledge proof $\pi$, and policy output $\mathit{out}$.

### 2.2 Operational Requirements
- **R1 (Confidentiality):** The verifier learns only the authorized policy output $\mathit{out}$ and nothing else about $C$.
- **R2 (Provenance):** Receipts cryptographically bind to configurations signed by enrolled physical devices.
- **R3 (Freshness):** Receipts verify that the audit corresponds to an active, bounded time window.
- **R4 (Standard Integrity):** The rule pack and disclosure policy are pinned and tamper-evident.
- **R5 (Evidential Soundness):** Inconclusive or absent evidence cannot be laundered into a PASS verdict.
- **R6 (Fleet Completeness):** Multi-device audits cannot selectively omit non-compliant devices.

### 2.3 The Canonical Pipeline and C1/C2 Trust Boundary

Zero-knowledge proofs operate over mathematical relations. Proving that configuration $C$ yields compliance verdict PASS under auditor program $\mathcal{A}$ establishes **Auditor Fidelity (C1)**. It does *not* prove that the physical device's runtime packet forwarding conforms to that configuration (**Device Semantic Fidelity, C2**).

The evidence pipeline spans five stages:
$$\text{Device Runtime State} \xrightarrow{\text{(1)}} \text{Export Mechanism} \xrightarrow{\text{(2)}} \text{Authenticated Bytes} \xrightarrow{\text{(3)}} \text{In-Proof Parser/Evaluator} \xrightarrow{\text{(4)}} \text{Compliance Verdict}$$

The zkNetAudit cryptographic proof begins strictly at Stage 3. Stages 1 and 2 lie outside the proof relation.

```
+---------------------------------------------------------------------------------------+
|  OUTSIDE CRYPTOGRAPHIC PROOF (C2: Device Semantic Fidelity)                          |
|                                                                                       |
|  +--------------------+        (1) Export         +--------------------------------+  |
|  | Device Runtime     |  -----------------------> | Exported Configuration Text    |  |
|  | State (ASIC/Kernel)|                           | (show running-config)          |  |
|  +--------------------+                           +--------------------------------+  |
|                                                                  |                    |
|                                                    (2) TPM Sign  v                    |
|                                                   +--------------------------------+  |
|                                                   | Authenticated Bytes (sig, com) |  |
+---------------------------------------------------|-----------------------------------+
                                                    | (Crosses Cryptographic Boundary)
+---------------------------------------------------|-----------------------------------+
|  INSIDE ZERO-KNOWLEDGE PROOF (C1: Auditor Fidelity)v                                  |
|                                                                                       |
|  +---------------------------------------------------------------------------------+  |
|  | RISC Zero zkVM Guest Relation                                                   |  |
|  |                                                                                 |  |
|  |  +------------------+    +-------------------+    +--------------------------+  |  |
|  |  | In-Proof Parser  | -> | Evidence Model    | -> | Kleene 3-Valued Eval     |  |  |
|  |  | (Letter Buckets) |    | (Normalization)   |    | (Found, Absent, Unknown) |  |  |
|  |  +------------------+    +-------------------+    +--------------------------+  |  |
|  |                                                                |                |  |
|  |                                               (3) Policy D     v                |  |
|  |                                                   +--------------------------+  |  |
|  |                                                   | Authorized Disclosure    |  |  |
|  |                                                   | (out: bool / counts)     |  |  |
|  +---------------------------------------------------|--------------------------+--+  |
+------------------------------------------------------|--------------------------------+
                                                       |
                                        (4) Verify     v
                                       +--------------------------------+
                                       | External Verifier (ms check)   |
                                       +--------------------------------+
```

To prevent conflation, Table 1 delineates what zkNetAudit proves, operationally assumes, and treats as outside formal scope.

| Property | Proven (C1: Auditor Fidelity) | Operationally Assumed | Outside Scope (C2: Device Semantics) |
| :--- | :--- | :--- | :--- |
| **Configuration Text** | Matches hash signed by $pk_d$ | Device signs active running config (A6) | Volatile uncommitted CLI buffer |
| **Control Evaluation** | Sound under Kleene 3-valued semantics | Parser faithfully reflects intent (A4) | Runtime ASIC forwarding tables |
| **Benchmark Integrity**| Verified against pinned $H(R)$ | Standards body authored benign pack | Completeness of regulatory standard |
| **Freshness** | Nonce $N$, timestamp $t \in W$ | System clocks synchronized within $W$ | Future configuration modifications |
| **Fleet Completeness** | Merkle root $\rho$ covers enrolled keys | Enrolled inventory matches physical assets | Physical devices not in inventory |
| **Disclosure** | $\mathit{out} = D(\mathit{verdicts})$ | Zero-knowledge soundness of zkVM (A1) | Side channels / repeated churn leakage |

### 2.4 The Ten Operational Discrepancies of C2

Closing C2 completely is an unsolved challenge in networking. Ten operational discrepancies separate configuration text from runtime behavior:
1. **Running vs. Startup Configuration:** Unsaved volatile CLI edits diverge from persistent startup state.
2. **Exported Text vs. Forwarding State:** Control-plane configuration differs from compiled Forwarding Information Bases (FIB) and hardware TCAM entries.
3. **Implicit Platform Defaults:** Operating systems instantiate unwritten defaults that do not appear in text exports.
4. **Dynamically Derived State:** Routing adjacencies, interface statuses, and cryptographic session keys change dynamically at runtime.
5. **Omission of Active Directives (A5):** CLI export commands can omit active subsystems (e.g., logging daemons).
6. **Privilege-Dependent Views:** Exports generated under non-root privilege levels frequently mask directives.
7. **Export Syntax Dialects:** CLI text exports differ semantically from structured programmatic models (gNMI/RESTCONF).
8. **Stale Configuration Replay:** An operator captures an export prior to an unauthorized modification.
9. **Compromised Exporter:** A rootkit on the control plane emits sanitized configuration files.
10. **Hardware Key Custody:** Software-emulated signing keys lack physical bus-probing resistance.

zkNetAudit proves C1 cryptographically and binds C2 to the device's authenticated export. The remaining C2 gap is treated as an empirical boundary tested via behavioral probing (§8.8).

---

## 3. Threat Model and Assumptions

### 3.1 Adversarial Capabilities

We consider an untrusted prover that may attempt to claim compliance falsely, substitute sanitized configurations, replay old audits, or omit non-compliant devices. The verifier is honest-but-curious: it follows the verification protocol but attempts to extract sensitive configuration details or infer operational weaknesses from compliance receipts.

Table 2 formalizes eight specific threat vectors (T1–T8).

| Threat ID | Threat Name | Attacker Capability | Security Defense | Key Assumption | Empirical Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T1** | Fake PASS | Prover tampers with compute to claim compliance | zkVM computational soundness | A1 | Tampered journal rejected ($<1$ ms) |
| **T2** | Config Substitution | Prover signs benign decoy config for non-compliant router | In-proof ECDSA signature verification | A3, A6 | Unenrolled key rejected during witness generation |
| **T3** | Stale Replay | Prover replays historically compliant receipt | Freshness nonce $N$, time window $W$ | Clock Sync | Replayed receipt rejected 100% |
| **T4** | Fleet Omission | Prover drops failing router from aggregate proof | Merkle inventory root $\rho$ over sorted keys | A2 | Dropped router alters root; verification fails |
| **T5** | Policy Weakening | Prover audits against weakened rule pack or threshold | Public input pinning ($H(R), D$) | A2 | Mismatched pack digest rejected |
| **T6** | Parser Divergence | In-proof parser diverges from device semantics | Four-layer validation methodology | A4 | 14 live probes, 0 false assurance |
| **T7** | Verifier Extraction | Verifier reconstructs config text from receipt | zkVM zero-knowledge + salted commitment | A1, A2 | Computational indistinguishability |
| **T8** | Multi-Epoch Inference| Verifier maps attack surface across recurring audits | Minimum-disclosure threshold policies | QIF Bounds | Min-entropy leakage $\le 1.0$ bit for single query |

### 3.2 Operational Assumptions
- **A1 (zkVM Soundness and Zero-Knowledge):** The underlying proof system satisfies computational knowledge soundness and zero-knowledge against PPT adversaries.
- **A2 (Cryptographic Hashing):** SHA-256 is collision-resistant and behaves as a random oracle for commitments.
- **A3 (Signature Unforgeability & Key Custody):** ECDSA over NIST P-256 is EUF-CMA secure; device private keys $sk_d$ cannot be extracted from hardware.
- **A4 (Auditor Semantic Fidelity):** The in-proof parser and evaluation logic faithfully express the rule author's normative intent.
- **A5 (Export Completeness):** The device export CLI produces a complete configuration document rather than an excerpt omitting active settings.
- **A6 (Live Runtime Binding):** The device signs the configuration that is actively instantiated in its operational plane.

---

## 4. zkNetAudit Design

### 4.1 Provenance Tiers
- **Tier L0 (Unbound Commitment):** The prover proves compliance over configuration $C$ and commits to $\mathrm{SHA\text{-}256}(C)$. This proves that *a* compliant configuration exists, but does not bind it to any device.
- **Tier L1 (Device-Signed Export):** The device signs $\textsc{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$ with key $sk_d$. The zkVM verifies this signature inside the proof against enrolled public key $pk_d$. This tier is fully implemented and evaluated.
- **Tier L2 (Notarized Retrieval):** An external notary observes an authenticated TLS session (e.g., RESTCONF/gNMI) directly from the device in the style of DECO \cite{zhang2020deco}.

### 4.2 In-Proof Grammar Parsing with Letter Buckets

Network configurations require grammatical parsing. Cisco IOS uses an indentation-scoped, line-oriented CLI, while Juniper Junos uses hierarchical brace blocks with statement deactivation semantics (`deactivate` keywords).

The in-proof parser compiles into the zkVM guest. To optimize execution in a constraint-based zkVM, the parser indexes lines using letter buckets: lines are grouped by their initial ASCII character ($A$–$Z$). Because search patterns are fixed keywords (e.g., `snmp-server`, `line vty`), searches scan only lines in the relevant letter bucket, accelerating parsing by $2.9\times$ and eliminating over 70% of guest cycles (§7.2).

### 4.3 Kleene Three-Valued Evidence Semantics

Standard compliance verification relies on two-valued Boolean logic (True/False). In network configuration analysis, this binary model breaks down fundamentally. When an explicit security directive is absent from a configuration file, the operational meaning is inherently ambiguous: it may reflect an unconfigured vulnerability, a vendor-specific secure default, or an unmodeled configuration stanza. If an auditor coerces missing directives to False, it generates false alarms on devices operating under secure defaults. Worse, if an auditor coerces missing directives to True, it introduces silent false assurance by certifying insecure defaults as compliant.

To resolve this dilemma, zkNetAudit adopts Kleene's strong three-valued logic \cite{kleene1952}, evaluating conditions over truth values $\{\textsc{True}, \textsc{False}, \textsc{Unknown}\}$. The parser extracts observations categorized as:
- **Found:** Explicit directive observed at line $k$ with parsed value $v$.
- **Absent (Conclusive):** Directive omitted where platform semantics guarantee a known default (e.g., absence of `aaa new-model` conclusively denotes disabled AAA).
- **Unknown (Ambiguous):** Directive omitted where platform defaults vary across operating system releases or firmware trains.

Rule evaluations combine leaf observations monotonically under Kleene connectives:
- $\textsc{True} \lor \textsc{Unknown} = \textsc{True}$, but $\textsc{False} \lor \textsc{Unknown} = \textsc{Unknown}$
- $\textsc{False} \land \textsc{Unknown} = \textsc{False}$, but $\textsc{True} \land \textsc{Unknown} = \textsc{Unknown}$

A control evaluating to \textsc{Unknown} emits the verdict \textsc{Needs\_Review}, making missing evidence provably visible to the verifier.

### 4.4 Compliance Proof Statement

The per-device zkVM guest relation executes:
$$\mathit{rp} = \mathrm{SHA\text{-}256}(R)$$
$$\mathit{com} = \mathrm{SHA\text{-}256}(\textsc{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$$
$$\mathrm{ECDSA.Vfy}\big(pk_d, \textsc{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C), \sigma\big) \stackrel{?}{=} 1$$
$$\mathit{out} = D\big(\mathcal{E}(R, \mathcal{P}_v(C))\big)$$

The public journal outputs $(\mathit{rp}, \mathit{com}, pk_d, N, t, D, \mathit{out})$. Here, $\mathit{com}$ is a hiding commitment over $C$ salted with uniform 32-byte string $s$. The single hash $\mathrm{SHA\text{-}256}(C)$ serves both the signature verification and the commitment, eliminating redundant hashing in the guest.

### 4.5 Disclosure Policies ($D$)

The disclosure function $D$ maps the raw verdict vector $V \in \{\textsc{Pass}, \textsc{Fail}, \textsc{Review}\}^m$ to an authorized output:
- **`full`:** Emits the full per-control verdict vector $V$, hiding only $C$.
- **`counts`:** Emits the aggregate count triple $(n_{\text{pass}}, n_{\text{fail}}, n_{\text{review}})$.
- **`threshold`$(\tau, \mathit{crit})$:** Emits a single bit: true if all critical controls pass and overall pass rate exceeds $\tau$\%, with review never counting toward compliance.
- **`non-regression`:** Emits a bit verifying that no previously passing control has regressed to fail relative to an enrolled historical commitment.

---

## 5. Formal Security Properties

### Definition 1 (Leaf Soundness)
A leaf observation over field $f$ is sound if, whenever it evaluates to definite truth (or falsity), the corresponding property holds (or fails) in every physical device state consistent with observation $f$.

### Lemma 1 (Monotonicity)
Kleene's strong three-valued connectives ($\land, \lor, \neg$) are monotone with respect to the information ordering $\textsc{Unknown} \sqsubseteq \textsc{True}$ and $\textsc{Unknown} \sqsubseteq \textsc{False}$.

### Theorem 1 (Soundness of Three-Valued Compliance Evaluation)
If all leaf observations are sound under A4, then for every evaluated control, a \textsc{Pass} verdict implies that the control holds in every device state consistent with the parser's observations, and \textsc{Fail} implies it fails in every such state. A control with missing or ambiguous evidence evaluates to \textsc{Needs\_Review}.

### Theorem 2 (Provenance and Freshness Soundness)
Under A1–A3, if a verifier accepts receipt $\pi$ with public inputs $(H(R), pk_d, N, t, D, \mathit{out})$, then except with negligible probability there exists a configuration $C$ such that device $pk_d$ signed $\textsc{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$, the output $\mathit{out}$ equals $D(\mathcal{E}(R, \mathcal{P}_v(C)))$, and $\mathit{com}$ binds $C$.

### Theorem 3 (Fleet Omission Resistance)
Let $S$ be the enrolled inventory and $\rho$ its Merkle root. If a verifier accepts a fleet receipt carrying $(\rho, |S|, H(R), D, W)$, then except with negligible probability there exists a set of valid receipts $\Pi$ such that $\mathrm{Keys}(\Pi) = S$ exactly, with no omissions, duplicates, or substitutions.

### Theorem 4 (Configuration Confidentiality)
Under A1 and A2, the verifier's view is simulatable given only the public inputs and policy output $\mathit{out}$.

*(Complete proofs appear in Appendix A).*

---

## 6. Auditing an In-Proof Parser (Methodological Contribution)

Embedding a configuration parser inside a zero-knowledge proof creates a novel verification challenge: *if the verifier cannot inspect the private input, how can it verify that the parser interpreted the configuration correctly?*

### 6.1 The Shared Misconception Lesson: Port Fidelity $\neq$ Ground-Truth Correctness

During system development, we ported an existing compliance auditor from Python to Rust. A differential test across all 68,445 verdicts showed 100% agreement between the Python implementation and the Rust zkVM guest.

However, subsequent behavioral probing on live devices revealed that an interface-level command (`logging event link-status`) had been misclassified as an active remote syslog host in the parser grammar. As a result, both implementations issued a false PASS on devices that lacked remote logging servers entirely.

Because both implementations were authored from the same underlying mental model, differential testing was blind to the error:
> *Agreement between two implementations by the same authors measures port fidelity, not semantic correctness.*

Differential testing catches syntax translation errors and regex porting discrepancies, but cannot detect shared specification errors. Genuine assurance requires independent semantic validation against physical or emulated runtime device behavior.

### 6.2 The Four Validation Layers

To provide defense-in-depth against parser defects, zkNetAudit establishes four validation layers:
1. **Layer 1: Differential Port Fidelity:** Verifies implementation consistency between the Python reference and Rust zkVM guest across 5,548 configurations (68,445 verdicts).
2. **Layer 2: Metamorphic Fuzz Testing:** Tests grammar resilience under whitespace mutations, indentation shifts, comment injections, and malformed inputs (4,000 configurations).
3. **Layer 3: Targeted Semantic Mutation:** Tests semantic sensitivity by systematically weakening and hardening 325 targeted security controls relative to human-authored control intent.
4. **Layer 4: Device Behavioral Probing:** Evaluates configuration verdicts against observable runtime behavior on running network operating systems (14 probes across 8 controls).

Only Layer 4 provides direct behavioral validation; Layers 1–3 provide implementation and sensitivity guarantees.

---

## 7. Implementation and zkVM Optimizations

zkNetAudit comprises 2,700 lines of Rust core logic and 640 lines of Python harness. The core compiles with `no_std` to run natively as well as inside the RISC Zero 3.0.6 zkVM. The same source code executes in both environments, ensuring byte-identical execution.

### 7.1 Four In-Guest Optimizations
1. **O1 (Raw Frame Streaming):** Standard `serde` serialization widens bytes to 32-bit words, causing cycle inflation. We stream raw length-prefixed byte slices directly into guest memory.
2. **O2 (Letter-Bucketed Parsing):** The guest parser indexes lines into 26 alphabetic buckets ($A$–$Z$) based on their first character. Search queries scan only matching buckets, accelerating parsing by $2.9\times$.
3. **O3 (Binary Rule-Pack Encoding):** Rule packs are pre-compiled to canonical binary bytecode, cutting rule-decoding overhead by 78%.
4. **O4 (Unified Hashing):** The guest computes $\mathrm{SHA\text{-}256}(C)$ in a single pass, using the digest for both ECDSA signature verification and the salted hiding commitment $\mathit{com}$.

### 7.2 Optimization Impact

On a baseline 8 KB Cisco IOS configuration (`bbrb`), these optimizations reduced guest cycles from 2.69M to 0.50M—an **81% cycle reduction**. Prover runtime dropped from 968 s to 176 s on a commodity CPU.

---

## 8. Experimental Evaluation

Our evaluation answers eight research questions:
- **RQ1 (Fidelity):** Does the in-proof auditor match the reference auditor? (§8.1)
- **RQ2 (Mutation Sensitivity):** Does the auditor detect intentional security regressions? (§8.2)
- **RQ3 (Disclosure Leakage):** How much information is leaked across disclosure policies? (§8.3)
- **RQ4 (Fleet Scaling):** Does verification scale to multi-device networks? (§8.4)
- **RQ5 (Security Defenses):** Does the system resist active adversarial attacks? (§8.5)
- **RQ6 (Rule-Pack Evolution):** How does the system handle upgraded standards? (§8.6)
- **RQ7 (Prover Performance):** What are the computational proving costs? (§8.7)
- **RQ8 (Behavioral Probing):** Do configuration verdicts match live device behavior? (§8.8)

### 8.1 RQ1: Differential Port Fidelity

We evaluate differential port fidelity over 5,548 configurations:
- 16 operational Cisco IOS configurations from the Stanford campus backbone (79 to 1,465 lines).
- 10 operational Juniper Junos configurations from Internet2 Config2Spec (426 to 2,756 lines).
- 39 complete network fixtures (21 IOS, 18 Junos).
- 1,158 syntactic fragments (790 IOS, 368 Junos).
- 4,000 adversarial metamorphic fuzz configurations (2,000 per vendor).
- 325 compliance-sensitive mutants (192 IOS, 133 Junos).

| Corpus Partition | Configs | Verdicts | Agreement | Parse Rejections |
| :--- | :---: | :---: | :---: | :---: |
| Stanford IOS (production) | 16 | 208 | 100% | 0 |
| IOS complete fixtures | 21 | 273 | 100% | 0 |
| IOS syntactic fragments | 790 | 10,270 | 100% | 0 |
| IOS adversarial fuzz mutants | 2,000 | 23,283 | 100% | 209 |
| IOS compliance-sensitive mutants | 192 | 2,496 | 100% | 0 |
| Internet2 Junos (production) | 10 | 130 | 100% | 0 |
| Junos complete fixtures | 18 | 234 | 100% | 0 |
| Junos syntactic fragments | 368 | 4,225 | 100% | 43 |
| Junos adversarial fuzz mutants | 2,000 | 25,597 | 100% | 31 |
| Junos compliance-sensitive mutants | 133 | 1,729 | 100% | 0 |
| **Total Evaluation Corpus** | **5,548** | **68,445** | **100%** | **283 (209 IOS, 74 Junos)** |

*Differential port-fidelity results: 100% agreement across all 68,445 verdicts and 84,240 field observations.*

Both implementations reject identically on invalid syntax (209 IOS, 74 Junos). We emphasize that this experiment establishes *port fidelity*, not ground-truth device correctness.

### 8.2 RQ2: Compliance-Sensitive Mutation Sensitivity

To test whether the auditor reliably detects security regressions, we generate 325 targeted mutants across the 26 production backbone configurations spanning 13 security control classes (authentication, credentials, login banners, idle timeouts, logging, management ACLs, HTTP servers, cleartext transport, NTP, password length, SNMP communities, and SSH versions).

Across the evaluated mutation corpus (325 targeted mutants across 13 security control classes), the in-proof auditor achieves **100% detection over the evaluated mutation corpus** (192/192 IOS, 133/133 Junos) with **zero false passes** and zero collateral movement across unrelated controls. This 100% detection rate is bounded strictly to the evaluated mutation corpus and does not generalize to arbitrary human typographical mistakes or unmodeled syntax.

### 8.3 RQ3: Quantitative Information Flow and Disclosure Leakage

We evaluate information leakage across disclosure policies using Shannon mutual information $I(V;\mathit{out})$, min-entropy leakage, and attack leakage (guessing probability over exploitable vulnerabilities).

| Prior Distribution | $H(V)$ | `full` | `counts` | `threshold` | Attack Leakage (`counts`) | Attack Leakage (`threshold`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Template ($\varepsilon = 0.02$) | 5.60 | 5.60 | 4.00 | 0.000 | 1.11 | 0.00 |
| Template ($\varepsilon = 0.05$) | 7.75 | 7.75 | 4.39 | 0.000 | 0.90 | 0.00 |
| Template ($\varepsilon = 0.10$) | 10.56 | 10.56 | 4.70 | 0.000 | 0.59 | 0.00 |
| Template ($\varepsilon = 0.25$) | 16.08 | 16.08 | 5.09 | 0.001 | 0.15 | 0.00 |
| Independent Prior | 10.64 | 10.64 | 4.30 | 0.000 | 0.62 | 0.00 |
| Uniform Prior | 20.61 | 20.61 | 5.39 | 0.001 | 0.11 | 0.00 |

*Shannon leakage (bits) under the correlated template prior family and its limits by exact enumeration over all $3^{13} = 1,594,323$ verdict vectors.*

Under the independent prior, publishing `full` leaks 10.64 bits, raising an adversary's probability of identifying exploitable controls from 33% to 100%. In contrast, `threshold` leaks 0.00 bits of attack intelligence.

#### Single-Query Min-Entropy Bound
Because disclosure policies are deterministic functions, min-entropy leakage is bounded by $\log_2|\mathcal{Y}|$ \cite{smith2009qif,braun2009capacity}. For a single binary threshold evaluation ($|\mathcal{Y}|=2$), min-entropy leakage is at most $\log_2(2) = \mathbf{1.0\text{ bit}}$ under *any* prior distribution whatsoever.

#### Multi-Epoch Temporal Leakage
Over an operational sequence of monthly audits ($T=12$), a static configuration leaks exactly 0.966 bits across the entire year—identical to a single audit. Repetition does not leak; only configuration churn ($\rho$) increases leakage, but knowledge of current exploitable weaknesses never increases by more than 0.15 bits.

### 8.4 RQ4: Fleet Scaling and Omission Resistance

We evaluate recursive fleet proofs across 2, 4, and 8 devices.
- **Constant Receipt Size:** The recursive seal size is exactly **222,668 bytes** ($\approx 222.7$ KB) across 2, 4, and 8 devices.
- **Constant Verification Latency:** Verification time remains strictly flat at **11.6 to 12.4 ms** on host CPU.
- **Prover Scaling:** Prover runtime scales linearly with member segments at $\approx 30$–$40$ s per segment (99.3 s for 2 devices, 247.4 s for 4 devices, 451.2 s for 8 devices).

Attempting to omit a non-compliant router or alter the key sequence changes Merkle root $\rho$, causing immediate verification failure (Theorem 3).

### 8.5 RQ5: Security Defenses Under Adversarial Attacks
- **T1 (Tampered Journal):** Altering the output verdict bit from FAIL to PASS results in immediate cryptographic rejection ($<1$ ms).
- **T2 (Configuration Substitution):** Presenting a signature from an un-enrolled key or altering configuration bytes after signing terminates witness generation.
- **T3 (Stale Replay):** Replaying historical receipts with expired timestamps ($t \notin W$) or mismatched nonces $N$ fails verification 100%.
- **T4 (Fleet Omission):** Proving a subset of $k-1$ devices diverges from root $\rho$ and is rejected.
- **T5 (Policy Weakening):** Proving against a relaxed rule pack $H(R')$ fails verifier digest assertion.

### 8.6 RQ6: Rule-Pack Evolution (DoD STIG)

We evaluate rule-pack evolution by testing an upgraded 14-control DoD STIG pack against the 13-control CIS pack over 827 Cisco IOS configurations.

| Rule Pack | Controls | Total Verdicts | Agreement | Guest Cycles (8 KB) | Guest Cycles (77 KB) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| CIS Benchmark (IOS) | 13 | 10,751 | 100% | 499,356 | 3,114,820 |
| DoD STIG Profile (IOS) | 14 | 11,578 | 100% | 496,218 | 3,111,402 |

The guest evaluates the stricter pack across all 827 configurations with 100% agreement. Guest cycles change by less than 0.7%, confirming that proving cost is dominated by configuration parsing rather than rule count.

### 8.7 RQ7: Prover Performance and Cost Model

Hardware benchmarks run on an AMD Ryzen 7 250 (16 vCPUs, 12 GB RAM, WSL2 Linux).

| Configuration | Platform | File Size | Segments | Prove Time (s) | Verify Time (ms) | Seal Size |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `bbrb` | Cisco IOS | 8.4 KB | 1 | 175.8 s | 26.2 ms | 281 KB |
| `roza` | Cisco IOS | 15.1 KB | 2 | 194.8 s | 38.1 ms | 537 KB |
| `bbra` | Cisco IOS | 21.9 KB | 2 | 293.4 s | 37.4 ms | 549 KB |
| `soza` | Cisco IOS | 32.0 KB | 2 | 324.2 s | 43.0 ms | 562 KB |
| `yoza` | Cisco IOS | 76.8 KB | 4 | 841.7 s | 157.2 ms | 1.12 MB |
| `salt` | Juniper Junos | 156.0 KB | 10 | 1,792.0 s | 192.4 ms | 2.77 MB |

*Proving and verification costs across production backbone configurations (one segment $\approx 10^6$ cycles).*

Proving time scales linearly with guest execution cycles at approximately **171 s per million cycles** on a single laptop CPU. Across 3 repeated runs, wall-clock proving time exhibited a coefficient of variation (CV) of 4%–12% due to core scheduling and thermal throttling; guest cycles are strictly deterministic.

### 8.8 RQ8: Behavioral Validation via Live Device Probing

We integrate an emulated network operating system (FRRouting 10.5.1) directly into the test loop, evaluating 14 behavioral probes across 7 boot configurations and 8 security controls.

| Probe # | Control | Probe Action | Observed Runtime State | Config Verdict | Outcome |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | CIS-IOS-1.2.9 | Measure idle VTY session close | Closed at 4.5 s | PASS | **Agree** |
| 2 | CIS-IOS-1.2.9 | Measure idle VTY session close | Open through 20 s cap | FAIL | **Agree** |
| 3 | VTY-ACCESS-CLASS | Connection from 127.0.0.1 (in ACL) | Login prompt admitted | FAIL | **Harness Check** |
| 4 | VTY-ACCESS-CLASS | Connection from 127.0.0.2 (out ACL) | Connection refused | FAIL | **Conservative** |
| 5 | VTY-ACCESS-CLASS | Connection with ACL removed | Login prompt admitted | FAIL | **Agree** |
| 6 | CIS-IOS-1.4.1-1.4.2| Inspect credential hashing | Plaintext absent | FAIL | **Conservative** |
| 7 | CIS-IOS-1.4.1-1.4.2| Inspect cleartext secret | Plaintext present | FAIL | **Agree** |
| 8 | CIS-IOS-1.6-BANNER | Probe connection banner | Notice displayed | PASS | **Agree** |
| 9 | CIS-IOS-1.2.2 | Inspect raw TCP payload on wire | Cleartext transport | NEEDS_REVIEW | **Conservative** |
| 10 | CIS-IOS-1.6-BANNER | Probe connection banner | No banner shown | FAIL | **Agree** |
| 11 | CIS-IOS-2.2.2-2.2.4| Inspect active file logging | Log file grew | FAIL | **Conservative** |
| 12 | *(Assumption A5)*| Check active log file in export | Directive absent from export | n/a | **A5 Finding** |
| 13 | CIS-IOS-1.5.2-1.5.3| Inspect open listening sockets | No SNMP on UDP 161 | PASS (by absence) | **Agree** |
| 14 | CIS-IOS-2.1-HTTP | Inspect open listening sockets | No HTTP daemon active | NEEDS_REVIEW | **Conservative** |

*Device-in-the-loop probe outcomes: 7 agreements, 5 conservative disagreements, 1 harness check, 1 A5 export failure, and **zero false assurance**.*

#### Key Findings
- **Zero False Assurance:** Across all 14 probes, the auditor produced zero instances where a non-compliant runtime state was certified as PASS.
- **Conservative Disagreements:** Five probes resulted in conservative disagreements (emitting FAIL or NEEDS_REVIEW on compliant or ambiguous states) due to dialect mismatches.
- **Empirical Failure of Assumption A5:** Probe 12 revealed that FRRouting logged traffic to a CLI-configured destination, but its exported `show running-config` omitted the directive entirely. This provides tangible empirical proof that C1 $\neq$ C2.

#### End-to-End TPM 2.0 Attestation
We evaluate an end-to-end attestation pipeline using an emulated TPM 2.0 (`swtpm` 0.10.1). An on-box agent signs the device export using `tpm2_sign` with an isolated P-256 key (`fixedtpm|fixedparent|sensitivedataorigin`). The zkVM verifies the signature inside the proof. Prover runtime was **77.69 s** (1 segment, 524,288 cycles) and verification required **23.0 ms**.

---

## 9. Quantitative Information-Flow Analysis

Let $V \in \mathcal{V} = \{\textsc{Pass}, \textsc{Fail}, \textsc{Review}\}^m$ be the compliance verdict vector and $D: \mathcal{V} \to \mathcal{Y}$ be the disclosure policy.

### 9.1 Prior-Independent Min-Entropy Bound
By the deterministic channel capacity theorem \cite{smith2009qif,braun2009capacity}, min-entropy leakage $\mathcal{L}_{ML}$ is bounded by the logarithm of the channel range cardinality:
$$\mathcal{L}_{ML}(D) = \sup_{\pi} \big( H_{\infty}(\pi) - H_{\infty}(\pi / D) \big) \le \log_2 |\mathcal{Y}|$$

For any binary disclosure policy (such as `threshold` with a fixed threshold), $|\mathcal{Y}| = 2$. Therefore:
$$\mathcal{L}_{ML}(\textsc{threshold}) \le \log_2(2) = \mathbf{1.0\text{ bit}}$$
This bound holds under *any* prior distribution whatsoever.

### 9.2 Limitations of the Information Model
1. **Repeated Queries:** The $\le 1.0$-bit bound applies strictly to a single fixed binary observation. Repeated queries over churning devices compose linearly up to $T$ bits across $T$ observation epochs.
2. **Prior Sensitivity of Full Reports:** Full report leakage depends heavily on prior correlations: uniform priors report 20.61 bits, while templated priors report 5.60 to 16.08 bits.

---

## 10. Fleet Recursive Attestation

To prevent selective omission (T4), zkNetAudit aggregates member receipts recursively. The verifier publishes Merkle root $\rho = \mathrm{MerkleRoot}(pk_1, \dots, pk_k)$ over the sorted enrolled device keys $S$.

The recursive aggregator verifies:
1. Valid receipt seal $\pi_i$ for each device $i$.
2. Strict key ordering: $pk_1 < pk_2 < \dots < pk_k$.
3. Public input consistency: identical $H(R)$ and $D$ across all receipts.
4. Freshness window compliance: $t_i \in W$.
5. Merkle root equality: $\mathrm{MerkleRoot}(pk_1, \dots, pk_k) \stackrel{?}{=} \rho$.

The aggregated receipt requires exactly **222,668 bytes** and verifies in **11.6 to 12.4 ms** regardless of fleet size ($k \in \{2, 4, 8\}$).

---

## 11. Architectural Discussion and TEE Comparison

### 11.1 Native Execution vs. zkVM Proving

We benchmark native execution against zkVM proving across all production configurations.

| Configuration | Size | Parse + Evaluate | + ECDSA Signature Check | Proved (zkVM) | Slowdown Ratio |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `bbrb` | 8.4 KB | 35 $\mu$s | 275 $\mu$s | 175.8 s | $6.4 \times 10^5$ |
| `roza` | 15.1 KB | 72 $\mu$s | 262 $\mu$s | 194.8 s | $7.4 \times 10^5$ |
| `bbra` | 21.9 KB | 83 $\mu$s | 267 $\mu$s | 293.4 s | $1.1 \times 10^6$ |
| `soza` | 32.0 KB | 102 $\mu$s | 296 $\mu$s | 324.2 s | $1.1 \times 10^6$ |
| `yoza` | 76.8 KB | 225 $\mu$s | 431 $\mu$s | 841.7 s | $2.0 \times 10^6$ |

*Native execution vs. zero-knowledge proving. Native execution is 6 orders of magnitude faster ($262\,\mu$s vs. 176~s).*

Native execution represents the computational floor for a TEE. We concede that TEEs are computationally far cheaper. However, they establish fundamentally different trust dependencies.

### 11.2 Trust Dependencies Comparison

| Dimension | Native Execution | Hardware TEE (SGX/SEV) | zkNetAudit (zkVM) |
| :--- | :--- | :--- | :--- |
| **Configuration Privacy**| None (cleartext) | Enclave memory isolation | Cryptographic zero-knowledge |
| **Trust Root** | Host OS, kernel, admin | Silicon vendor, microcode, vendor PKI | Open math, device key custody |
| **Prover Latency** | Microseconds | Microseconds | Minutes |
| **Verifier Latency** | Microseconds | Milliseconds (quote verification)| Milliseconds (proof verification)|
| **Evidence Archival** | Ephemeral | Degrades with PKI certificate revocation| Perpetually verifiable offline |
| **C2 Semantic Gap** | Present | Present | Present (explicitly bounded) |

zkNetAudit does not eliminate trust; it relocates it from proprietary hardware vendors and centralized online attestation PKIs to public cryptographic primitives and device key custody.

---

## 12. Related Work

1. **Network Configuration Verification:** Batfish \cite{fogel2015batfish}, Minesweeper \cite{beckett2017minesweeper}, Plankton \cite{prabhu2020plankton}, and Tiramisu \cite{abhashkumar2020tiramisu} model control planes and data planes. All require configurations in the clear. zkNetAudit verifies compliance while preserving configuration privacy.
2. **Privacy-Preserving Network Verification:** SPIDeR \cite{zhao2012spider}, IVeri \cite{luo2022iveri}, and Seagull \cite{daneshamooz2024seagull} verify interdomain routing properties via MPC. Zero-Knowledge Middleboxes \cite{grubbs2022zkmiddleboxes} verify encrypted traffic. None parse vendor-specific configuration text.
3. **Zero-Knowledge Compliance:** VeriSBOM \cite{castiglione2026verisbom} and zkSBOM \cite{sorger2026zksbom} prove properties of software bills of materials; ZKMLOps \cite{scaramuzza2025zkmlops} proves ML pipeline integrity; zkSTAR \cite{ramanan2025zkstar} verifies industrial telemetry. All operate on structured, pre-normalized schemas.
4. **Remote and Property Attestation:** The IETF RATS architecture \cite{rfc9334,rfc9683} and property-based attestation \cite{sadeghi2004pba,chen2006pbaprotocol} attest binary hashes. zkNetAudit attests declarative compliance over private text configurations.
5. **Confidential Computing:** Enclave-based network analyzers protect execution memory but depend on silicon vendor roots of trust and are vulnerable to microarchitectural side channels.

---

## 13. Limitations

We explicitly identify ten limitations:
1. **The C1/C2 Semantic Gap:** zkNetAudit proves that the exported configuration matches the compliance specification; it does not eliminate the gap between configuration text and runtime ASIC forwarding.
2. **Export Completeness (A5):** As demonstrated in Probe 12, network operating systems can omit active configuration settings from their exports.
3. **Prover Computational Cost:** Generating proofs requires minutes per device, making zkNetAudit suitable for recurring compliance audits but impractical for sub-second line-rate monitoring.
4. **Repeated-Query Composition:** The $\le 1.0$-bit leakage bound applies strictly to a single fixed binary threshold evaluation; repeated queries over churning devices compose up to $T$ bits across $T$ epochs.
5. **Vendor Dialect Coverage:** The current implementation parses Cisco IOS and Juniper Junos; supporting additional dialects requires implementing corresponding in-proof parsers.
6. **Physical Key Custody:** Our testbed evaluates software-emulated TPM keys (`swtpm`); physical tamper resistance against decapping or bus probing is an operational assumption.
7. **Parser Correctness Assumptions (A4):** The in-proof parser is assumed to implement the rule author's normative intent; shared specification errors can affect both reference and guest implementations.
8. **FRRouting Behavioral Scope:** Behavioral probing was conducted on an open-source routing daemon rather than proprietary hardware switch ASICs.
9. **Information-Theoretic Modeling Assumptions:** Prior distributions are empirical approximations of operational networks.
10. **Corpus Scope:** Production backbone configurations were drawn from academic datasets (Stanford HSA, Internet2 Config2Spec) supplemented by network test fixtures and synthetic mutants.

---

## 14. Conclusion

Compliance auditing has long forced network operators to choose between disclosing sensitive configuration attack surfaces and relying on unverifiable self-attestations. zkNetAudit resolves this tension by establishing a zero-knowledge trust boundary over raw vendor configuration text. By combining hardware-bound device provenance, in-proof parsing, Kleene three-valued evidence evaluation, and bounded disclosure policies, zkNetAudit enables operators to prove compliance in minutes while verifiers check evidence in milliseconds—ensuring compliance without disclosure.

---

## Appendix A: Proofs of Lemmas and Theorems

### Proof of Lemma 1 (Monotonicity)
*Proof.* Follows from case analysis over the truth tables of Kleene strong connectives ($\land, \lor, \neg$). Conjunction $\land$ satisfies $\textsc{True} \land \textsc{Unknown} = \textsc{Unknown}$ and $\textsc{False} \land \textsc{Unknown} = \textsc{False}$. Disjunction is dual. Both operations are monotone under the information ordering $\textsc{Unknown} \sqsubseteq \textsc{True}$ and $\textsc{Unknown} \sqsubseteq \textsc{False}$. $\square$

### Proof of Theorem 1 (Soundness of Three-Valued Compliance Evaluation)
*Proof.* By structural induction over the condition tree of control $c$.
- **Base Case:** Leaf observations satisfy soundness by Definition 1. If an observation evaluates to \textsc{True}, the field directive was explicitly parsed and verified. If \textsc{Absent}, platform semantics conclusively guarantee the default. If ambiguous, it evaluates to \textsc{Unknown}.
- **Inductive Step:** For conjunction $c_1 \land c_2$, the result is \textsc{True} if and only if both $c_1$ and $c_2$ evaluate to \textsc{True}. By the inductive hypothesis, each holds in every consistent device state; hence their conjunction holds. If any child evaluates to \textsc{Unknown} and no child is \textsc{False}, the conjunction evaluates to \textsc{Unknown}. Disjunction follows dually.
Thus, a \textsc{Pass} verdict is emitted only when the control condition holds in all consistent device states. Ambiguous evidence evaluates to \textsc{Needs\_Review}. $\square$

### Proof of Theorem 2 (Provenance and Freshness Soundness)
*Proof.* By assumption A1 (zkVM soundness), acceptance of receipt $\pi$ implies a valid execution of the guest relation. Equation (1) asserts that rule pack $R$ matches public digest $H(R)$. Equation (3) verifies an ECDSA signature under public key $pk_d$ over $\textsc{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$. By A3 (EUF-CMA unforgeability), only the entity possessing $sk_d$ could produce this signature within window $t \in W$. Equation (2) binds $C$ to hiding commitment $\mathit{com}$. Breaking any property reduces to breaking A1, A2, or A3. $\square$

### Proof of Theorem 3 (Fleet Omission Resistance)
*Proof.* Acceptance of the recursive fleet receipt implies valid execution of the aggregator over member receipts $\Pi$. The aggregator asserts: (1) strictly ascending public keys $pk_1 < pk_2 < \dots < pk_k$, precluding duplicate keys; (2) that the Merkle root of the public keys equals $\rho$. Under A2 (collision resistance), finding a set $\mathrm{Keys}(\Pi) \neq S$ producing root $\rho$ requires finding a hash collision. Omitting any device alters the root; adding devices violates the committed size $|S|$. $\square$

### Proof of Theorem 4 (Configuration Confidentiality)
*Proof.* By assumption A1 (zero-knowledge), the zkVM receipt $\pi$ is simulatable given only the public journal. In the journal, commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\textsc{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ is hiding because salt $s$ is chosen uniformly from $\{0,1\}^{256}$. Under A2 (random oracle model), $\mathit{com}$ is computationally indistinguishable from a uniform random string. Hence, the verifier learns nothing beyond public inputs and authorized output $\mathit{out}$. $\square$

---

## Appendix B: Open Science and Reproducibility

All source code, verification toolchains, and evaluation datasets required to reproduce this paper are available in an anonymous repository for double-blind review:  
`https://anonymous.4open.science/r/zknetaudit-submission`

- **Hardware Requirements:** Commodity x86 CPU with at least 8 cores and 12 GB RAM running Linux or WSL2 (Ubuntu 22.04+). No discrete GPU, hardware TPM chip, or specialized virtualization hardware is required.
- **Execution Times:** Complete reproduction takes approximately 3.0 hours: differential testing (10 min), mutation testing (4 min), leakage analysis (2 min), single-device proving (35 min), multi-run repeats (75 min), fleet scaling (50 min), device probing (3 min), and TPM attestation (3 min).
- **Proprietary Software Exclusions:** Arista cEOS test scripts are provided, but the proprietary container image is excluded due to vendor EULA restrictions.

---

## Appendix C: Ethical Considerations

This research evaluates compliance auditing techniques without processing private enterprise secrets. Production configurations were drawn exclusively from public research archives (Stanford HSA, Internet2 Config2Spec). Device probing was performed on isolated local network namespaces running open-source FRRouting 10.5.1 over loopback interfaces. The mutation engine alters configuration syntax to test auditor sensitivity and does not generate exploit payloads.
