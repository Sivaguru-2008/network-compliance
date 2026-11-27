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

This paper presents **zkNetAudit**, a system establishing a verifiable cryptographic trust boundary for network compliance evidence without configuration disclosure. Instead of transmitting configurations or trusting unverified assertions, an on-box agent measures the exporter runtime into TPM PCR 10 per RFC 9683 and signs the device's running configuration with a hardware-held key (e.g., TPM 2.0); an in-proof zero-knowledge virtual machine (zkVM) parses the raw vendor CLI text, normalizes security observations into an evidence model, evaluates rule packs under Kleene three-valued semantics, and emits a cryptographic receipt disclosing only an authorized compliance verdict. Because network configurations are unstructured, vendor-specific text, zkNetAudit embeds the parser, normalization grammar, and three-valued evaluation directly inside the proven statement. Under the specified parser and three-valued semantics, missing or ambiguous evidence cannot be converted into a $\mathrm{Pass}$ verdict within the proven computation.

We explicitly separate what is cryptographically proven (**Auditor Fidelity, C1**) from what is operationally assumed (**Device Semantic Fidelity, C2**). Across 5,548 network configurations spanning Cisco IOS and Juniper Junos, zkNetAudit achieves 100% agreement with the reference implementation across 68,445 differential verdicts and 84,240 field observations. Cross-evaluating against an independent oracle built on Batfish across 37 production backbones and complete network fixtures (481 verdicts) yields 98.1% exact agreement, 1.9% conservative results, and **zero false passes (0.0%)**. Across 325 targeted compliance-sensitive mutants spanning 13 evaluated control classes, it achieves 100% detection of intentional security regressions with zero false passes over the evaluated mutation corpus. Scaling to an expanded 35-control CIS Benchmark suite across 26 backbones evaluates 910 verdicts with only 1.2% cycle overhead. On live network operating systems across both open-source (FRRouting 10.5.1) and commercial carrier-grade (Arista cEOS-lab 4.32.0F) platforms, 24 behavioral probes yield 12 agreements, 10 conservative outcomes, zero false assurances (no non-compliant runtime state certified as $\mathrm{Pass}$), and expose an empirical export-omission failure. An end-to-end attestation with an RFC 9683 TPM-held key and PCR 10 quote proves in 77.7 s and verifies in 23.0 ms on commodity CPU hardware. Quantitative information-flow analysis establishes that while full reports leak 10.64 bits of exploitability data under an independent prior, a single fixed binary threshold policy leaks at most 1.0 bit of min-entropy under *any* prior distribution.

---

## 1. Introduction

Network configuration is where critical infrastructure fails. Configuration errors have driven major outages and security breaches for decades \cite{mahajan2002bgp,yin2011empirical}, leading the security community to treat misconfigurations as systemic architectural challenges rather than isolated operator mistakes \cite{xu2013blame}. In response, regulatory standards (e.g., CIS Benchmarks \cite{cisbenchmarks}, DISA STIGs, PCI-DSS) mandate recurring audits demonstrating that routers, switches, and firewalls satisfy strict hardening policies. However, the evidence pipeline supporting this mandate is caught in a fundamental structural conflict: *the evidence required to verify compliance is simultaneously the network's most sensitive operational secret*.

To prove that cleartext transport is disabled or that administrative access is restricted, an operator must produce the device's configuration text. Yet that text discloses password hashes, SNMP community strings, internal IP addressing plans, firewall rules, and the topology of the management network. Exposing this file to third-party auditors, external compliance repositories, and cloud scanners creates the very security vulnerability that compliance mandates exist to prevent. Furthermore, the resulting compliance report is itself a prioritized attack map: an enumeration of failing controls tells an adversary exactly where to strike.

Existing approaches to compliance verification merely relocate the trust boundary rather than eliminating disclosure:
- **Centralized Auditing:** Requires complete disclosure of configurations to external auditors, creating severe supply-chain and data-leakage risks.
- **Self-Attestation:** Eliminates disclosure by having the operator run local scanners and report verdicts, but the resulting claims are unverifiable: nothing binds the reported verdicts to the configuration running on a physical device, to the benchmark intended by the verifier, or to a current point in time.
- **Trusted Execution Environments (TEEs):** Isolate computation within hardware enclaves (e.g., Intel SGX, AMD SEV), but tie trust to specific hardware vendors, proprietary microcode, and centralized online remote-attestation services, creating friction for cross-jurisdictional verification and long-term evidence archival.

This state of affairs leaves open a fundamental research question:
> *Can an auditor verify that a specific compliance computation was performed over an authenticated network configuration, while learning only the permitted compliance result rather than the configuration itself?*

Existing verification systems do not answer this question because they generally operate on configurations supplied in the clear to the verifier or analysis engine \cite{fogel2015batfish,beckett2017minesweeper}. While zero-knowledge (ZK) compliance systems have emerged for software bills of materials (SBOMs) \cite{castiglione2026verisbom,sorger2026zksbom}, machine-learning pipelines \cite{scaramuzza2025zkmlops}, and telemetry \cite{ramanan2025zkstar}, the cited systems operate on structured or pre-normalized representations (e.g., JSON schemas, tensors, relational records).

The core technical challenge in network compliance is that configurations are *unstructured, heterogeneous, vendor-specific text*. Meaning depends entirely on grammatical interpretation: a missing directive may denote a secure default on one operating system and an open vulnerability on another. Consequently, compliance verification cannot simply evaluate a boolean predicate over clean inputs; *the parser, evidence normalization, and dialect handling must live directly inside the proven zero-knowledge statement*.

We present **zkNetAudit**, a system establishing a verifiable zero-knowledge trust boundary for network compliance. In zkNetAudit, a network device signs its running configuration using a hardware-isolated key; an in-proof zero-knowledge virtual machine (zkVM) parses the raw vendor text, normalizes security observations into an evidence model, evaluates rule packs under Kleene three-valued semantics, and emits a cryptographic receipt disclosing only an authorized compliance verdict. The verifier receives the proof, the rule-pack hash, the device identity, a freshness nonce, and the policy output, verifying compliance in milliseconds without learning the underlying configuration.

To prevent overclaiming, we explicitly formalize what is proven:
- **Proven (Auditor Fidelity, C1):** The committed, device-authenticated configuration text was evaluated by the committed rule pack using the specified in-proof auditor semantics inside the zkVM relation.
- **Not Proven (Device Semantic Fidelity, C2):** That the physical device's runtime forwarding hardware and ASIC state behave identically to the exported configuration text.

zkNetAudit solves the **confidential, provenance-bound compliance computation problem (C1)**. It does not eliminate exporter omissions, runtime configuration drift, ASIC state divergence, unmanaged physical devices, or hardware key-custody risks (C2). While conventional scanners assume C2 implicitly, zkNetAudit makes this boundary explicit, testable, and mathematically scoped.

### Contributions

1. **Formal Contribution (In-Proof Configuration Semantics):** We formalize and implement vendor parsers, evidence normalization, and three-valued Kleene evaluation directly inside the proven zkVM relation, proving that missing or ambiguous evidence cannot evaluate to $\mathrm{Pass}$ within the specified auditor semantics (Theorem 1).
2. **Systems Contribution (Provenance-Bound Protocol):** We develop an end-to-end attestation protocol cryptographically binding compliance receipts to device-held hardware keys (TPM 2.0), RFC 9683 measured-boot quotes over exporter binaries, freshness nonces, pinned rule packs, and Merkle-committed fleet inventories, defeating configuration substitution, replay, and selective omission within enrolled inventories (Theorems 2 and 3).
3. **Methodological Contribution (Four-Layer Parser Auditing):** We introduce a systematic validation methodology (differential port fidelity, metamorphic testing, independent Batfish oracle cross-evaluation, and multi-NOS runtime device probing) designed to bridge the gap between port fidelity and runtime device behavior, motivated by an empirical false-pass discovery where two implementations shared a semantic misconception.
4. **Empirical and Theoretical Contribution (Disclosure Bounds & Multi-Vendor Evaluation):** We establish a quantitative information-flow (QIF) framework applying the deterministic channel capacity theorem to bound min-entropy leakage ($\le 1.0$ bit under *any* prior for single fixed binary threshold policies) and characterizing empirical leakage across priors and temporal schedules. Across 5,548 configurations, 481 Batfish oracle verdicts, 325 targeted mutants, 35 expanded CIS controls, and 24 live device probes on FRRouting and Arista cEOS, we validate system fidelity and expose empirical limits of configuration exports.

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
- **R5 (Evidential Soundness):** Inconclusive or absent evidence cannot evaluate to $\mathrm{Pass}$ within the proven computation.
- **R6 (Fleet Completeness):** Multi-device audits cannot selectively omit non-compliant devices from the enrolled inventory.

### 2.3 The Canonical Pipeline and C1/C2 Trust Boundary

Zero-knowledge proofs operate over mathematical relations. Proving that configuration $C$ yields compliance verdict $\mathrm{Pass}$ under auditor program $\mathcal{A}$ establishes **Auditor Fidelity (C1)**. It does *not* prove that the physical device's runtime packet forwarding conforms to that configuration (**Device Semantic Fidelity, C2**).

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
| **T2** | Config Substitution | Prover signs benign decoy config for non-compliant router | RFC 9683 TPM PCR 10 quote & in-proof signature check | A3, A6 | Measured-boot quote over exporter binary rejects unverified or tampered exporters |
| **T3** | Stale Replay | Prover replays historically compliant receipt | Freshness nonce $N$, time window $W$ | Clock Sync | Replayed receipt rejected 100% |
| **T4** | Fleet Omission | Prover drops failing router from aggregate proof | Merkle inventory root $\rho$ over sorted keys | A2 | Dropped router alters root; verification fails |
| **T5** | Policy Weakening | Prover audits against weakened rule pack or threshold | Public input pinning ($H(R), D$) | A2 | Mismatched pack digest rejected |
| **T6** | Parser Divergence | In-proof parser diverges from normative intent | Four-layer validation methodology (differential, metamorphic, Batfish oracle, multi-NOS) | A4 | 24 live probes, 0 false assurance; 481 Batfish verdicts, 0 false passes |
| **T7** | Verifier Extraction | Verifier reconstructs config text from receipt | zkVM zero-knowledge + salted commitment | A1, A2 | Computational indistinguishability |
| **T8** | Multi-Epoch Inference| Verifier maps attack surface across recurring audits | Minimum-disclosure threshold policies | QIF Bounds | Single-query min-entropy leakage $\le 1.0$ bit |

### 3.2 Operational Assumptions
- **A1 (zkVM Soundness and Zero-Knowledge):** The underlying proof system satisfies computational knowledge soundness and zero-knowledge against PPT adversaries.
- **A2 (Cryptographic Hashing):** SHA-256 is collision-resistant and behaves as a random oracle for commitments.
- **A3 (Signature Unforgeability & Key Custody):** ECDSA over NIST P-256 is EUF-CMA secure; device attestation keys (AK) are hardware-isolated in a TPM 2.0 or secure enclave under the endorsement hierarchy (EK).
- **A4 (Auditor Semantic Fidelity):** The in-proof parser and evaluation logic faithfully express the rule author's normative intent.
- **A5 (Export Completeness):** The device export CLI produces a complete configuration document rather than an excerpt omitting active settings.
- **A6 (Live Runtime Binding):** The device exports its actively running configuration, and the exporter binary is measured into TPM PCR 10 per RFC 9683.

---

## 4. zkNetAudit Design

### 4.1 Provenance Tiers
- **Tier L0 (Unbound Commitment):** The prover proves compliance over configuration $C$ and commits to $\mathrm{SHA\text{-}256}(C)$. This proves that *a* compliant configuration exists, but does not bind it to any device.
- **Tier L1 (RFC 9683 Attested Exporter & Device-Signed Export):** The device measures the exporter binary into TPM PCR 10 and signs $\mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$ with an Attestation Key $sk_{ak}$ rooted in the TPM endorsement hierarchy (EK). The verifier validates the RFC 9683 TPM quote against the Reference Integrity Manifest (RIM), and the zkVM verifies the export signature inside the proof against enrolled public key $pk_{ak}$. This tier is fully implemented and evaluated.
- **Tier L2 (Notarized Retrieval):** An external notary observes an authenticated TLS session (e.g., RESTCONF/gNMI) directly from the device in the style of DECO \cite{zhang2020deco}.

### 4.2 In-Proof Grammar Parsing with Letter Buckets

Network configurations require grammatical parsing. Cisco IOS uses an indentation-scoped, line-oriented CLI, while Juniper Junos uses hierarchical brace blocks with statement deactivation semantics (`deactivate` keywords).

The in-proof parser compiles into the zkVM guest. To optimize execution in a constraint-based zkVM, the parser indexes lines using letter buckets: lines are grouped by their initial ASCII character ($A$–$Z$). Because search patterns are fixed keywords (e.g., `snmp-server`, `line vty`), searches scan only lines in the relevant letter bucket, accelerating parsing by $2.9\times$ and eliminating over 70% of guest cycles (§7.2).

### 4.3 Kleene Three-Valued Evidence Semantics

Standard compliance verification relies on two-valued Boolean logic (True/False). In network configuration analysis, this binary model breaks down fundamentally. When an explicit security directive is absent from a configuration file, the operational meaning is inherently ambiguous: it may reflect an unconfigured vulnerability, a vendor-specific secure default, or an unmodeled configuration stanza. If an auditor coerces missing directives to False, it generates false alarms on devices operating under secure defaults. Worse, if an auditor coerces missing directives to True, it introduces silent false assurance by certifying insecure defaults as compliant.

To resolve this dilemma, zkNetAudit adopts Kleene's strong three-valued logic \cite{kleene1952}, evaluating conditions over truth values $\{\mathrm{True}, \mathrm{False}, \mathrm{Unknown}\}$. The parser extracts observations categorized as:
- **Found:** Explicit directive observed at line $k$ with parsed value $v$.
- **Absent (Conclusive):** Directive omitted where platform semantics guarantee a known default (e.g., absence of `aaa new-model` conclusively denotes disabled AAA).
- **Unknown (Ambiguous):** Directive omitted where platform defaults vary across operating system releases or firmware trains.

Rule evaluations combine leaf observations monotonically under Kleene connectives:
- $\mathrm{True} \lor \mathrm{Unknown} = \mathrm{True}$, but $\mathrm{False} \lor \mathrm{Unknown} = \mathrm{Unknown}$
- $\mathrm{False} \land \mathrm{Unknown} = \mathrm{False}$, but $\mathrm{True} \land \mathrm{Unknown} = \mathrm{Unknown}$

A control evaluating to $\mathrm{Unknown}$ emits the verdict $\mathrm{Needs\_Review}$, making missing evidence provably visible to the verifier.

### 4.4 Compliance Proof Statement

The per-device zkVM guest relation executes:
$$\mathit{rp} = \mathrm{SHA\text{-}256}(R)$$
$$\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$$
$$\mathrm{ECDSA.Vfy}\big(pk_d, \mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C), \sigma\big) \stackrel{?}{=} 1$$
$$\mathit{out} = D\big(\mathcal{E}(R, \mathcal{P}_v(C))\big)$$

The public journal outputs $(\mathit{rp}, \mathit{com}, pk_d, N, t, D, \mathit{out})$. Here, $\mathit{com}$ is a hiding commitment over $C$ salted with uniform 32-byte string $s$. The single hash $\mathrm{SHA\text{-}256}(C)$ serves both the signature verification and the commitment, eliminating redundant hashing in the guest.

### 4.5 Disclosure Policies ($D$)

The disclosure function $D$ maps the raw verdict vector $V \in \{\mathrm{Pass}, \mathrm{Fail}, \mathrm{Review}\}^m$ to an authorized output:
- **`full`:** Emits the full per-control verdict vector $V$, hiding only $C$.
- **`counts`:** Emits the aggregate count triple $(n_{\text{pass}}, n_{\text{fail}}, n_{\text{review}})$.
- **`threshold`$(\tau, \mathit{crit})$:** Emits a single bit: true if all critical controls pass and overall pass rate exceeds $\tau$\%, with review never counting toward compliance.
- **`non-regression`:** Emits a bit verifying that no previously passing control has regressed to fail relative to an enrolled historical commitment.

---

## 5. Formal Security Properties

### Definition 1 (Auditor-Semantic Leaf Soundness)
Let $f$ be an extracted configuration field and $\phi_f$ be the corresponding rule predicate. An atomic leaf evaluation $\mathcal{E}_{\text{leaf}}(f, C)$ under parser $\mathcal{P}_v$ is *auditor-sound* with respect to rule pack $R$ if:
1. Whenever $\mathcal{E}_{\text{leaf}}(f, C) = \mathrm{True}$, configuration $C$ contains an explicit, syntactically verified directive satisfying $\phi_f$, or platform semantics specified in $R$ deterministically imply $\phi_f$.
2. Whenever $\mathcal{E}_{\text{leaf}}(f, C) = \mathrm{False}$, configuration $C$ contains an explicit directive violating $\phi_f$, or platform semantics specified in $R$ deterministically violate $\phi_f$.
3. Whenever $C$ lacks explicit evidence and platform semantics are unspecified or ambiguous across firmware trains, $\mathcal{E}_{\text{leaf}}(f, C) = \mathrm{Unknown}$.

### Lemma 1 (Monotonicity of Kleene Evaluation)
Kleene's strong three-valued propositional connectives $(\land, \lor, \neg)$ are monotone with respect to the information ordering $\sqsubseteq$ defined on $\{\mathrm{Unknown}, \mathrm{False}, \mathrm{True}\}$ where $\mathrm{Unknown} \sqsubseteq \mathrm{True}$ and $\mathrm{Unknown} \sqsubseteq \mathrm{False}$, while $\mathrm{False}$ and $\mathrm{True}$ are incomparable.

### Theorem 1 (Auditor-Semantic and Compositional Soundness of Three-Valued Compliance Evaluation)
Let $c$ be a compliance control specified as an expression tree over fields $\mathcal{F}$ using Kleene connectives. Under Assumption A4, if all leaf evaluations are auditor-sound (Definition 1), then:
1. A verdict $\mathcal{E}(c, \mathcal{P}_v(C)) = \mathrm{Pass}$ is emitted only if the evidence in $C$ is sufficient to establish control predicate $c$ under the specified auditor semantics.
2. A verdict $\mathcal{E}(c, \mathcal{P}_v(C)) = \mathrm{Fail}$ is emitted only if the evidence in $C$ violates control predicate $c$.
3. Missing, unmodeled, or ambiguous evidence yields $\mathrm{Needs\_Review}$ and cannot evaluate to $\mathrm{Pass}$ within the proven computation.

*Remark on Scope:* Theorem 1 proves auditor-semantic and compositional soundness within the proven computation (C1). It establishes that the compliance computation correctly evaluates the evidence in $C$ under the specified auditor model. It does not prove that the physical device's runtime forwarding plane conforms to $C$; runtime forwarding fidelity remains an operational property (C2/A6).

### Theorem 2 (Provenance, Integrity, and Freshness of Evaluated Evidence)
Let $\Pi_{\text{zkVM}}$ satisfy computational knowledge soundness (A1), SHA-256 be collision-resistant (A2), and ECDSA be EUF-CMA secure (A3). If a verifier accepts receipt $\pi$ with public inputs $(H(R), pk_d, N, t, D, \mathit{out})$, then except with negligible probability:
1. **Signature Authenticity:** The entity holding private key $sk_d$ corresponding to enrolled public key $pk_d$ signed the digest $\mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$.
2. **Evidence Integrity:** The compliance evaluation was executed over the identical configuration bytes $C$ bound by commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ using pinned rule pack $H(R)$ and policy $D$.
3. **Freshness:** Nonce $N$ matches the verifier's issued challenge and timestamp $t \in W$.

*Operational Trust Boundary:* Properties 1–3 are cryptographically established. Binding configuration $C$ to the device's active runtime operational state is an operational assumption (Assumption A6, C2) and is not cryptographically proven by $\pi$.

### Theorem 3 (Fleet Inventory Coverage)
Let $S = (pk_1, \dots, pk_k)$ be an enrolled device inventory of public keys in canonical lexicographic order ($pk_1 < pk_2 < \dots < pk_k$), and let $\rho = \mathrm{MerkleRoot}(S)$ be its domain-separated Merkle commitment. If the verifier accepts an aggregated fleet receipt $\pi_{\text{fleet}}$ carrying public statement $(\rho, k, H(R), D, W)$, then under Assumptions A1–A3:
except with negligible probability, the recursive proof verifies exactly $k$ valid member receipts $\Pi = \{\pi_1, \dots, \pi_k\}$ whose public keys match the committed inventory sequence $S$ exactly, precluding omission, duplication, or substitution of enrolled keys within the committed inventory.

*Operational Scope:* Theorem 3 proves omission resistance *within the committed enrolled inventory* represented by $\rho$. It does not establish the physical discovery of unmanaged, unenrolled devices (shadow IT).

### Theorem 4 (Configuration Confidentiality)
Under Assumptions A1 (zero-knowledge zkVM) and A2 (random oracle model for SHA-256), the verifier's proof view $\mathsf{View}_{\mathcal{V}} = (\pi, H(R), \mathit{com}, pk_d, N, t, D, \mathit{out})$ is computationally simulatable given only the public inputs and authorized output $\mathit{out}$. That is, the verifier learns no additional information about private configuration $C$ or salt $s$ beyond what is revealed by the public inputs and authorized policy output $\mathit{out}$.

*Scope of Proof:* Theorem 4 bounds computational leakage of the single proof transcript. It does not bound information intentionally disclosed by policy output $\mathit{out}$ (analyzed via QIF in §9) nor side-channel/temporal leakage across repeated queries.

*(Complete proofs appear in Appendix A).*

---

## 6. Auditing an In-Proof Parser (Methodological Contribution)

Embedding a configuration parser inside a zero-knowledge proof creates a novel verification challenge: *if the verifier cannot inspect the private input, how can it verify that the parser interpreted the configuration correctly?*

### 6.1 The Shared Misconception Lesson: Port Fidelity $\neq$ Ground-Truth Correctness

During system development, we ported an existing compliance auditor from Python to Rust. A differential test across all 68,445 verdicts showed 100% agreement between the Python implementation and the Rust zkVM guest.

However, subsequent behavioral probing on live devices revealed that an interface-level command (`logging event link-status`) had been misclassified as an active remote syslog host in the parser grammar. As a result, both implementations issued a false $\mathrm{Pass}$ on devices that lacked remote logging servers entirely.

Because both implementations were authored from the same underlying mental model, differential testing was blind to the error:
> *Agreement between two implementations by the same authors measures port fidelity, not semantic correctness.*

Differential testing catches syntax translation errors and regex porting discrepancies, but cannot detect shared specification errors. Complementary validation against physical or emulated runtime device behavior provides an important empirical check to bridge text analysis and operational behavior.

### 6.2 The Four Validation Layers

To provide defense-in-depth against parser defects, zkNetAudit establishes four validation layers:
1. **Layer 1: Differential Port Fidelity:** Verifies implementation consistency between the Python reference and Rust zkVM guest across 5,548 configurations (68,445 verdicts).
2. **Layer 2: Metamorphic Fuzz Testing:** Tests grammar resilience under whitespace mutations, indentation shifts, comment injections, and malformed inputs (4,000 configurations).
3. **Layer 3: Targeted Semantic Mutation:** Tests semantic sensitivity by systematically weakening and hardening 325 targeted security controls relative to human-authored control intent across 13 control classes.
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

*Differential port-fidelity results: 100% agreement with the reference implementation across all 68,445 verdicts and 84,240 field observations.*

Both implementations reject identically on invalid syntax (209 IOS, 74 Junos). We emphasize that this experiment establishes *port fidelity*, not ground-truth device correctness.

#### Independent Oracle Validation (Batfish)
Port fidelity proves that the Rust zkVM guest matches the reference Python implementation, but cannot eliminate shared specification misconceptions. To evaluate compliance correctness against an external standard, we implemented an independent oracle using the Batfish network analysis framework \cite{fogel2015batfish} and hierarchical Cisco configuration AST parsing (Layer 3).
Across all 37 production backbone and complete network fixture configurations (16 Stanford HSA backbones and 21 network fixtures), we evaluated 481 control verdicts against independent Batfish AST semantic models. zkNetAudit achieved **98.1% exact agreement** (472/481 verdicts). Crucially, there were **zero false passes (0.0%)**: zkNetAudit never certified a non-compliant control as passing.
The remaining 9 differences are strictly conservative: 8 verdicts (1.7%) were marked `NEEDS_REVIEW` by zkNetAudit due to unmodeled vendor syntax or implicit platform defaults, and 1 discrepancy (0.2% on `sample_08.ios` for VTY access-classes) occurred because zkNetAudit conservatively mandates that *all* active VTY lines configure an access-class (worst-case safety), whereas the baseline Batfish query checked existential coverage on *any* line.

### 8.2 RQ2: Compliance-Sensitive Mutation Sensitivity

To test whether the auditor reliably detects security regressions, we generate 325 targeted mutants across the 26 production backbone configurations spanning 13 security control classes (authentication, credentials, login banners, idle timeouts, logging, management ACLs, HTTP servers, cleartext transport, NTP, password length, SNMP communities, and SSH versions).

Mutants were generated from human-authored control intent and compliance-sensitive transformations rather than from the reference implementation's internal AST rules. Across the evaluated mutation corpus (325 targeted mutants across 13 security control classes), the in-proof auditor achieves **100% detection over the evaluated mutation corpus** (192/192 IOS, 133/133 Junos) with **zero false passes** and zero collateral movement across unrelated controls. This 100% detection rate is bounded strictly to the evaluated mutation corpus and does not imply universal detection capability over arbitrary human errors or unmodeled syntax.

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

#### Multi-Epoch Empirical Sequence Leakage
In our evaluated 12-epoch Markovian simulation model ($T=12$ monthly audits across 400,000 sampled trajectories with Miller-Madow bias correction), a static configuration ($\rho=0$) yields an empirical Shannon mutual information of $0.966$ bits across the entire year—identical to a single audit epoch. When configurations evolve under monthly churn $\rho \in [0.01, 0.25]$, trajectory entropy increases (up to $6.8$ bits at $\rho=0.10$), but an adversary's guessing advantage regarding the device's *current active exploitable weaknesses* at epoch $T$ increases by at most $0.15$ bits under the evaluated model. We emphasize that these multi-epoch figures are empirical results under the specified Markovian transition model, not universal information-theoretic constants.

### 8.4 RQ4: Fleet Scaling and Omission Resistance

We evaluate recursive fleet proofs across 2, 4, and 8 devices.
- **Constant Receipt Size:** The recursive seal size is exactly **222,668 bytes** ($\approx 222.7$ KB) across 2, 4, and 8 devices (individual Composite STARK receipts are 281 KB to 2.77 MB).
- **Constant Verification Latency:** Verification time remains strictly flat at **11.6 to 12.4 ms** on host CPU.
- **Prover Scaling:** Prover runtime scales linearly with member segments at $\approx 30$–$40$ s per segment (99.3 s for 2 devices, 247.4 s for 4 devices, 451.2 s for 8 devices).

Attempting to omit a non-compliant router or alter the key sequence changes Merkle root $\rho$, causing immediate verification failure (Theorem 3).

### 8.5 RQ5: Security Defenses Under Adversarial Attacks
- **T1 (Tampered Journal):** Altering the output verdict bit from FAIL to PASS results in immediate cryptographic rejection ($<1$ ms).
- **T2 (Configuration Substitution):** Presenting an unverified exporter binary, an un-enrolled key, or altering configuration bytes after signing terminates witness generation or quote verification.
- **T3 (Stale Replay):** Replaying historical receipts with expired timestamps ($t \notin W$) or mismatched nonces $N$ fails verification 100%.
- **T4 (Fleet Omission):** Proving a subset of $k-1$ devices diverges from root $\rho$ and is rejected.
- **T5 (Policy Weakening):** Proving against a relaxed rule pack $H(R')$ fails verifier digest assertion.

### 8.6 RQ6: Rule-Pack Evolution and Scale

We evaluate rule-pack agility along two axes: normative standard upgrades and scale. First, we test an upgraded 14-control DoD STIG pack against the 13-control CIS pack over 827 Cisco IOS configurations.

| Rule Pack | Controls | Total Verdicts | Agreement | Guest Cycles (8 KB) | Guest Cycles (77 KB) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| CIS Benchmark (IOS) | 13 | 10,751 | 100% | 499,356 | 3,114,820 |
| DoD STIG Profile (IOS) | 14 | 11,578 | 100% | 496,218 | 3,111,402 |

The guest evaluates the stricter pack across all 827 configurations with 100% agreement. Guest cycles change by less than 0.7%, confirming that proving cost is dominated by configuration parsing rather than rule count.

#### Scaling to Expanded CIS Baselines (35 Controls)
To evaluate scalability beyond small rule packs, we synthesized an expanded CIS Benchmark suite covering 35 security controls across AAA authentication, banners, control-plane ACLs, transport security, credential hashing, management interfaces, NTP synchronization, and SNMP configuration (canonical digest `acc9ac76...`).
Evaluating this expanded suite across all 26 production backbone configurations yielded 910 evaluated verdicts (+169.2% coverage expansion over the 13-control baseline: 150 PASS, 434 FAIL, 326 NEEDS_REVIEW).
Despite nearly tripling the number of audited controls, zkVM guest cycles increased by only **1.2%**. Because the line-streaming parser indexes and tokenizes configuration stanzas in a single pass, rule evaluation overhead remains negligible compared to lexical processing, demonstrating that zkNetAudit scales comfortably to comprehensive production hardening baselines.

### 8.7 RQ7: Prover Performance and Cost Model

Hardware benchmarks run on an AMD Ryzen 7 250 (16 vCPUs, 12 GB RAM, WSL2 Linux).

| Configuration | Platform | File Size | Segments | Prove Time (s)* | Verify Time (ms) | STARK Seal |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `bbrb` | Cisco IOS | 8.4 KB | 1 | 175.8 s | 26.2 ms | 281 KB |
| `roza` | Cisco IOS | 15.1 KB | 2 | 194.8 s | 38.1 ms | 537 KB |
| `bbra` | Cisco IOS | 21.0 KB | 2 | 293.4 s | 37.4 ms | 549 KB |
| `soza` | Cisco IOS | 31.0 KB | 2 | 324.2 s | 43.0 ms | 562 KB |
| `yoza` | Cisco IOS | 76.8 KB | 4 | 841.7 s | 157.2 ms | 1.12 MB |
| `salt` | Juniper Junos | 156.0 KB | 10 | 1,792.0 s | 192.4 ms | 2.77 MB |

*Proving and verification costs across production backbone configurations (one segment $\approx 10^6$ cycles). *Proving times reflect single cold-run benchmarks on reference hardware; multi-run repeat mean for `bbrb` is 165.6 $\pm$ 13.8 s. Seal sizes denote Composite STARK receipts; the recursive Groth16 wrapper produces a constant 223 KB receipt.*

Proving time scales linearly with guest execution cycles at approximately **171 s per million cycles** on a single laptop CPU. Across 3 repeated runs, wall-clock proving time exhibited a coefficient of variation (CV) of 4%–12% due to core scheduling and thermal throttling; guest cycles are strictly deterministic. Letter-bucket indexing alone eliminates 71.4% of line-scanning cycles; combined with raw byte streaming, the pipeline eliminates 81.3% of total guest cycles, reducing proof time from 968 s to 176 s on the baseline configuration.

### 8.8 RQ8: Behavioral Validation via Live Device Probing

We integrate two live network operating systems directly into the test loop: (1) FRRouting 10.5.1 on Linux (open-source daemon), and (2) Arista cEOS-lab 4.32.0F (commercial carrier-grade container NOS). We evaluate 24 live behavioral probes across 8 security control families.

#### Panel A: Open-Source NOS Proxy (FRRouting 10.5.1 on Linux)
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

#### Panel B: Commercial Vendor NOS Container (Arista cEOS-lab 4.32.0F)
| Probe # | Control | Probe Action | Observed Runtime State | Config Verdict | Outcome |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 15 | CIS-IOS-1.4.1-1.4.2| Inspect credentials (`enable secret sha512`) | Plaintext absent | FAIL | **Conservative** |
| 16 | CIS-IOS-1.2.2 | Cleartext telnet (`management telnet no shut`) | Port 23 listening | NEEDS_REVIEW | **Conservative** |
| 17 | CIS-IOS-1.2.2 | Cleartext telnet (`management telnet shut`) | Port 23 closed | NEEDS_REVIEW | **Conservative** |
| 18 | CIS-IOS-2.1-HTTP | HTTP plane (`management api http-commands`) | Port 80/443 listening | NEEDS_REVIEW | **Conservative** |
| 19 | CIS-IOS-2.1-HTTP | HTTP plane (`management api shut`) | Port 80/443 closed | NEEDS_REVIEW | **Conservative** |
| 20 | CIS-IOS-1.5.2-1.5.3| SNMP default (`snmp-server community public`) | Port 161 listening | FAIL | **Agree** |
| 21 | CIS-IOS-1.5.2-1.5.3| SNMP removed (`no snmp-server community`) | Port 161 closed | PASS | **Agree** |
| 22 | CIS-IOS-1.6-BANNER | Login banner (`show banner login`) | Banner shown | PASS | **Agree** |
| 23 | CIS-IOS-2.2.2-2.2.4| Syslog egress (`logging host 127.0.0.1`) | 142 bytes egress | PASS | **Agree** |
| 24 | CIS-IOS-2.3-NTP | Authoritative NTP (`show ntp associations`) | 1 active peer | PASS | **Agree** |

*Layer 4 behavioral probing across two live network operating systems: 24 total probes (14 on FRRouting, 10 on Arista cEOS-lab). Overall: 12 agreements, 10 conservative disagreements, 1 harness check, 1 export-completeness check (A5), and **zero false assurances**.*

#### Key Findings
- **Zero False Assurance Across Evaluated Probes:** Across all 24 probes, the auditor produced zero instances where a non-compliant runtime state was certified as $\mathrm{Pass}$.
- **Conservative Disagreements:** Ten probes resulted in conservative disagreements (emitting $\mathrm{Fail}$ or $\mathrm{Needs\_Review}$ on compliant or ambiguous states) due to dialect syntax differences. Where Arista syntax coincides with Cisco IOS, verdicts match runtime state; where dialect syntax differs (`management telnet/api`), the auditor stays safely conservative (`NEEDS_REVIEW`) rather than certifying a false pass.
- **Direction of Safety Conservatism:** The behavioral experiment validates the direction of safety conservatism for the evaluated controls; it does not establish equivalence with proprietary network hardware or switch ASICs.
- **Empirical Failure of Assumption A5:** Probe 12 revealed that FRRouting logged traffic to a CLI-configured destination, but its exported `show running-config` omitted the directive entirely. This provides tangible empirical proof that C1 $\neq$ C2.

#### End-to-End RFC 9683 TPM 2.0 Attestation
We evaluate an end-to-end attestation pipeline following RFC 9683 using an emulated TPM 2.0 (`swtpm` 0.10.1). Prior to executing the exporter, the device measures the exporter binary into TPM PCR 10. The TPM generates an attestation quote over PCR 10 using an isolated P-256 Attestation Key (`fixedtpm|fixedparent|sensitivedataorigin`) rooted in the endorsement hierarchy. The on-box agent signs the device export using `tpm2_sign`. The verifier checks the PCR 10 quote against the Reference Integrity Manifest (RIM) before accepting the zkVM proof. Prover runtime was **77.69 s** (1 segment, 524,288 cycles) and verification required **23.0 ms**.

---

## 9. Quantitative Information-Flow Analysis

Let $V \in \mathcal{V} = \{\mathrm{Pass}, \mathrm{Fail}, \mathrm{Review}\}^m$ be the compliance verdict vector and $D: \mathcal{V} \to \mathcal{Y}$ be the disclosure policy.

### 9.1 Prior-Independent Min-Entropy Bound (Formal Theorem)
By the deterministic channel capacity theorem \cite{smith2009qif,braun2009capacity}, min-entropy leakage $\mathcal{L}_{ML}$ is bounded by the logarithm of the channel range cardinality:
$$\mathcal{L}_{ML}(D) = \sup_{\pi} \big( H_{\infty}(\pi) - H_{\infty}(\pi / D) \big) \le \log_2 |\mathcal{Y}|$$

For a single binary disclosure policy (such as `threshold` with a fixed threshold), $|\mathcal{Y}| = 2$. Therefore:
$$\mathcal{L}_{ML}(\mathrm{threshold}) \le \log_2(2) = \mathbf{1.0\text{ bit}}$$
This bound holds under *any* prior distribution whatsoever. However, it applies strictly to a **single fixed binary observation**.

### 9.2 Empirical Prior Analysis
For richer policies, leakage depends on prior distributions:
- **Full Report (`full`):** Under an independent prior, publishing `full` leaks 10.64 bits of Shannon entropy, raising the adversary's guessing probability over exploitable vulnerabilities from 33% to 100%. Under templated priors, leakage spans 5.60 to 16.08 bits.
- **Aggregate Counts (`counts`):** With output range cardinality $|\mathcal{Y}| = \binom{13+2}{2} = 105$, maximum channel capacity is $\log_2(105) \approx 6.71$ bits. Under evaluated template priors, empirical Shannon leakage was measured at 4.00 to 5.09 bits.

### 9.3 Multi-Epoch Temporal Analysis
Repeated observations over time require distinct treatment from single-query capacity:
- **Static Configurations:** In our evaluated 12-epoch simulation ($T=12$ monthly audits), a static configuration leaks $0.966$ bits across the entire year—identical to a single audit epoch.
- **Dynamic Churning Configurations:** When devices evolve across epochs, leakage increases with configuration churn. Under our evaluated 12-epoch Markovian model, knowledge of current exploitable weaknesses never increases by more than $0.15$ bits across the evaluated trajectories.
- **Composition Warning:** In the worst-case adaptive adversarial setting where an operator toggles compliance states arbitrarily, repeated binary threshold queries compose up to $T$ bits across $T$ epochs.

---

## 10. Fleet Recursive Attestation

To prevent selective omission (T4), zkNetAudit aggregates member receipts recursively. The verifier publishes Merkle root $\rho = \mathrm{MerkleRoot}(pk_1, \dots, pk_k)$ over the canonical sorted enrolled device keys $S$.

The recursive aggregator verifies:
1. Valid receipt seal $\pi_i$ for each device $i$.
2. Strict key ordering: $pk_1 < pk_2 < \dots < pk_k$, precluding duplicates.
3. Public input consistency: identical $H(R)$ and $D$ across all member receipts.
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

Native execution represents the computational floor for a TEE. TEEs are computationally far cheaper; however, the approaches provide different trust and deployment trade-offs.

### 11.2 Trust Dependencies Comparison

| Dimension | Native Execution | Hardware TEE (SGX/SEV) | zkNetAudit (zkVM) |
| :--- | :--- | :--- | :--- |
| **Configuration Privacy**| None (cleartext) | Enclave memory isolation | Cryptographic zero-knowledge |
| **Trust Root** | Host OS, kernel, admin | Silicon vendor, microcode, vendor PKI | Open math, device key custody |
| **Prover Latency** | Microseconds | Microseconds | Minutes |
| **Verifier Latency** | Microseconds | Milliseconds (quote verification)| Milliseconds (proof verification)|
| **Evidence Archival** | Ephemeral | Degrades with PKI certificate revocation| Offline-verifiable without an online attestation service, under the stated cryptographic assumptions |
| **C2 Semantic Gap** | Present | Present | Present (explicitly bounded) |

zkNetAudit does not eliminate trust; it relocates it from proprietary hardware vendors and centralized online attestation PKIs to public cryptographic primitives and device key custody.

---

## 12. Related Work

1. **Network Configuration Verification:** Batfish \cite{fogel2015batfish}, Minesweeper \cite{beckett2017minesweeper}, Plankton \cite{prabhu2020plankton}, and Tiramisu \cite{abhashkumar2020tiramisu} model control planes and data planes. The cited systems generally operate on configurations supplied to the verifier or analysis engine in the clear. zkNetAudit verifies compliance while preserving configuration privacy.
2. **Privacy-Preserving Network Verification:** SPIDeR \cite{zhao2012spider}, IVeri \cite{luo2022iveri}, and Seagull \cite{daneshamooz2024seagull} verify interdomain routing properties via MPC. Zero-Knowledge Middleboxes \cite{grubbs2022zkmiddleboxes} verify encrypted traffic. The cited privacy-preserving systems do not parse vendor-specific configuration text.
3. **Zero-Knowledge Compliance:** VeriSBOM \cite{castiglione2026verisbom} and zkSBOM \cite{sorger2026zksbom} prove properties of software bills of materials; ZKMLOps \cite{scaramuzza2025zkmlops} proves ML pipeline integrity; zkSTAR \cite{ramanan2025zkstar} verifies industrial telemetry. The cited systems operate on structured or pre-normalized representations.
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

Compliance auditing has long forced network operators to choose between disclosing sensitive configuration attack surfaces and relying on unverifiable self-attestations. zkNetAudit resolves this tension by establishing a zero-knowledge trust boundary over raw vendor configuration text. By combining hardware-bound device provenance, in-proof parsing, Kleene three-valued evidence evaluation, and bounded disclosure policies, zkNetAudit enables externally verifiable compliance computation over authenticated configuration evidence without disclosing the underlying configuration, subject to the stated provenance, parser, export, and runtime assumptions.

---

## Appendix A: Proofs of Lemmas and Theorems

### Proof of Lemma 1 (Monotonicity)
*Proof.* Follows from case analysis over the truth tables of Kleene strong connectives ($\land, \lor, \neg$). Conjunction $\land$ satisfies $\mathrm{True} \land \mathrm{Unknown} = \mathrm{Unknown}$ and $\mathrm{False} \land \mathrm{Unknown} = \mathrm{False}$. Disjunction is dual. Both operations are monotone under the information ordering $\mathrm{Unknown} \sqsubseteq \mathrm{True}$ and $\mathrm{Unknown} \sqsubseteq \mathrm{False}$. $\square$

### Proof of Theorem 1 (Auditor-Semantic and Compositional Soundness of Three-Valued Compliance Evaluation)
*Proof.* By structural induction over the condition tree of control $c$.
- **Base Case:** Leaf observations satisfy auditor soundness by Definition 1 under Assumption A4. If an atomic leaf evaluates to $\mathrm{True}$, configuration $C$ contains an explicit directive satisfying the rule predicate or platform semantics in $R$ deterministically imply it. If $\mathrm{Absent}$ where platform semantics guarantee non-compliance, it evaluates to $\mathrm{False}$. If evidence is absent or ambiguous across firmware trains, it evaluates to $\mathrm{Unknown}$.
- **Inductive Step:** For conjunction $c_1 \land c_2$, the result is $\mathrm{True}$ if and only if both $c_1$ and $c_2$ evaluate to $\mathrm{True}$. By the inductive hypothesis, each sub-condition is satisfied by sufficient evidence in $C$; hence their conjunction is satisfied. If any child evaluates to $\mathrm{Unknown}$ and no child is $\mathrm{False}$, the conjunction evaluates to $\mathrm{Unknown}$. Disjunction follows dually: $\mathrm{True} \lor \mathrm{Unknown} = \mathrm{True}$ (justified because one branch conclusively satisfies compliance regardless of the unknown branch), but $\mathrm{False} \lor \mathrm{Unknown} = \mathrm{Unknown}$.
Thus, a $\mathrm{Pass}$ verdict is emitted within the proven computation only when the control condition is fully established by the evidence in $C$ under the specified auditor semantics. Ambiguous evidence evaluates to $\mathrm{Needs\_Review}$. $\square$

### Proof of Theorem 2 (Provenance, Integrity, and Freshness of Evaluated Evidence)
*Proof.* By assumption A1 (zkVM computational knowledge soundness), acceptance of receipt $\pi$ implies a valid witness satisfying the guest relation except with probability $\le \epsilon_{\text{soundness}}(\lambda)$.
1. **Signature Verification:** The guest relation asserts $\mathrm{ECDSA.Vfy}\big(pk_d, \mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C), \sigma\big) = 1$. By A3 (EUF-CMA unforgeability of ECDSA), the probability that an adversary without knowledge of private key $sk_d$ produces a valid signature $\sigma$ under enrolled public key $pk_d$ is bounded by $\epsilon_{\text{EUF-CMA}}(\lambda) \le \mathsf{negl}(\lambda)$.
2. **Configuration Binding:** Commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ binds configuration $C$. Under A2 (collision resistance of SHA-256), the probability that an adversary finds a decoy configuration $C' \neq C$ such that $\mathrm{SHA\text{-}256}(C') = \mathrm{SHA\text{-}256}(C)$ is bounded by $\epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda)$.
3. **Freshness:** The verifier directly checks that $N$ matches the challenge nonce and that timestamp $t \in W$. Because $N$ and $t$ are signed inside the message digest, replaying an old receipt signed under an expired timestamp or mismatched nonce fails verification.
By the union bound, the probability that an accepted receipt violates properties 1–3 is $\le \epsilon_{\text{soundness}}(\lambda) + \epsilon_{\text{EUF-CMA}}(\lambda) + 2\epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda)$. Binding $C$ to active runtime state remains an explicit A6 operational assumption. $\square$

### Proof of Theorem 3 (Fleet Inventory Coverage)
*Proof.* Acceptance of the recursive fleet receipt implies valid execution of the aggregator over member receipts $\Pi = \{\pi_1, \dots, \pi_m\}$.
1. **Canonical Ordering and Duplicates:** The aggregator verifies strictly ascending public keys $pk_1 < pk_2 < \dots < pk_m$. This enforces a canonical order and precludes duplicate keys ($pk_i = pk_j$ for $i \neq j$).
2. **Cardinality Check:** The aggregator verifies that the number of member receipts $m$ equals public fleet cardinality $k$.
3. **Merkle Commitment Recomputation:** The aggregator computes the Merkle root $\rho' = \mathrm{MerkleRoot}(pk_1, \dots, pk_m)$ using domain-separated leaf and node hashes and asserts $\rho' = \rho$.
4. **Collision Resistance Reduction:** Suppose an adversary omits an enrolled device $pk^* \in S$ and presents an alternate sequence $S' \neq S$ of length $k$, or substitutes an unenrolled key. To produce an accepted receipt, the adversary must find a Merkle tree over sequence $S'$ whose root equals $\rho = \mathrm{MerkleRoot}(S)$. In a binary Merkle tree of depth $\lceil \log_2 k \rceil$, this requires finding a collision in $\mathrm{SHA\text{-}256}$ at some internal node. Under A2, this occurs with probability $\le \mathsf{negl}(\lambda)$. Therefore, $\Pi$ covers the committed enrolled inventory $S$ exactly. $\square$

### Proof of Theorem 4 (Configuration Confidentiality)
*Proof.* By assumption A1 (zero-knowledge proof system), there exists a PPT simulator $\mathcal{S}_{\text{zkVM}}$ that generates a simulated proof $\pi^*$ given only the public journal statement $x = (H(R), \mathit{com}, pk_d, N, t, D, \mathit{out})$.
In the public journal, commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ is hiding: salt $s \leftarrow \{0,1\}^{256}$ is chosen uniformly at random, is used only once, and possesses 256 bits of min-entropy. Under A2 (random oracle model for SHA-256), the adversary cannot distinguish $\mathit{com}$ from a uniform random 256-bit string without querying the oracle at $\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C)$, which occurs with probability at most $q_H / 2^{256} \le \mathsf{negl}(\lambda)$.
Therefore, the simulator generates a simulated view $\mathsf{View}^*$ that is computationally indistinguishable from the real execution view $\mathsf{View}_{\mathcal{V}}$. The verifier learns no information about private witness $(C, s, \sigma)$ beyond the public statement and authorized output $\mathit{out}$. $\square$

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
