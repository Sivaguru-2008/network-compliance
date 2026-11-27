# Formal Security Model & Threat Audit: zkNetAudit

**System:** `zkNetAudit` (Zero-Knowledge Attestation of Network Device Configuration Compliance)  
**Security Scope:** Threats T1–T8  
**Verification Level:** Rigorous formal audit against adversarial capabilities, trust boundaries, and cryptographic assumptions.

---

## 1. System Model, Actors, and Trust Boundaries

The system formalizes four distinct entities with clearly defined trust assumptions:

1. **Physical Network Device ($D$):**
   * **Role:** Executes runtime packet forwarding; exports running configuration text $C$.
   * **Trust Anchor:** Cryptographic private key $sk_d$ bound to device identity (held in TPM 2.0 or secure enclave).
   * **Trusted for:** Authenticating that configuration text $C$ is the configuration actively loaded at attestation timestamp $t$.
   * **Untrusted for:** Arbitrary off-box computation; parsing; compliance evaluation.

2. **Operator / Prover ($\mathcal{P}$):**
   * **Role:** Network administrator responsible for compliance posture. Runs the zkVM guest compiler and prover.
   * **Trust Level:** **Completely untrusted.**
   * **Adversarial Capabilities:** May manipulate configuration files, forge compliance verdicts, alter rule packs, omit non-compliant routers, replay historical proofs, substitute compliant decoy configurations, or attempt selective disclosure.

3. **Verifier ($\mathcal{V}$):**
   * **Role:** External regulator, cyber-insurance underwriter, enterprise customer, or independent auditor.
   * **Trust Level:** **Honest-but-curious.**
   * **Capabilities:** Follows verification protocol correctly, but attempts to extract confidential configuration details (credentials, addressing, topology, ACLs) from public receipts, journals, proof sizes, verification latencies, or repeated attestation sequences.

4. **Rule Publisher ($\mathcal{R}$):**
   * **Role:** Standards body (e.g., CIS, DISA) that authors compliance baselines.
   * **Trust Level:** Authoritative for benchmark specification; verifier pins digest $H(R)$.

---

## 2. Core Cryptographic Foundations & Operational Assumptions

The formal guarantees rest upon six explicit assumptions:
* **A1 (zkVM Soundness and Zero-Knowledge):** The proof system (RISC Zero zkVM / STARK-to-Groth16 wrapper) satisfies computational soundness (computational knowledge soundness against PPT adversaries) and perfect/statistical zero-knowledge.
* **A2 (Collision-Resistant Hash Function):** SHA-256 is collision-resistant and behaves as a random oracle where required for commitments.
* **A3 (Signature Unforgeability & Key Custody):** ECDSA over NIST P-256 is existential unforgeable under chosen-message attack (EUF-CMA). The device private key $sk_d$ cannot be extracted by the host or operator.
* **A4 (Auditor Semantic Fidelity / Specification Conformance):** The in-proof parser $\mathcal{P}_v$ and Kleene evaluator $\mathcal{E}$ faithfully implement the normative intent of rule pack $R$.
* **A5 (Export Completeness):** The device export CLI (`show running-config` or NETCONF/RESTCONF RPC) produces a complete configuration document rather than an excerpt omitting security-critical defaults.
* **A6 (Live Runtime Binding):** The device signs the configuration that is actively instantiated in forwarding hardware at timestamp $t$.

---

## 3. Systematic Threat Audit (T1–T8)

| Threat | Attacker Capability | Security Property | Mechanism | Evidence | Residual Assumption |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T1: False Compliance Claim** | Prover generates a receipt asserting `PASS` when configuration $C$ actually violates policy $P$ or pack $R$. | **Computational Soundness** | zkVM verifiable computation. The receipt $\pi$ certifies that $out = D(\mathcal{E}(R, \mathcal{P}_v(C)))$ under program digest $ID_{guest}$. Tampering with the public journal invalidates the cryptographic seal. | §8.5 (Adversarial mutation of journal verdict bit rejected in $<1$ ms by verifier). | **A1:** Soundness of the underlying zkVM proof system. |
| **T2: Configuration Substitution** | Prover generates a compliant proof using a synthetic, benign decoy configuration $C_{decoy}$ while device runs non-compliant $C_{live}$. | **Cryptographic Provenance Binding** | In-proof ECDSA signature verification ($\mathrm{ECDSA.Vfy}$). The guest verifies that $\sigma$ is a valid signature by $pk_d$ over $\textsc{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$. | §8.5 (Prover supplying un-enrolled key or mutated configuration text rejected during proof witness check). | **A3, A6:** Device private key $sk_d$ is protected from operator extraction; device signs live configuration. |
| **T3: Stale Proof / Replay Attack** | Prover captures a historically compliant receipt or device export from time $t_0$ and replays it at time $t_1$ when device is non-compliant. | **Freshness Soundness** | Verifier challenge nonce $N$ and bounded time window $W$. Nonce $N$ and timestamp $t$ are cryptographically bound in the device signature and emitted in the public journal. | §8.5 (Replaying past receipt with expired window $t \notin W$ or unmatched challenge $N$ rejected 100%). | **Synchronized clock:** Verifier and device clocks synchronized within window tolerance $\Delta$. |
| **T4: Fleet Omission / Cherry-Picking** | In a network of $k$ devices where $m$ devices fail compliance, operator proves only the $k-m$ compliant devices and claims full fleet compliance. | **Cryptographic Fleet Completeness** | Recursive Merkle aggregation. Fleet guest verifies sorted sequence $pk_1 < pk_2 < \dots < pk_k$ matching enrolled inventory root $\rho = \mathrm{MerkleRoot}(S)$. | §8.4, §8.5 (Omitting 1 of $k$ devices alters Merkle root $\rho$; recursive proof generation fails). | **Enrolled Inventory Integrity:** The verifier possesses the authentic set of device keys $S$. Does not solve physical device discovery on unmanaged networks. |
| **T5: Policy or Rule-Pack Weakening** | Prover evaluates against a relaxed rule pack $R'$ or degenerate threshold policy (e.g., $\textsc{Threshold}(0, \emptyset)$) to force PASS. | **Program / Benchmark Integrity** | Public input pinning. Verifier supplies target rule-pack digest $H(R)$ and policy ID $D$ as public verifier parameters; proof verification rejects receipts computed under mismatched digests. | §8.5, §8.6 (Receipts generated under modified STIG/CIS pack rejected when verifier expects original $H(R)$). | **A2:** Collision resistance of SHA-256 (cannot find $R' \neq R$ such that $H(R') = H(R)$). |
| **T6: Parser / Device Semantic Divergence** | The configuration text parses to PASS according to auditor grammar, but physical device hardware/daemon behaves non-compliantly. | **Semantic Fidelity Scope (Explicit C1/C2 Boundary)** | **Not cryptographically prevented by ZK.** Bounded empirically via 4-layer validation: (1) differential testing, (2) metamorphic testing, (3) targeted mutation testing, (4) device-in-the-loop behavioral probing. | §8.10 (14 device probes against FRRouting 10.5.1: 7 agree, 5 conservative, 0 false assurance, 1 A5 finding). | **A4, A5, A6:** Formal ZK proof proves auditor fidelity (C1); runtime semantic fidelity (C2) is an operational trust boundary. |
| **T7: Configuration Data Disclosure** | Verifier attempts to reconstruct confidential configuration lines, passwords, keys, or topologies from proof or journal. | **Zero-Knowledge Confidentiality** | zkVM zero-knowledge property + salted cryptographic commitments ($\mathit{com} = \mathrm{SHA\text{-}256}(\textsc{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ with 256-bit uniform salt $s$). | §4, §8.3, Thm 4 (Verifier view computationally indistinguishable given only public journal and outputs). | **A1, A2:** Zero-knowledge simulator existence and pseudo-randomness of salted SHA-256 commitment. |
| **T8: Compliance Attack-Map Inference** | Verifier uses reported per-control failures over time to infer vulnerabilities and mount targeted network exploits. | **Information-Theoretic Disclosure Minimization** | Minimum-disclosure policies ($\textsc{threshold}$, $\textsc{non-regression}$). Maps $3^m$ verdict vectors to binary or count outputs, bounding min-entropy leakage to $\le 1$ bit for single threshold query. | §8.3 (Quantitative leakage analysis across 4 prior families; guessing probability bound). | **Deterministic channel bound:** Applies strictly to single threshold query; repeated queries over churning devices compose up to $T$ bits. |

---

## 4. Formal Clarification of Protocol Guarantees

1. **What the Cryptographic Protocol Guarantees:**
   $$\forall \text{ PPT Adversaries } \mathcal{A}, \quad \Pr\left[ \mathcal{V}(\pi, H(R), \rho, N, W, D, out) = 1 \ \wedge \ \neg \Phi \right] \le \mathrm{negl}(\lambda)$$
   where $\Phi$ denotes the exact logical statement:
   $$\Phi \triangleq \exists (C_i, \sigma_i, s_i)_{i=1}^k : \left( \begin{array}{l} \mathrm{Keys}(\Pi) = S \ \wedge \ \mathrm{MerkleRoot}(S) = \rho \ \wedge \\ \forall i \in \{1,\dots,k\}: \left( \begin{array}{l} \mathrm{ECDSA.Vfy}(pk_i, \textsc{Dom}_d \| N \| t_i \| \mathrm{SHA\text{-}256}(C_i), \sigma_i) = 1 \\ \wedge \ t_i \in W \\ \wedge \ out_i = D(\mathcal{E}(R, \mathcal{P}_v(C_i))) \\ \wedge \ com_i = \mathrm{Commit}(C_i; s_i) \end{array} \right) \end{array} \right)$$

2. **What the Protocol Does NOT Guarantee:**
   * It does **not** guarantee that device $D$ was not compromised at the kernel/firmware level (a compromised kernel could sign a false running configuration).
   * It does **not** guarantee that the physical device does not possess uncommitted side-channel interfaces or physical console bypasses.
   * It does **not** guarantee that the enrolled inventory $S$ represents every physical device plugged into the datacenter floor (it guarantees complete coverage of the *enrolled* inventory $S$).
