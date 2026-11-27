# Formal Security Audit: zkNetAudit Cryptographic & Semantic Guarantees

**System:** zkNetAudit (Zero-Knowledge Attestation of Network Device Configuration)  
**Governing Standard:** Tier-1 Cryptographic & Security-Systems Review (USENIX Security / ACM CCS / IEEE S&P / NDSS)  
**Date:** September 2026  
**Scope:** Complete formal verification of Theorems 1–4, Lemma 1, Definition 1, Assumptions A1–A6, the C1/C2 trust boundary, and Quantitative Information Flow (QIF) leakage bounds.

---

## 1. Cryptographic System Foundations & Primitives

The formal construction of zkNetAudit relies on three standard cryptographic primitives:
1. **Zero-Knowledge Proof of Knowledge (ZK-PoK):** A non-interactive zero-knowledge argument of knowledge system $\Pi_{\text{zkVM}} = (\mathsf{Setup}, \mathsf{Prove}, \mathsf{Verify})$ for NP relations $\mathcal{R}$ satisfying computational knowledge soundness and statistical/computational zero-knowledge against probabilistic polynomial-time (PPT) adversaries. In our implementation, this is instantiated via the RISC Zero zkVM (STARK with recursive Groth16 wrapper).
2. **Collision-Resistant Hash Function:** $H: \{0,1\}^* \to \{0,1\}^{256}$ instantiated via $\mathrm{SHA\text{-}256}$. Modeled as a collision-resistant hash function family for digests and Merkle trees, and under the Random Oracle Model (ROM) for salted commitments.
3. **Digital Signature Scheme:** An asymmetric signature scheme $\Sigma = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})$ instantiated via ECDSA over NIST curve P-256 with SHA-256, satisfying Existential Unforgeability under Chosen-Message Attacks (EUF-CMA).

---

## 2. Formal Audit of Assumptions (A1–A6)

| Assumption | Formal Statement | Role in Security Model | Potential Failure Mode | Defense / Scoping in Manuscript |
| :--- | :--- | :--- | :--- | :--- |
| **A1: zkVM Soundness & ZK** | $\forall \text{ PPT } \mathcal{A}, \Pr[\mathsf{Verify}(vk, x, \pi) = 1 \land \neg \exists w : (x,w) \in \mathcal{R}] \le \mathsf{negl}(\lambda)$. Simulator $\mathcal{S}$ exists such that verifier view is indistinguishable from real view. | Underpins computational soundness (T1) and configuration confidentiality (T7, Thm 4). | Soundness bug in RISC Zero circuit constraints, polynomial IOP, or FRI verification. | Scoped to standard cryptographic assumption of the published RISC Zero verifier codebase; circuits undergo public security audits. |
| **A2: Cryptographic Hashing** | $H = \mathrm{SHA\text{-}256}$ is collision-resistant: $\Pr[H(m_1) = H(m_2) \land m_1 \neq m_2] \le \mathsf{negl}(\lambda)$ and behaves as a random oracle for salted commitments. | Binds rule-pack digest $H(R)$ (T5), Merkle inventory root $\rho$ (T4, Thm 3), and hiding commitment $\mathit{com}$ (Thm 4). | Collision found in SHA-256; length-extension attacks. | Domain separation strings ($\textsc{Dom}_c, \textsc{Dom}_d$) strictly enforced; SHA-256 remains collision-resistant. |
| **A3: Signature Security & Key Custody** | ECDSA P-256 is EUF-CMA secure. For device key pair $(sk_d, pk_d)$, private key $sk_d$ cannot be extracted or invoked by unauthorized entities. | Prevents configuration substitution (T2, Thm 2) and binds proofs to physical devices. | Subversion of device OS kernel; side-channel extraction of $sk_d$; software TPM memory dump. | Scoped: evaluated on `swtpm` 0.10.1; physical bus-probing and side-channel resistance are explicitly declared as operational assumptions. |
| **A4: Auditor Semantic Fidelity** | The in-proof parser $\mathcal{P}_v$ and Kleene evaluator $\mathcal{E}$ faithfully represent the normative intent of benchmark rules $R$. | Required for Soundness of Three-Valued Compliance Evaluation (Thm 1). | Specification bugs; grammar omissions; regex dialect discrepancies (e.g., historical `logging event link-status` flaw). | Bounded: differential testing across 68,445 verdicts labeled *port fidelity*; ground truth validated via 325 mutants and 14 live NOS probes. |
| **A5: Export Completeness** | The configuration export emitted by the device contains all active configuration directives and is not an incomplete excerpt. | Bridges device runtime state to authenticated configuration bytes. | NOS CLI export command silently drops active directives or daemons. | **Empirically discovered failure:** Live Probe 12 showed FRRouting omitting active `log file` directive. Explicitly documented as a fundamental C2 boundary limitation. |
| **A6: Live Runtime Binding** | The device signs the configuration that is actively instantiated in its operational forwarding plane at timestamp $t$. | Ensures signed configuration corresponds to live network behavior. | Operator modifies running runtime state without updating or re-signing configuration export. | Declared as operational trust boundary; verified through freshness nonces and periodic recurring audits. |

---

## 3. The C1 / C2 Trust Boundary Formalization

A fundamental contribution of the paper is the formal distinction between two classes of fidelity:

### Definition (Auditor Fidelity, C1)
Let $C \in \{0,1\}^*$ be the configuration byte string, $R$ be the compliance rule pack, $\mathcal{P}_v$ be the vendor-specific parser, and $\mathcal{E}$ be the three-valued Kleene evaluator. **Auditor Fidelity** is the property that the output $\mathit{out}$ satisfies:
$$\mathit{out} = D\big(\mathcal{E}(R, \mathcal{P}_v(C))\big)$$
and that $C$ was authenticated under enrolled device key $pk_d$ within freshness window $W$.
* **Status in zkNetAudit:** **Cryptographically Proven** via zero-knowledge proof $\pi$ under assumptions A1–A3.

### Definition (Device Semantic Fidelity, C2)
Let $\mathcal{S}_{\text{device}}(t)$ denote the physical runtime operational forwarding state of the network router at timestamp $t$ (including ASIC TCAM tables, kernel routing tables, active daemon listening sockets, and volatile interface states). **Device Semantic Fidelity** is the property that:
$$\forall \text{ packet } p, \quad \mathcal{F}_{\text{hardware}}(\mathcal{S}_{\text{device}}(t), p) \equiv \mathcal{F}_{\text{model}}(C, p)$$
and that all security properties evaluated over $C$ hold identically over $\mathcal{S}_{\text{device}}(t)$.
* **Status in zkNetAudit:** **Outside Cryptographic Proof.** C2 represents an operational trust boundary governed by Assumptions A5 and A6. It is empirically investigated via behavioral probing (Layer 4), but cannot be established by proving properties over configuration text alone.

---

## 4. Formal Theorem Audit & Mathematical Proofs

### 4.1 Definition 1 & Lemma 1: Foundation of Three-Valued Logic

#### Definition 1 (Leaf Soundness)
A leaf observation over field $f$ is sound if, whenever it evaluates to definite truth (or falsity), the corresponding property holds (or fails) in every physical device state consistent with observation $f$.

#### Lemma 1 (Monotonicity of Kleene Evaluation)
Kleene's strong three-valued propositional connectives $(\land, \lor, \neg)$ are monotone with respect to the information ordering $\sqsubseteq$ defined on $\{\textsc{Unknown}, \textsc{False}, \textsc{True}\}$ where $\textsc{Unknown} \sqsubseteq \textsc{True}$ and $\textsc{Unknown} \sqsubseteq \textsc{False}$, while $\textsc{False}$ and $\textsc{True}$ are incomparable.

#### Proof of Lemma 1
*Proof.* Consider the information poset $(\mathcal{T}, \sqsubseteq)$ where $\mathcal{T} = \{\textsc{U}, \textsc{F}, \textsc{T}\}$. We verify monotonicity for each connective:
1. **Negation ($\neg$):** Defined by $\neg \textsc{U} = \textsc{U}$, $\neg \textsc{F} = \textsc{T}$, $\neg \textsc{T} = \textsc{F}$. If $x \sqsubseteq y$:
   - If $x = \textsc{U}$, then $\neg x = \textsc{U} \sqsubseteq \neg y$ for all $y \in \mathcal{T}$.
   - If $x = y$, then $\neg x = \neg y \implies \neg x \sqsubseteq \neg y$. Hence $\neg$ is monotone.
2. **Conjunction ($\land$):** The truth table for Kleene conjunction is:
   - $\textsc{T} \land \textsc{T} = \textsc{T}$; $\textsc{T} \land \textsc{F} = \textsc{F}$; $\textsc{T} \land \textsc{U} = \textsc{U}$;
   - $\textsc{F} \land y = \textsc{F}$ for all $y \in \mathcal{T}$;
   - $\textsc{U} \land \textsc{T} = \textsc{U}$; $\textsc{U} \land \textsc{F} = \textsc{F}$; $\textsc{U} \land \textsc{U} = \textsc{U}$.
   Suppose $x_1 \sqsubseteq x_2$ and $y_1 \sqsubseteq y_2$. If $x_1 \land y_1 = \textsc{U}$, then by definition $\textsc{U} \sqsubseteq x_2 \land y_2$ unless $x_2 \land y_2$ is undefined (which cannot occur). If $x_1 \land y_1 = \textsc{F}$, then at least one operand is $\textsc{F}$; since $\textsc{F} \sqsubseteq z \implies z = \textsc{F}$, $x_2 \land y_2 = \textsc{F}$. If $x_1 \land y_1 = \textsc{T}$, both operands are $\textsc{T}$, implying $x_2 = y_2 = \textsc{T} \implies x_2 \land y_2 = \textsc{T}$.
3. **Disjunction ($\lor$):** Dual to conjunction by De Morgan's laws ($x \lor y = \neg(\neg x \land \neg y)$). Monotonicity follows directly. $\blacksquare$

---

### 4.2 Theorem 1: Soundness of Three-Valued Compliance Evaluation

#### Formal Theorem Statement
Let $c$ be a compliance control specified as an expression tree over fields $\mathcal{F}$ using Kleene connectives. If all leaf observations extracted by $\mathcal{P}_v(C)$ are sound under Assumption A4, then:
1. If $\mathcal{E}(c, \mathcal{P}_v(C)) = \textsc{Pass}$, the control holds in every operational device state consistent with the parsed observations.
2. If $\mathcal{E}(c, \mathcal{P}_v(C)) = \textsc{Fail}$, the control fails in every operational device state consistent with the parsed observations.
3. If evidence is ambiguous, absent without guaranteed default, or unmodeled, the control evaluates to $\textsc{Needs\_Review}$. Under no circumstances can missing or ambiguous evidence be laundered into a $\textsc{Pass}$ verdict.

#### Complete Formal Proof
*Proof.* We proceed by structural induction on the depth $d$ of condition tree $c$.
- **Base Case ($d=0$, Leaf Nodes):** A leaf node corresponds to an atomic field evaluation over extracted evidence $e = \mathcal{P}_v(C)[f]$. By Definition 1, leaf soundness ensures:
  - If $e$ is **Found** with valid parameter, the predicate evaluates to $\textsc{True}$ ($\textsc{Pass}$), which holds in all states consistent with $e$.
  - If $e$ is **Absent (Conclusive)** where platform defaults guarantee compliance/non-compliance (e.g., absence of `aaa new-model`), the predicate deterministically evaluates to $\textsc{False}$ ($\textsc{Fail}$).
  - If $e$ is **Unknown (Ambiguous)**, platform behavior varies across firmware trains; the leaf evaluates to $\textsc{Unknown}$ ($\textsc{Needs\_Review}$). The base case holds.
- **Inductive Step ($d=k+1$):** Assume the theorem holds for all subtrees of depth $\le k$. Let $c = c_1 \land c_2$.
  - If $\mathcal{E}(c) = \textsc{Pass}$, by Kleene conjunction semantics both $\mathcal{E}(c_1) = \textsc{Pass}$ and $\mathcal{E}(c_2) = \textsc{Pass}$. By the inductive hypothesis, $c_1$ and $c_2$ hold in all consistent device states. Therefore, their conjunction holds in all consistent device states.
  - If $\mathcal{E}(c) = \textsc{Fail}$, at least one conjunct evaluates to $\textsc{Fail}$. By the inductive hypothesis, that sub-condition fails in all consistent states; hence the conjunction fails.
  - If $\mathcal{E}(c_1) = \textsc{Needs\_Review}$ ($\textsc{Unknown}$) and $\mathcal{E}(c_2) \neq \textsc{Fail}$, Kleene conjunction yields $\textsc{Unknown} \land \textsc{True} = \textsc{Unknown} = \textsc{Needs\_Review}$. An unknown operand cannot evaluate to $\textsc{Pass}$ unless another operand forces a definite non-pass failure.
  - The case for disjunction $c = c_1 \lor c_2$ is strictly dual: $\textsc{Pass} \lor \textsc{Unknown} = \textsc{Pass}$ (justified because one branch conclusively satisfies compliance regardless of the unknown branch), but $\textsc{Fail} \lor \textsc{Unknown} = \textsc{Unknown} = \textsc{Needs\_Review}$.
By structural induction, no evaluation path can promote an $\textsc{Unknown}$ observation to $\textsc{Pass}$ without an explicit independent $\textsc{True}$ disjunct. $\blacksquare$

---

### 4.3 Theorem 2: Provenance and Freshness Soundness

#### Formal Theorem Statement
Let $\Pi_{\text{zkVM}}$ be a computationally sound proof system (A1), $H = \mathrm{SHA\text{-}256}$ be collision-resistant (A2), and $\Sigma$ be EUF-CMA secure (A3). If a verifier accepts receipt $\pi$ with public inputs $(H(R), pk_d, N, t, D, \mathit{out})$, then except with negligible probability $\mathsf{negl}(\lambda)$:
1. Device $pk_d$ actively signed the message $M = \textsc{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$.
2. The evaluated configuration $C$ matches the hiding commitment $\mathit{com}$.
3. Timestamp $t \in W$ where $W = [t_{\text{current}} - \Delta, t_{\text{current}}]$.
4. The output $\mathit{out}$ was correctly computed as $D(\mathcal{E}(R, \mathcal{P}_v(C)))$.

#### Complete Formal Proof
*Proof.* Suppose an adversary $\mathcal{A}$ produces an accepted receipt $\pi^*$ without satisfying conditions 1–4. We construct reductions to the underlying cryptographic primitives:
1. **zkVM Soundness Violation:** By A1, the probability that $\mathsf{Verify}(vk, x, \pi^*) = 1$ when there does not exist a valid witness $w = (C, s, \sigma, R)$ satisfying the guest relation is bounded by $\epsilon_{\text{soundness}}(\lambda) \le \mathsf{negl}(\lambda)$.
2. **Signature Forgery:** If a valid witness exists, it contains an ECDSA signature $\sigma^*$ such that $\mathrm{ECDSA.Vfy}(pk_d, \textsc{Dom}_d \| N \| t \| H(C), \sigma^*) = 1$. If $pk_d$ did not sign $M$, $\mathcal{A}$ has constructed an existential forgery under chosen-message attack against $\Sigma$. Under A3, $\Pr[\text{Forgery}] \le \epsilon_{\text{EUF-CMA}}(\lambda) \le \mathsf{negl}(\lambda)$.
3. **Configuration Substitution / Hash Collision:** If $\mathcal{A}$ substitutes a decoy configuration $C_{\text{decoy}}$ for the signed configuration $C_{\text{live}}$, then $H(C_{\text{decoy}}) = H(C_{\text{live}})$ with $C_{\text{decoy}} \neq C_{\text{live}}$. Under A2, this breaks collision resistance with probability $\le \epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda)$.
4. **Commitment Binding:** Commitment $\mathit{com} = H(\textsc{Dom}_c \| s \| H(C))$ binds $C$ to $\mathit{com}$. Opening $\mathit{com}$ to a different $C'$ requires finding a collision in $H$.
5. **Freshness Guarantee:** The verifier directly verifies that $t \in W$ and that nonce $N$ matches the issued challenge. Since $N$ and $t$ are signed inside $M$, replaying a historical signature signed under nonce $N_{\text{old}} \neq N$ causes $\mathrm{ECDSA.Vfy}$ to fail.
By the union bound, the probability of an invalid acceptance is:
$$\Pr[\text{Break}] \le \epsilon_{\text{soundness}}(\lambda) + \epsilon_{\text{EUF-CMA}}(\lambda) + 2\epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda) \quad \blacksquare$$

---

### 4.4 Theorem 3: Fleet Omission Resistance

#### Formal Theorem Statement
Let $S = \{pk_1, pk_2, \dots, pk_k\}$ be the enrolled device inventory of cardinality $k$, and $\rho = \mathrm{MerkleRoot}(S)$ be its Merkle commitment over strictly sorted keys $pk_1 < pk_2 < \dots < pk_k$. If a verifier accepts an aggregated fleet receipt $\pi_{\text{fleet}}$ carrying public inputs $(\rho, k, H(R), D, W)$, then except with negligible probability:
$$\mathrm{Keys}(\Pi) = S \quad \text{and} \quad |\Pi| = k$$
precluding any omission, duplication, or substitution of enrolled devices.

#### Complete Formal Proof
*Proof.* The recursive fleet guest executes an aggregation loop over a set of verified receipts $\Pi = \{\pi_1, \dots, \pi_m\}$.
1. **Sorted Order Enforcement:** The guest explicitly checks $pk_i < pk_{i+1}$ for all $1 \le i \le m-1$. This strictly precludes duplicates ($pk_i = pk_j$ for $i \neq j$) and enforces a unique canonical sequence.
2. **Cardinality Check:** The guest asserts that the number of verified receipts $m$ equals public input $k$.
3. **Merkle Root Recomputation:** The guest recomputes root $\rho' = \mathrm{MerkleRoot}(pk_1, \dots, pk_m)$ and asserts $\rho' = \rho$.
4. **Collision Resistance Reduction:** Suppose an adversary omits a non-compliant device $pk^* \in S$ and presents a compliant subset $S' \subset S$, or substitutes an unauthorized key $pk' \notin S$. In either case, the key sequence $S' \neq S$. To produce an accepted receipt, the adversary must find a Merkle tree over sequence $S'$ whose root equals $\rho = \mathrm{MerkleRoot}(S)$. In a binary Merkle tree of depth $\lceil \log_2 k \rceil$, this requires finding a preimage or collision in $\mathrm{SHA\text{-}256}$ at some internal node.
Under A2, the probability of finding a hash collision in SHA-256 is $\le \mathsf{negl}(\lambda)$. Therefore, $\mathrm{Keys}(\Pi) = S$ exactly. $\blacksquare$

---

### 4.5 Theorem 4: Configuration Confidentiality

#### Formal Theorem Statement
Under Assumption A1 (zero-knowledge proof system) and Assumption A2 (random oracle model for SHA-256), the verifier's entire view during the verification protocol:
$$\mathsf{View}_{\mathcal{V}} = \big(\pi, \mathit{rp}, \mathit{com}, pk_d, N, t, D, \mathit{out}\big)$$
can be generated by a PPT simulator $\mathcal{S}$ possessing only the public inputs and policy output $\mathit{out}$.

#### Complete Formal Proof
*Proof.* We construct the simulator $\mathcal{S}(vk, \mathit{rp}, pk_d, N, t, D, \mathit{out})$:
1. $\mathcal{S}$ chooses a random 256-bit string $\mathit{com}^* \leftarrow \{0,1\}^{256}$.
2. In the random oracle model (A2), the real commitment is $\mathit{com} = H(\textsc{Dom}_c \| s \| H(C))$ where $s \leftarrow \{0,1\}^{256}$ is chosen uniformly at random. Since $s$ is secret, has 256 bits of min-entropy, and is used only once, the adversary has zero advantage in distinguishing $\mathit{com}$ from uniform random string $\mathit{com}^*$ without querying the oracle at $\textsc{Dom}_c \| s \| H(C)$, which occurs with probability $\le q_H / 2^{256} \le \mathsf{negl}(\lambda)$.
3. $\mathcal{S}$ constructs public statement $x^* = (\mathit{rp}, \mathit{com}^*, pk_d, N, t, D, \mathit{out})$.
4. By the zero-knowledge property of $\Pi_{\text{zkVM}}$ (A1), there exists a zkVM simulator $\mathcal{S}_{\text{zkVM}}$ that generates a simulated proof $\pi^*$ such that for all PPT distinguishers $\mathcal{D}$:
$$\big| \Pr[\mathcal{D}(\pi, x) = 1] - \Pr[\mathcal{D}(\pi^*, x^*) = 1] \big| \le \mathsf{negl}(\lambda)$$
Therefore, the simulated view is computationally indistinguishable from the real execution view. $\blacksquare$

---

## 5. Quantitative Information Flow (QIF) Audit

### 5.1 Deterministic Channel Capacity Theorem

#### Theorem (Smith 2009 / Braun et al. 2009)
Let $\mathcal{C}: \mathcal{X} \to \mathcal{Y}$ be a deterministic channel mapping input secrets $x \in \mathcal{X}$ to public outputs $y \in \mathcal{Y}$. The maximum min-entropy leakage $\mathcal{L}_{ML}(\mathcal{C})$ across all possible prior distributions $\pi \in \mathbb{D}(\mathcal{X})$ is given by:
$$\mathcal{L}_{ML}(\mathcal{C}) = \sup_{\pi} \big( H_{\infty}(\pi) - H_{\infty}(\pi / \mathcal{C}) \big) = \log_2 |\mathcal{Y}|$$
where $|\mathcal{Y}| = |\{ \mathcal{C}(x) : x \in \mathcal{X} \}|$ is the cardinality of the observable output range.

### 5.2 Application to zkNetAudit Disclosure Policies

1. **Threshold Policy (`threshold`):**
   The threshold disclosure policy $D_{\tau}$ maps the compliance verdict vector $V \in \{\textsc{Pass}, \textsc{Fail}, \textsc{Review}\}^{13}$ to a binary decision:
   $$D_{\tau}(V) = \begin{cases} 1 & \text{if all critical controls pass and pass rate } \ge \tau \\ 0 & \text{otherwise} \end{cases}$$
   The range is strictly binary: $\mathcal{Y} = \{0, 1\}$, so $|\mathcal{Y}| = 2$.
   $$\mathcal{L}_{ML}(D_{\tau}) = \log_2(2) = \mathbf{1.0\text{ bit}}$$
   **Audit Scope:** This bound is mathematically absolute and holds for **any prior distribution whatsoever**. However, it applies strictly to a **single fixed binary threshold observation**.

2. **Count Policy (`counts`):**
   $D_{\text{counts}}(V) = (n_{\text{pass}}, n_{\text{fail}}, n_{\text{review}})$. The output is a partition of $m$ controls into 3 non-negative integers summing to $m$. The cardinality of the range is the number of compositions:
   $$|\mathcal{Y}| = \binom{m + 3 - 1}{3 - 1} = \binom{13 + 2}{2} = \binom{15}{2} = \frac{15 \times 14}{2} = 105$$
   $$\mathcal{L}_{ML}(D_{\text{counts}}) \le \log_2(105) \approx 6.714\text{ bits}$$
   Under our evaluated template prior, empirical Shannon leakage was measured at $4.00$ to $5.09$ bits.

3. **Full Report Policy (`full`):**
   $D_{\text{full}}(V) = V$. The range is $\mathcal{Y} = \{\textsc{Pass}, \textsc{Fail}, \textsc{Review}\}^{13}$, so $|\mathcal{Y}| = 3^{13} = 1,594,323$.
   $$\mathcal{L}_{ML}(D_{\text{full}}) \le \log_2(3^{13}) = 13 \times \log_2(3) \approx 20.603\text{ bits}$$
   Under an independent prior, Shannon leakage was measured at $10.64$ bits, raising the adversary's guessing probability over exploitable vulnerabilities from 33% to 100%.

### 5.3 Multi-Epoch Temporal Composition
For a sequence of $T$ recurring periodic audits over an evolving device with monthly churn rate $\rho$:
- **Static Device ($\rho = 0$):** $D(V_1) = D(V_2) = \dots = D(V_T)$. The output is identical in every epoch. Min-entropy leakage over $T$ periods equals the leakage of a single period ($0.966$ bits across 12 monthly audits).
- **Churning Device ($\rho > 0$):** In the worst-case adaptive adversarial setting where an operator toggles compliance states, each epoch releases up to 1 additional bit:
$$\mathcal{L}_{ML}^{(T)} \le \sum_{t=1}^T \log_2 |\mathcal{Y}_t| = T \times 1.0 = T\text{ bits}$$
The manuscript explicitly bounds multi-epoch leakage by stating that repetition of static configurations does not leak, while configuration churn reveals operational change points.

---

## 6. Formal Security Audit Summary

| Component | Formal Status | Governing Theorem | Primary Assumption | Verification / Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **Kleene Evaluator** | Sound | Theorem 1 | A4 (Leaf Soundness) | Inductive proof; 325 mutants (100% detection) |
| **Device Provenance** | Unforgeable | Theorem 2 | A1, A2, A3 | Cryptographic reduction; `tpm2_sign` on `swtpm` |
| **Audit Freshness** | Nonce-bound | Theorem 2 | Clock sync within $W$ | Cryptographic challenge-response check |
| **Fleet Completeness**| Omission-resistant | Theorem 3 | A2 (Collision Resistance)| Merkle root assertion over sorted keys |
| **Zero Knowledge** | Simulatable | Theorem 4 | A1, A2 (Random Oracle) | Simulator construction; salted hiding commitment |
| **Threshold Leakage** | $\le 1.0$ bit min-entropy | QIF Channel Capacity | $|\mathcal{Y}|=2$ (Single Binary)| Exact enumeration over $3^{13}$ states |
