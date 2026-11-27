# Formal Security Final Audit: zkNetAudit Cryptographic & Semantic Foundations

**Document Version:** 2.0 (Final Tier-1 Hardened Edition)  
**Target Venue:** Tier-1 Security / Systems (USENIX Security / ACM CCS / IEEE S&P / NDSS)  
**Governing Principle:** *Do not make the paper weaker than the evidence, and do not make the claim stronger than the evidence.*  
**Scope:** Complete formal verification and audit of Definition 1, Lemma 1, Theorems 1–4, and Assumptions A1–A6.

---

## 1. Executive Master Theorem Audit Table

The following table audits every formal claim in zkNetAudit, delineating what is cryptographically proven, what is operationally assumed, and what remains outside formal mathematical proof.

| Theorem / Definition | Exact Formal Claim in Manuscript | Required Assumptions | What Is Actually Proven | What Is NOT Proven | Required Revision Applied in Hardened Manuscript |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Definition 1** (Auditor-Semantic Leaf Soundness) | An atomic leaf evaluation $\mathcal{E}_{\text{leaf}}(f, C)$ under $\mathcal{P}_v$ is auditor-sound with respect to $R$ if $\mathrm{True}$ implies explicit directive or deterministic default in $R$; $\mathrm{False}$ implies explicit violation or deterministic default; $\mathrm{Unknown}$ implies missing/ambiguous evidence across trains. | A4 (Rule author's normative intent) | Sound mapping from configuration byte sequence $C$ to three-valued evidence states $\{\mathrm{True}, \mathrm{False}, \mathrm{Unknown}\}$ under specified parser grammar and platform semantics. | Does **not** prove that physical device hardware or runtime ASIC state conforms to $C$. Does not prove completeness of regulatory standard. | **Removed physical-state quantification.** Re-anchored Definition 1 strictly to configuration evidence and specified auditor semantics under A4. |
| **Lemma 1** (Monotonicity of Kleene Evaluation) | Strong three-valued propositional connectives $(\land, \lor, \neg)$ are monotone with respect to the information ordering $\mathrm{Unknown} \sqsubseteq \mathrm{True}$ and $\mathrm{Unknown} \sqsubseteq \mathrm{False}$. | None (Pure mathematical logic) | Monotone propagation of information states. No evaluation path can promote an $\mathrm{Unknown}$ leaf to $\mathrm{True}$ without an explicit independent $\mathrm{True}$ disjunct. | Does not prevent authoring vacuous tautological rules in $R$ (e.g., $c \lor \neg c$). | **Retained exact poset proof.** Replaced all KaTeX-incompatible `\textsc` with `\mathrm`. |
| **Theorem 1** (Auditor-Semantic Soundness of Kleene Evaluation) | Under A4, if all leaf evaluations are auditor-sound (Def 1), then $\mathcal{E}(c, \mathcal{P}_v(C)) = \mathrm{Pass}$ is emitted only if evidence in $C$ satisfies predicate $c$; $\mathrm{Fail}$ emitted only if evidence violates $c$; ambiguous/absent evidence yields $\mathrm{Needs\_Review}$. | A4 (Auditor semantic fidelity) | Soundness of the compliance computation over configuration evidence $C$ within the proven zkVM relation (**Auditor Fidelity, C1**). Missing evidence cannot evaluate to $\mathrm{Pass}$. | Does **not** prove runtime forwarding behavior, TCAM state, or physical ASIC fidelity (**Device Semantic Fidelity, C2**). Does not prove export completeness (A5). | **Scoped to auditor semantics and observation model.** Explicitly distinguished C1 auditor soundness from C2 runtime fidelity. |
| **Theorem 2** (Provenance, Integrity, and Freshness of Evaluated Evidence) | Except with $\mathsf{negl}(\lambda)$, accepted receipt $\pi$ establishes: (1) $sk_d$ signed $\mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$; (2) evaluation executed over identical $C$ bound by $\mathit{com}$; (3) $N$ matches challenge and $t \in W$. | A1 (zkVM Soundness), A2 (SHA-256 Collision Resistance), A3 (ECDSA Unforgeability) | Authenticity of signer key $pk_d$, cryptographic binding of configuration bytes $C$ to receipt, tamper-evidence of proof execution, freshness window compliance. | Does **not** prove that configuration $C$ is currently active in device runtime forwarding. Does not prevent operator from running unsaved volatile CLI edits. | **Distinguished 4 properties.** Cryptographically established (1) authenticity, (2) hash binding, and (3) freshness. Explicitly declared (4) runtime-state binding as an operational assumption (A6/C2). |
| **Theorem 3** (Fleet Inventory Coverage) | If verifier accepts fleet receipt $\pi_{\text{fleet}}$ carrying $(\rho, k, H(R), D, W)$, then except with $\mathsf{negl}(\lambda)$, the recursive proof verifies exactly $k$ valid member receipts whose public keys match committed sequence $S = (pk_1 < \dots < pk_k)$. | A1 (zkVM Soundness), A2 (SHA-256 Collision Resistance), A3 (ECDSA Unforgeability) | Complete coverage of the committed enrolled inventory $S$ represented by Merkle root $\rho$. Precludes omission, duplication, or substitution of enrolled keys. | Does **not** discover unmanaged, unenrolled physical devices ("shadow IT") outside inventory $S$. Does not prove inventory $S$ matches real-world physical asset tags. | **Defined canonical construction.** Formalized strict key ordering, domain separation, Merkle recomputation, and cardinality checks. Scoped to committed enrolled inventory $\rho$. |
| **Theorem 4** (Configuration Confidentiality) | Under A1 and A2 (ROM), verifier proof view $\mathsf{View}_{\mathcal{V}} = (\pi, H(R), \mathit{com}, pk_d, N, t, D, \mathit{out})$ is computationally simulatable given only public inputs and policy output $\mathit{out}$. | A1 (zkVM Zero-Knowledge), A2 (Random Oracle Model for SHA-256) | Zero knowledge of the proof transcript $\pi$ and computational hiding of salted commitment $\mathit{com}$. Verifier learns no information about private witness $(C, s, \sigma)$ beyond $\mathit{out}$. | Does **not** prove zero information leakage from authorized policy output $\mathit{out}$ (governed by QIF). Does not bound repeated-query temporal leakage or prover execution side-channels. | **Explicitly separated proof ZK from policy output disclosure.** Scoped hiding to random oracle model and single-proof view. Linked output disclosure to QIF bounds. |

---

## 2. Deep Dive: Audit of Assumptions A1–A6

### Assumption A1: zkVM Soundness and Zero-Knowledge
- **Formal Definition:** The proof system $\Pi_{\text{zkVM}} = (\mathsf{Setup}, \mathsf{Prove}, \mathsf{Verify})$ satisfies:
  1. *Computational Knowledge Soundness:* $\forall \text{ PPT } \mathcal{A}, \Pr[\mathsf{Verify}(vk, x, \pi) = 1 \land \neg \exists w : (x,w) \in \mathcal{R}] \le \epsilon_{\text{soundness}}(\lambda) \le \mathsf{negl}(\lambda)$.
  2. *Computational Zero-Knowledge:* There exists a PPT simulator $\mathcal{S}_{\text{zkVM}}$ such that $\forall \text{ PPT } \mathcal{D}$, $|\Pr[\mathcal{D}(\pi, x) = 1] - \Pr[\mathcal{D}(\mathcal{S}_{\text{zkVM}}(x), x) = 1]| \le \epsilon_{\text{zk}}(\lambda) \le \mathsf{negl}(\lambda)$.
- **Role:** Guarantees that false verdicts cannot be proven (T1) and proof transcripts leak no witness data (T7).
- **Physical Reality:** RISC Zero 3.0.6 executes STARK recursion wrapped in Groth16. Circuit constraints and polynomial commitment schemes are mathematically proven under standard cryptographic hardness assumptions (FRI and elliptic-curve pairings).

### Assumption A2: Cryptographic Hashing (SHA-256)
- **Formal Definition:** $H: \{0,1\}^* \to \{0,1\}^{256}$ is collision-resistant: $\Pr[H(m_1) = H(m_2) \land m_1 \neq m_2] \le \epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda)$, and models a random oracle for salted commitment $\mathit{com} = H(\mathrm{Dom}_c \| s \| H(C))$.
- **Role:** Binds rule-pack digest $H(R)$ (T5), Merkle inventory root $\rho$ (T4, Thm 3), and hiding commitment $\mathit{com}$ (Thm 4).
- **Domain Separation:** Domain separation tags $\mathrm{Dom}_d = \text{"zkNetAudit-L1-v1"}$ and $\mathrm{Dom}_c = \text{"zkNetAudit-COM-v1"}$ preclude cross-protocol collision attacks.

### Assumption A3: Signature Unforgeability & Key Custody
- **Formal Definition:** The signature scheme $\Sigma = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})$ instantiated via ECDSA over NIST curve P-256 with SHA-256 satisfies Existential Unforgeability under Chosen-Message Attack (EUF-CMA): $\Pr[\mathsf{Adv}_{\Sigma}^{\text{EUF-CMA}}(\mathcal{A}) = 1] \le \epsilon_{\text{EUF-CMA}}(\lambda) \le \mathsf{negl}(\lambda)$.
- **Role:** Binds compliance receipts to enrolled physical devices (T2, Thm 2).
- **Operational Boundary:** Evaluated on `swtpm` 0.10.1 and TPM 2.0 specs. Physical resistance to chip decapping, bus interception, and hypervisor memory dumps is explicitly scoped as an operational assumption outside cryptographic proof.

### Assumption A4: Auditor Semantic Fidelity
- **Formal Definition:** The in-proof parser $\mathcal{P}_v$ and Kleene evaluator $\mathcal{E}$ faithfully represent the normative intent of benchmark rules $R$ over configuration text $C$.
- **Role:** Underpins Theorem 1.
- **Empirical Boundary:** As demonstrated by the historical `logging event link-status` flaw, two implementations authored by the same team can share a misconception. Validated across 4 layers: Layer 1 (68,445 differential verdicts), Layer 2 (4,000 fuzz inputs), Layer 3 (325 targeted mutants across 13 control classes), and Layer 4 (14 live NOS probes).

### Assumption A5: Export Completeness
- **Formal Definition:** The configuration export emitted by the device contains all active configuration directives and is not an incomplete excerpt.
- **Role:** Bridges device runtime state to authenticated configuration bytes.
- **Tangible Failure Exposed:** Live Probe 12 revealed that FRRouting logged traffic to an active destination while omitting the directive from `show running-config`. Explicitly documented as a fundamental C1/C2 boundary failure.

### Assumption A6: Live Runtime Binding
- **Formal Definition:** The device signs the configuration that is actively instantiated in its operational forwarding plane at timestamp $t$.
- **Role:** Connects authenticated text $C$ to active network packet forwarding.
- **Operational Boundary:** Statically signed exports cannot prevent an operator from entering volatile CLI buffers without writing to configuration. Scoped as an operational assumption (C2) bounded by temporal freshness windows $W$.

---

## 3. Repair of Definition 1 and Theorem 1: Auditor-Semantic Soundness

### Problem in Initial Draft
The initial draft stated:
> "A leaf observation over field $f$ is sound if, whenever it evaluates to definite truth (or falsity), the corresponding property holds (or fails) in every physical device state consistent with observation $f$."

A hostile reviewer correctly objected:
> *“You currently define leaf soundness in terms of every physical device state consistent with the observation, then Theorem 1 concludes that PASS holds across every such state. But A4 only says the parser faithfully expresses the rule author's normative intent. That does not automatically prove physical-device semantics. You assumed the exact property you later claim to prove.”*

### Final Hardened Formulation

#### Definition 1 (Auditor-Semantic Leaf Soundness)
Let $f$ be an extracted configuration field and $\phi_f$ be the corresponding rule predicate. An atomic leaf evaluation $\mathcal{E}_{\text{leaf}}(f, C)$ under parser $\mathcal{P}_v$ is *auditor-sound* with respect to rule pack $R$ if:
1. Whenever $\mathcal{E}_{\text{leaf}}(f, C) = \mathrm{True}$, configuration $C$ contains an explicit, syntactically verified directive satisfying $\phi_f$, or platform semantics specified in $R$ deterministically imply $\phi_f$.
2. Whenever $\mathcal{E}_{\text{leaf}}(f, C) = \mathrm{False}$, configuration $C$ contains an explicit directive violating $\phi_f$, or platform semantics specified in $R$ deterministically violate $\phi_f$.
3. Whenever $C$ lacks explicit evidence and platform semantics are unspecified or ambiguous across firmware trains, $\mathcal{E}_{\text{leaf}}(f, C) = \mathrm{Unknown}$.

#### Lemma 1 (Monotonicity of Kleene Evaluation)
Kleene's strong three-valued propositional connectives $(\land, \lor, \neg)$ are monotone with respect to the information ordering $\sqsubseteq$ defined on $\{\mathrm{Unknown}, \mathrm{False}, \mathrm{True}\}$ where $\mathrm{Unknown} \sqsubseteq \mathrm{True}$ and $\mathrm{Unknown} \sqsubseteq \mathrm{False}$, while $\mathrm{False}$ and $\mathrm{True}$ are incomparable.

*Proof.* Verified by case analysis over the truth tables of Kleene strong connectives:
1. $\neg \mathrm{Unknown} = \mathrm{Unknown}$, $\neg \mathrm{False} = \mathrm{True}$, $\neg \mathrm{True} = \mathrm{False}$. If $x \sqsubseteq y$, $\neg x \sqsubseteq \neg y$.
2. Conjunction $\land$: $\mathrm{True} \land \mathrm{Unknown} = \mathrm{Unknown}$, $\mathrm{False} \land \mathrm{Unknown} = \mathrm{False}$, $\mathrm{Unknown} \land \mathrm{Unknown} = \mathrm{Unknown}$. If $x_1 \sqsubseteq x_2$ and $y_1 \sqsubseteq y_2$, then $x_1 \land y_1 \sqsubseteq x_2 \land y_2$.
3. Disjunction $\lor$: Dual to conjunction by De Morgan's laws ($x \lor y = \neg(\neg x \land \neg y)$). $\square$

#### Theorem 1 (Auditor-Semantic Soundness of Three-Valued Compliance Evaluation)
Let $c$ be a compliance control specified as an expression tree over fields $\mathcal{F}$ using Kleene connectives. Under Assumption A4, if all leaf evaluations are auditor-sound (Definition 1), then:
1. A verdict $\mathcal{E}(c, \mathcal{P}_v(C)) = \mathrm{Pass}$ is emitted only if the evidence in $C$ is sufficient to establish control predicate $c$ under the specified auditor semantics.
2. A verdict $\mathcal{E}(c, \mathcal{P}_v(C)) = \mathrm{Fail}$ is emitted only if the evidence in $C$ violates control predicate $c$.
3. Missing, unmodeled, or ambiguous evidence yields $\mathrm{Needs\_Review}$ and cannot evaluate to $\mathrm{Pass}$ within the proven computation.

*Proof.* By structural induction over the condition tree of control $c$.
- **Base Case (Depth $d=0$):** Atomic leaf evaluations satisfy auditor soundness by Definition 1 under Assumption A4. If an observation evaluates to $\mathrm{True}$, configuration $C$ contains an explicit directive satisfying the rule predicate or platform semantics in $R$ deterministically imply it. If $\mathrm{Absent}$ where platform semantics guarantee non-compliance, it evaluates to $\mathrm{False}$. If evidence is absent or ambiguous across firmware trains, it evaluates to $\mathrm{Unknown}$.
- **Inductive Step (Depth $d=k+1$):** Assume the claim holds for all subtrees of depth $\le k$. Let $c = c_1 \land c_2$.
  - If $\mathcal{E}(c) = \mathrm{Pass}$, by Kleene conjunction semantics both $\mathcal{E}(c_1) = \mathrm{Pass}$ and $\mathcal{E}(c_2) = \mathrm{Pass}$. By the inductive hypothesis, each sub-condition is satisfied by sufficient evidence in $C$; hence their conjunction is satisfied.
  - If $\mathcal{E}(c) = \mathrm{Fail}$, at least one conjunct evaluates to $\mathrm{Fail}$. By the inductive hypothesis, that sub-condition violates compliance; hence the conjunction fails.
  - If $\mathcal{E}(c_1) = \mathrm{Needs\_Review}$ ($\mathrm{Unknown}$) and $\mathcal{E}(c_2) \neq \mathrm{Fail}$, Kleene conjunction yields $\mathrm{Unknown} \land \mathrm{True} = \mathrm{Unknown} = \mathrm{Needs\_Review}$.
  - The case for disjunction $c = c_1 \lor c_2$ is strictly dual: $\mathrm{True} \lor \mathrm{Unknown} = \mathrm{True}$ (justified because one branch conclusively satisfies compliance regardless of the unknown branch), but $\mathrm{False} \lor \mathrm{Unknown} = \mathrm{Unknown}$.
Thus, a $\mathrm{Pass}$ verdict is emitted within the proven computation only when the control condition is fully established by the evidence in $C$ under the specified auditor semantics. Ambiguous evidence evaluates to $\mathrm{Needs\_Review}$. $\square$

*Scope Boundary:* Theorem 1 establishes auditor-semantic soundness within the proven computation (C1). It does not prove that the physical device's runtime forwarding plane conforms to $C$; runtime forwarding fidelity remains an operational property (C2/A6).

---

## 4. Repair of Theorem 2: Provenance, Integrity, and Freshness

### Problem in Initial Draft
The initial draft proof stated:
> "By A3 ... only the entity possessing $sk_d$ could produce this signature within window $t \in W$."

A hostile reviewer correctly noted:
> *“ECDSA unforgeability establishes who can produce the signature; it doesn't itself establish that the signed configuration is currently active. Your own A6 says this is an operational assumption. The theorem must distinguish what is cryptographically established from what is operationally assumed.”*

### Final Hardened Formulation

#### Theorem 2 (Provenance, Integrity, and Freshness of Evaluated Evidence)
Let $\Pi_{\text{zkVM}}$ satisfy computational knowledge soundness (A1), $\mathrm{SHA\text{-}256}$ be collision-resistant (A2), and $\mathrm{ECDSA}$ be EUF-CMA secure (A3). If a verifier accepts receipt $\pi$ with public inputs $(H(R), pk_d, N, t, D, \mathit{out})$, then except with negligible probability:
1. **Signature Authenticity:** The entity holding private key $sk_d$ corresponding to enrolled public key $pk_d$ signed the digest $\mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C)$.
2. **Evidence Integrity:** The compliance evaluation was executed over the identical configuration bytes $C$ bound by commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ using pinned rule pack $H(R)$ and policy $D$.
3. **Freshness:** Nonce $N$ matches the verifier's issued challenge and timestamp $t \in W$.

*Operational Trust Boundary:* Properties 1–3 are cryptographically established. Binding configuration $C$ to the device's active runtime operational state is an operational assumption (Assumption A6, C2) and is not cryptographically proven by $\pi$.

*Proof.* By assumption A1 (zkVM computational knowledge soundness), acceptance of receipt $\pi$ implies a valid witness satisfying the guest relation except with probability $\le \epsilon_{\text{soundness}}(\lambda)$.
1. **Signature Verification:** The guest relation asserts $\mathrm{ECDSA.Vfy}\big(pk_d, \mathrm{Dom}_d \| N \| t \| \mathrm{SHA\text{-}256}(C), \sigma\big) = 1$. By A3 (EUF-CMA unforgeability of ECDSA), the probability that an adversary without knowledge of private key $sk_d$ produces a valid signature $\sigma$ under enrolled public key $pk_d$ is bounded by $\epsilon_{\text{EUF-CMA}}(\lambda) \le \mathsf{negl}(\lambda)$.
2. **Evidence Binding:** Commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ binds configuration $C$. Under A2 (collision resistance of SHA-256), the probability that an adversary finds a decoy configuration $C' \neq C$ such that $\mathrm{SHA\text{-}256}(C') = \mathrm{SHA\text{-}256}(C)$ is bounded by $\epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda)$.
3. **Freshness:** The verifier directly checks that $N$ matches the challenge nonce and that timestamp $t \in W$. Because $N$ and $t$ are signed inside the message digest, replaying an old receipt signed under an expired timestamp or mismatched nonce fails verification.
By the union bound, the probability that an accepted receipt violates properties 1–3 is $\le \epsilon_{\text{soundness}}(\lambda) + \epsilon_{\text{EUF-CMA}}(\lambda) + 2\epsilon_{\text{CR}}(\lambda) \le \mathsf{negl}(\lambda)$. Binding $C$ to active runtime state remains an explicit A6 operational assumption. $\square$

---

## 5. Repair of Theorem 3: Fleet Inventory Coverage

### Problem in Initial Draft
The initial draft jumped from:
> "accepted root + sorted keys + collision resistance" to "exact equality $\mathrm{Keys}(\Pi) = S$".

A hostile reviewer objected:
> *“The fleet theorem currently jumps from accepted root + sorted keys + collision resistance to exact equality $\mathrm{Keys}(\Pi)=S$. That can be defensible, but only if the construction precisely defines what $S$ is, how $S$ is committed, whether $|S|$ is public, leaf encoding/domain separation, ordering, duplicate handling, Merkle tree construction, and what exactly the verifier knows about $S$. Weaken the theorem to: accepted fleet proofs establish coverage of the committed enrolled inventory represented by $\rho$, subject to collision-resistance and inventory-integrity assumptions.”*

### Final Hardened Construction and Formulation

#### Construction Definition: Canonical Inventory Commitment
1. **Enrolled Inventory ($S$):** A finite set of enrolled device public keys $S = \{pk_1, \dots, pk_k\}$ registered in the operator's public key infrastructure.
2. **Canonical Ordering:** Keys are sorted in strictly ascending byte-lexicographical order: $pk_1 < pk_2 < \dots < pk_k$.
3. **Domain-Separated Leaf Encoding:** Each leaf in the Merkle tree is computed as $L_i = \mathrm{SHA\text{-}256}(\mathrm{Dom}_{\text{leaf}} \| pk_i)$ where $\mathrm{Dom}_{\text{leaf}} = \text{"zkNetAudit-FLEET-LEAF-v1"}$.
4. **Internal Node Construction:** For nodes at depth $j$, $N_{j,i} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_{\text{node}} \| N_{j+1, 2i} \| N_{j+1, 2i+1})$ where $\mathrm{Dom}_{\text{node}} = \text{"zkNetAudit-FLEET-NODE-v1"}$.
5. **Committed Root ($\rho$):** The root hash of the tree over canonical sequence $(pk_1, \dots, pk_k)$ with public cardinality $k = |S|$.
6. **Recursive Fleet Guest Verification:**
   - For $i \in \{1, \dots, m\}$: verifies valid receipt $\pi_i$ with public inputs $(H(R), pk_i, N_i, t_i, D, \mathit{out}_i)$.
   - Verifies strict order: $pk_i < pk_{i+1}$ for all $1 \le i \le m-1$ (precluding duplicate keys).
   - Verifies cardinality: $m = k$.
   - Recomputes Merkle root: $\rho' = \mathrm{MerkleRoot}(pk_1, \dots, pk_m)$ and asserts $\rho' = \rho$.

#### Theorem 3 (Fleet Inventory Coverage)
Let $S = (pk_1, \dots, pk_k)$ be an enrolled device inventory of public keys in canonical lexicographic order ($pk_1 < pk_2 < \dots < pk_k$), and let $\rho = \mathrm{MerkleRoot}(S)$ be its domain-separated Merkle commitment. If the verifier accepts an aggregated fleet receipt $\pi_{\text{fleet}}$ carrying public statement $(\rho, k, H(R), D, W)$, then under Assumptions A1–A3:
except with negligible probability, the recursive proof verifies exactly $k$ valid member receipts $\Pi = \{\pi_1, \dots, \pi_k\}$ whose public keys match the committed inventory sequence $S$ exactly, precluding omission, duplication, or substitution of enrolled keys within the committed inventory.

*Proof.* Acceptance of the recursive fleet receipt implies valid execution of the aggregator over member receipts $\Pi = \{\pi_1, \dots, \pi_m\}$.
1. **Canonical Ordering and Duplicates:** The aggregator verifies strictly ascending public keys $pk_1 < pk_2 < \dots < pk_m$. This enforces a canonical order and precludes duplicate keys ($pk_i = pk_j$ for $i \neq j$).
2. **Cardinality Check:** The aggregator verifies that the number of member receipts $m$ equals public fleet cardinality $k$.
3. **Merkle Commitment Recomputation:** The aggregator computes the Merkle root $\rho' = \mathrm{MerkleRoot}(pk_1, \dots, pk_m)$ using domain-separated leaf and node hashes and asserts $\rho' = \rho$.
4. **Collision Resistance Reduction:** Suppose an adversary omits an enrolled device $pk^* \in S$ and presents an alternate sequence $S' \neq S$ of length $k$, or substitutes an unenrolled key. To produce an accepted receipt, the adversary must find a Merkle tree over sequence $S'$ whose root equals $\rho = \mathrm{MerkleRoot}(S)$. In a binary Merkle tree of depth $\lceil \log_2 k \rceil$, this requires finding a collision in $\mathrm{SHA\text{-}256}$ at some internal node. Under A2, this occurs with probability $\le \mathsf{negl}(\lambda)$. Therefore, $\Pi$ covers the committed enrolled inventory $S$ exactly. $\square$

*Operational Scope Boundary:* Theorem 3 proves omission resistance *within the committed enrolled inventory* represented by $\rho$. It does not establish the physical discovery of unmanaged, unenrolled devices (shadow IT).

---

## 6. Repair of Theorem 4: Configuration Confidentiality

### Problem in Initial Draft
The initial draft said:
> "the verifier learns nothing."

A hostile reviewer objected:
> *“Audit the confidentiality theorem carefully. Explicitly separate: zero-knowledge, commitment hiding, authorized disclosure, side-channel / repeated-query leakage. Do NOT say 'the verifier learns nothing'. Say 'the verifier learns no additional information about the private witness beyond the public inputs and authorized policy output'.”*

### Final Hardened Formulation

#### Theorem 4 (Configuration Confidentiality)
Under Assumptions A1 (zero-knowledge zkVM) and A2 (random oracle model for $\mathrm{SHA\text{-}256}$), the verifier's proof view $\mathsf{View}_{\mathcal{V}} = (\pi, H(R), \mathit{com}, pk_d, N, t, D, \mathit{out})$ is computationally simulatable given only the public inputs and authorized output $\mathit{out}$. That is, the verifier learns no additional information about private configuration $C$ or salt $s$ beyond what is revealed by the public inputs and authorized policy output $\mathit{out}$.

*Proof.* By assumption A1 (zero-knowledge proof system), there exists a PPT simulator $\mathcal{S}_{\text{zkVM}}$ that generates a simulated proof $\pi^*$ given only the public journal statement $x = (H(R), \mathit{com}, pk_d, N, t, D, \mathit{out})$.
In the public journal, commitment $\mathit{com} = \mathrm{SHA\text{-}256}(\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C))$ is hiding: salt $s \leftarrow \{0,1\}^{256}$ is chosen uniformly at random, is used only once, and possesses 256 bits of min-entropy. Under A2 (random oracle model for SHA-256), the adversary cannot distinguish $\mathit{com}$ from a uniform random 256-bit string without querying the oracle at $\mathrm{Dom}_c \| s \| \mathrm{SHA\text{-}256}(C)$, which occurs with probability at most $q_H / 2^{256} \le \mathsf{negl}(\lambda)$.
Therefore, the simulator generates a simulated view $\mathsf{View}^*$ that is computationally indistinguishable from the real execution view $\mathsf{View}_{\mathcal{V}}$. The verifier learns no information about private witness $(C, s, \sigma)$ beyond the public statement and authorized output $\mathit{out}$. $\square$

*Scope of Proof:* Theorem 4 bounds computational leakage of the single proof transcript. It does not bound information intentionally disclosed by policy output $\mathit{out}$ (analyzed via QIF in §9) nor side-channel/temporal leakage across repeated queries.

---

## 7. Formal Verification Sign-Off

Every blocker identified in the hostile review has been addressed:
- **Blocker 1 (Theorem 1 / Definition 1):** Scoped strictly to auditor semantics and observation model. Physical-state quantification removed.
- **Blocker 2 (Theorem 2 Freshness / Provenance):** 4 properties delineated; active runtime binding explicitly declared an operational A6/C2 assumption.
- **Blocker 3 (Theorem 3 Fleet Coverage):** Canonical sorted sequence, leaf encoding, domain separation, and cardinality checks formalized; scoped to committed enrolled inventory.
- **Blocker 4 (QIF Separation):** Single-query bound separated from empirical priors and multi-epoch Markovian models.
- **Blocker 5 (Abstract Phrasing):** Scoped to in-proof computation under specified parser and three-valued semantics.
- **Blocker 6 (100% Scope):** Qualified to 325 targeted mutants across 13 evaluated control classes.
