# Security argument

Draft for §4 and §7 of the paper, 2026-09-23. It states what the system guarantees, proves it from
named assumptions, and — as importantly — draws the line around what it does *not* guarantee.

## 1. Notation

| Symbol | Meaning |
|---|---|
| `C` | a configuration: the byte string a device exports |
| `R` | a rule pack, in compiled form; `H(R)` is its SHA-256 and a public input |
| `P_v` | the parser for platform `v`; `v` is named inside `R`, so `H(R)` fixes it |
| `B = P_v(C)` | the vendor-neutral baseline: one *observation* per field |
| `V = E(R, B)` | the verdict vector, one of {PASS, FAIL, REVIEW, UNSUPPORTED} per control |
| `D` | a disclosure policy; `O = D(V)` is what the journal reveals |
| `(sk, pk)` | a device's ECDSA P-256 key pair |
| `N`, `t`, `W` | verifier nonce, export timestamp, accepted time window |
| `s` | a 32-byte random commitment salt |

An observation is `Found(x, ℓ)`, `Absent(x)`, `Unknown`, or `Unsupported`. `Found` and `Absent` are
both *conclusive*: `Absent` records that the configuration's silence is itself evidence, which is
sound only for settings whose vendor writes them back whenever configured, and only over a complete
configuration (Assumption A5).

## 2. Assumptions

* **A1 (zkVM).** The proof system is sound and zero-knowledge; an accepting receipt for image id `I`
  implies some execution of program `I` produced that journal, except with negligible probability.
* **A2 (hash).** SHA-256 is collision-resistant, and modelled as a random oracle where hiding is needed.
* **A3 (signature).** ECDSA P-256 is EUF-CMA secure, and the device's signing key is not exposed.
* **A4 (parser fidelity).** `P_v` and `E` express what the rule pack's author intends. The proof
  certifies *this auditor's* verdict, not the device's runtime behaviour. See §6.
* **A5 (complete export).** `C` is a whole running configuration, not an excerpt. L1 discharges this
  in practice: the device signs what it exports.
* **A6 (honest device).** The device signs the configuration it is running.

## 3. Evidence soundness: missing evidence never becomes PASS

This is the property that makes a *private* attestation trustworthy. A verifier who cannot see `C`
cannot notice that a control passed for want of evidence, so the statement itself must refuse.

**Information order.** Order verdicts by how much they claim: `UNKNOWN ⊑ TRUE` and `UNKNOWN ⊑ FALSE`,
with TRUE and FALSE incomparable. Read `x ⊑ y` as "y claims at least as much as x".

**Definition 1 (leaf soundness).** A leaf over field `f` with operator `op` is *sound* if, whenever it
evaluates to TRUE, `op` holds of `f` in every device state consistent with the observation of `f`;
and whenever it evaluates to FALSE, `op` fails in every such state. Leaves over `Unknown` or
`Unsupported` observations evaluate to UNKNOWN and so are vacuously sound.

**Lemma 1 (the engine is monotone).** The connectives are Kleene's strong ones:

* `all_of` is FALSE if any operand is FALSE, else UNKNOWN if any is UNKNOWN, else TRUE;
* `any_of` is TRUE if any operand is TRUE, else FALSE only if *every* operand is FALSE, else UNKNOWN;
* `not` swaps TRUE and FALSE and fixes UNKNOWN.

Each is monotone with respect to `⊑`: raising an operand from UNKNOWN to TRUE or FALSE never lowers
the result, and no rule turns UNKNOWN operands into a definite result unless the definite operands
alone already determine it. *Proof:* by case analysis on the nine (resp. three) operand
combinations, which is how the implementation is written and tested.

**Theorem 1 (no false assurance).** If every leaf is sound (Definition 1), then for every control:
`V[i] = PASS` implies the control holds in every device state consistent with the observations, and
`V[i] = FAIL` implies it fails in every such state. Consequently a control whose evidence is absent
or unreadable is reported REVIEW, never PASS.

*Proof.* Structural induction over the condition tree. Base case: leaves, by Definition 1. Inductive
step: for `all_of`, a TRUE result requires every operand TRUE, so by the induction hypothesis each
conjunct holds in every consistent state, hence so does their conjunction; a FALSE result requires
some operand FALSE, which fails in every consistent state, so the conjunction does too. `any_of` is
dual, and its FALSE case requires *all* operands FALSE, which is exactly why one UNKNOWN operand
blocks a FALSE verdict. `not` swaps the two cases. Since PASS is emitted only for TRUE and FAIL only
for FALSE, the claim follows. ∎

**Remark (why this is not free).** A binary engine would have to map UNKNOWN to PASS or FAIL. Mapping
to PASS produces false assurance, which is exactly the failure mode a compliance proof must not
have; mapping to FAIL produces false alarms that push operators to disable checks. The third verdict
is what lets the statement be sound without being useless.

## 4. Protocol guarantees

Write the journal as `J = (H(R), com, (pk, N, t), D, O)`.

**Theorem 2 (what an accepting verifier learns).** Under A1–A3, if a verifier accepts a receipt for
the per-device image id, and checks `H(R)`, `pk ∈ inventory`, `N` is the nonce it issued, `t ∈ W`,
and the policy `D` is the one it requires, then except with negligible probability there exists a
configuration `C` such that:

1. the device holding `sk` signed `(DEVICE_DOMAIN ‖ N ‖ t ‖ SHA-256(C))` — provenance (T2) and
   freshness (T3), since `N` is fresh and inside the signed message;
2. `O = D(E(R, P_v(C)))` with `v` named in the pack whose hash is `H(R)` — the prover could not
   choose a weaker rule pack (T5) or a more forgiving parser;
3. `com = SHA-256(COMMITMENT_DOMAIN ‖ s ‖ SHA-256(C))` binds that same `C` for later selective
   opening or dispute.

*Proof sketch.* A1 gives an execution of the published program with this journal. Reading the
program: it decodes `R` from the witness and commits `SHA-256(R)`, so (2)'s pack is the one the
verifier pinned; it verifies the ECDSA signature over the message in (1) and aborts otherwise, so by
A3 the device signed it; the same `SHA-256(C)` value feeds the commitment in (3). Forging any of
these means breaking A1, A2 or A3. ∎

**Theorem 3 (fleet coverage).** Let `ρ` be the Merkle root over the sorted public keys of the
enrolled devices `S`. If a verifier accepts a fleet receipt with `ρ`, device count `|S|`, and the
per-device policy it requires, then except with negligible probability there is a family of
accepting per-device proofs, one for each key in `S`, each satisfying Theorem 2 within the window,
and the disclosed count is the true number of members whose threshold bit is true.

*Proof sketch.* The fleet program calls `env::verify` per member, so by A1 each member proof exists
and verifies; it requires strictly ascending keys, which forbids duplicates and fixes the order; it
recomputes `ρ` from exactly those keys, so by A2 the multiset of keys equals `S` — dropping a device
(T4), adding an unenrolled one, or padding with duplicates all change the root. It also checks every
member's rule-pack hash and policy against the header, so a member cannot have been audited under a
weaker standard. ∎

**Theorem 4 (confidentiality).** Under A1 and A2, a verifier's view — receipt and journal — is
simulatable from `(H(R), pk, N, t, D, O)` alone. Hence it learns nothing about `C` beyond `O`, the
size information of §5, and whatever `O` itself implies.

*Proof sketch.* Zero knowledge (A1) makes the receipt simulatable from the journal. The journal's
only `C`-dependent field is `com`, which is `SHA-256` over a preimage containing a uniformly random
32-byte salt; under A2 (random oracle) it is indistinguishable from a random digest. ∎

The qualifier "whatever `O` itself implies" is not a throwaway: it is the whole subject of the
leakage analysis, which quantifies it per policy.

## 5. Side channels and disclosure beyond the journal

Three leaks are *outside* Theorem 4 and must be stated:

1. **Configuration size.** A composite receipt's size and the proving time both scale with segment
   count, hence with `|C|`. A verifier or an observer of the proving service learns the configuration's
   approximate size. A **succinct receipt is constant-size** (222,668 bytes in our fleet runs), which
   removes the receipt channel; proving time remains. Mitigation: pad to a fixed segment count.
2. **Repeated attestations.** A sequence `O_1, O_2, …` leaks more than any single `O`: a threshold
   bit that flips tells the verifier something changed. §6.3 measures the one-shot case; the
   sequential case is future work.
3. **Refusal.** A prover can always decline to prove. Absence of a proof is not proof of
   non-compliance, so the protocol answers "is this device compliant?" only when the operator
   participates. Compelling participation is a policy matter, not a cryptographic one.

## 6. What is *not* guaranteed

* **The semantic gap (A4, threat T6).** The proof certifies that the reference auditor's semantics
  yield these verdicts, not that the device behaves accordingly. A parser that misreads a vendor
  dialect yields a sound proof of a wrong verdict. Our differential testing (100% agreement over
  5,223 configurations, 64,220 verdicts, including 4,000 adversarial mutants) argues that the
  in-proof auditor matches the reference auditor; it says nothing about whether the *reference* matches
  the device. Closing that gap needs device-in-the-loop testing, which is the companion work.
* **A compromised device (A6).** A device that signs a configuration it is not running produces a
  valid proof of a false statement. RFC 9683-style software attestation is complementary and
  orthogonal.
* **Rule-pack quality.** Everything is relative to `R`. A weak benchmark yields weak assurance, as
  Compliance Cautions showed for standards generally.
* **Availability and coercion.** Nothing here forces an operator to attest, or to attest often.

## 7. Two design errors this argument exposed

Writing the argument caught two real gaps, both now fixed. They are worth reporting in the paper:
security arguments earn their keep by failing.

1. **Vacuous fleet proofs.** The fleet statement required each member to disclose a threshold *bit*
   but never constrained *which* threshold. A prover could have proved every device against
   `threshold:0` with no critical controls — satisfied by any configuration — and obtained an honest
   "all satisfied" fleet proof. The header and journal now carry the required per-device policy, and
   `fleet::run` rejects a member audited under any other. Theorem 3's last clause is exactly this check.
2. **An unpinned policy at the verifier.** The per-device verifier printed the policy but never
   compared it to the one demanded, so the same substitution worked one level down. `--expect-policy`
   now pins it, for both device and fleet receipts.

Both were found by asking "what exactly does an accepting verifier learn?" and noticing that the
answer did not mention the standard being applied.
