# Contribution statement

Four contributions, each with the evidence that backs it and the boundary where it stops. A claim
without a boundary is a claim a reviewer gets to set the boundary for.

---

## C-I. A statement for private, provenance-bound configuration compliance

**Claim.** We define what is proven when a compliance check runs inside a zero-knowledge virtual
machine over raw vendor configuration text: a device-signed configuration, a hash-pinned rule pack
that also names the parser, a nonce and freshness window supplied by the verifier, and a disclosure
policy that fixes what the journal reveals. We give a security argument in an explicit assumption
model (A1–A6) with four results: monotonicity of the evidence lattice (Lemma 1), no false assurance
(Theorem 1), provenance and freshness (Theorem 2), fleet coverage with
$\mathrm{Keys}(\Pi) = S$ (Theorem 3), and confidentiality (Theorem 4).

**Evidence.** §4–§5; implementation in ~2,700 lines of Rust on RISC Zero 3.0.6; every threat
T1–T5 exercised end-to-end (§8.7, 9 cases, all as modelled).

**Boundary.** Establishes C1 (auditor fidelity), not C2 (device semantic fidelity). The proofs are
hand proofs in a stated model, not machine-checked, and not UC-style.

**How we know it is not vacuous.** Writing the argument exposed a real vulnerability in our own fleet
design: member proofs were required to disclose a threshold *bit* without constraining *which*
threshold, so every device could have been audited against a bar no configuration can fail. Fixed,
tested, and reported in §5.5.

## C-II. A fidelity methodology for parsers that live inside proofs

**Claim.** When the parser is part of the trusted statement, "we tested it" is not an answer. We give
a four-layer method — port-fidelity testing against the implementation being ported, adversarial
metamorphic corpora, **compliance-sensitive mutation testing**, and **a device in the loop** — and
argue it is the standard such a system should be held to. It generalizes to any zero-knowledge system
whose statement contains a parser.

**Evidence.** 5,548 configurations, 68,445 verdicts, 84,240 field observations, exact agreement
including line numbers and identical parse-failure behaviour (§8.2); 325 targeted weakenings and
hardenings with 325 detected, 0 false PASS, 0 collateral (§8.3); fourteen behavioural probes against a
running network OS with 0 false assurance (§8.10); one real divergence found only by
adversarial inputs (Python's regex engine treats U+0130/U+0131 as case-insensitive matches for ASCII
`i`; Rust's lowercasing does not).

**Boundary.** The reference auditor is *our own prior implementation*, not a third party, so layer 1
is a port-fidelity check and shares the authors' blind spots: a defect common to both implementations
is invisible to it, and we exhibit one. Layers 3 and 4 are the evidence that does not depend on who
wrote the oracle. Layer 4 is the escape from that, and
we run it at spot-check scale only: fourteen probes, eight of thirteen controls, one open-source
dialect. It found seven agreements, five conservative disagreements, no false assurance, and one case
of a device acting on a setting its own export omits — evidence about the direction of error, not
about Cisco IOS.

## C-III. Disclosure as a measured, bounded quantity

**Claim.** The compliance *result* is a sensitive artifact, and a disclosure policy is a design
parameter whose cost can be measured rather than asserted. We quantify what each policy reveals with
Shannon, min-entropy and an attack-weighted measure over the exploitable-failure set, under four
priors including a correlated template family, and prove a prior-independent bound: the disclosure
channel is deterministic, so a threshold policy leaks at most one bit under any prior.

**Evidence.** §8.5, Tables 7–8, Figures 4–5; two independent implementations agreeing to three
decimals; and §8.12, which measures a *schedule* rather than a single proof and finds that leakage
tracks the device's rate of change, not the number of attestations — a device that does not change
leaks no more after twelve attestations than after one. `analysis/leakage.py`,
`analysis/leakage_priors.py`, `analysis/leakage_sequence.py`.

**Boundary.** The empirical prior rests on 37 complete configurations with 12 distinct verdict
vectors; the exploitable set encodes our judgement; and L2 (proof metadata) is characterized but its
mitigation cost is unmeasured — now the only channel in the taxonomy that is named rather than priced,
since L3 (a schedule of attestations) is measured in §8.12. The churn rate ρ in that model is a
parameter, not a measurement: nobody publishes how often production configurations actually change.

## C-IV. An implementation and an evaluation that reports its failures

**Claim.** Two vendors with structurally unrelated configuration languages reduce to the same sixteen
normalized fields that one engine evaluates and one statement proves; two different rule frameworks
run against the *same published guest*; the system runs on a laptop; and the evaluation reports what
did not work.

**Evidence.** Measured cost (§8.3: 176–1,792 s to prove, 26–192 ms to verify, ≈171 s per million guest
cycles); fleet proofs constant in size to the byte from 2 to 8 devices with ~12 ms verification (§8.6);
rule-pack evolution measured rather than assumed (§8.8); and the whole chain run end to end against a
network OS with the signing key inside a TPM — 77.7 s to prove the device's own export, 23.0 ms to
verify, and correct refusal of a substituted key, a replayed nonce, a stale export and a weakened
policy (§8.11); a measured native-execution floor rather than an asserted one (§8.13: 262-431 us
against 176-1,792 s, which corrected our own estimate from five orders of magnitude to six); and a
second, stricter 14-control pack over 827 configurations at 100% agreement with the same guest
(§8.14). Negative results: two optimizations that made
the prover *slower* and were reverted; a false-pass defect found in our own reference auditor;
a vulnerability in our own fleet design; two flaws in our own mutation harness; and two
successive corrections to our own reading of fleet cost growth.

**Boundary.** One laptop, CPU-only; two vendors; 13-14 controls per pack; two framework families;
26 production configurations from two research-and-education backbones; a *software* TPM rather than a
hardware one, and an open-source NOS rather than a vendor image; eight devices in the largest fleet.

---

## What we would give up if forced to keep only one

C-II. The statement (C-I) is the natural thing to build once the problem is posed; the leakage work
(C-III) is a careful application of existing measures; the implementation (C-IV) is craft. The
argument that an in-proof parser can be made auditable — and the demonstration that doing it properly
catches errors in the *evaluation method itself* — is the part that transfers to systems we did not
build.
