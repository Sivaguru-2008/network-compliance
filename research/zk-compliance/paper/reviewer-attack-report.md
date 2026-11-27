# Reviewer attack report

Twelve objections a hostile but competent reviewer at CCS, USENIX Security, NDSS or S&P will raise,
the strongest form of each, and where the paper answers it. Written 2026-09-24, revised 2026-09-25
after a pre-submission check found that the paper described its own reference auditor as a
third-party open-source tool (objection 2, now rewritten). Where the honest answer is "we do not answer that", it says so — those are the ones that decide
whether the paper is accepted, and pretending otherwise wastes the rehearsal.

---

## 1. "This is a zkVM wrapper around an existing scanner. Where is the research?"

**Strongest form.** RISC Zero compiles Rust. You ported a compliance scanner to it. The proof system
is off the shelf, the rule pack is CIS, the parsers are a reimplementation of an existing tool. A
systems-engineering exercise, not a contribution.

**Answer.** The paper's claim is not "we used a zkVM". It is that a configuration is *unstructured
vendor text*, which forces the parser into the trusted statement, and that this single fact generates
three problems no prior zero-knowledge compliance system has: (a) why anyone should believe an
in-proof parser — answered with a three-layer methodology, §6, including a mutation experiment that
found flaws in itself; (b) what a verdict means when the configuration is silent — answered with a
soundness theorem over Kleene semantics, Thm 1, which matters here precisely because the verifier
cannot inspect the evidence; (c) what the compliance answer itself discloses — answered with measured
leakage and a prior-independent bound, §9.4. The design-space table (Tab. 1) and the TEE comparison
(§3.3) exist so a reviewer can see what is and is not ours: the proof system is not.

**Residual risk.** A reviewer who considers (a)–(c) engineering will not be moved. This is the
single most likely rejection reason and the introduction must fight for it in the first page.

---

## 2. "Your reference oracle is your own code."

**Strongest form.** You report 100% agreement on 68,445 verdicts against what the paper called a
"mature open-source auditor". It is your own Python auditor, from the same repository, written by the
same author. Two implementations by one author share a mental model: they agree because they misread
the same things the same way. And you admit the oracle has a false pass. So the headline fidelity
number measures a port, not correctness — and an earlier draft of this paper implied otherwise.

**Answer.** Conceded, and the paper now says it in the place a reader meets it first (§6, layer 1): the
differential test is a *port-fidelity* check — two implementations, two languages, one specification,
written by the same authors. It catches porting errors, and we exhibit one that only adversarial
inputs found (a Unicode case-folding divergence between Python's regex engine and Rust). It cannot
catch a specification error, and the paper's own false-pass example is exactly that: all 68,445
verdicts agree on the wrong answer. The correctness argument is therefore explicitly *not* rested
there. Layer 3 (compliance-sensitive mutation, 325 targeted weakenings and hardenings, 0 false PASS)
tests against a control's intent rather than against another implementation. Layer 4 (14 device probes
over 8 controls, 0 false assurance) tests against a device. Neither depends on who wrote the oracle.

**Residual risk.** Real and unresolved. A genuinely independent oracle — a second vendor's scanner or
a commercial tool — would be much stronger evidence and we do not have one. A reviewer is entitled to
discount the 68,445 figure heavily; what should survive that discount is the mutation and device
evidence, which is why the paper leads the fidelity section with the limit rather than the number.

## 3. "You prove nothing about the device, so the system is vacuous."

**Strongest form.** A signed configuration text that parses to PASS says nothing about whether the
router drops telnet. You have built an elaborate proof about a string.

**Answer.** §2.2 states this as C1 vs C2 and the boxed "what the system does not prove". The honest
framing: today a verifier receives an emailed configuration, runs a scanner, and makes exactly the same
C2 leap — with none of the provenance, none of the pinning, and with the configuration disclosed. We
remove the disclosure and pin the program, the rule pack and the freshness; we do not close C2, and no
deployed compliance tool does. §8.10 now measures a corner of it: fourteen behavioural probes against a
running network OS give seven agreements, five disagreements that all *under-report* compliance, and
zero false assurances — and one probe found a real NOS acting on a log destination its own export
omits, which is assumption A5 failing in practice. That is the failure direction Theorem 1 predicts, observed on a device.

**Residual risk.** Moderate, down from high. The probes are eight controls on FRRouting, not thirteen
controls on Cisco IOS, and a reviewer may say so — but "you have no evidence at all about devices" is
no longer available.

---

## 4. "A TEE does this six orders of magnitude cheaper."

**Strongest form.** The enclave runs the same auditor in milliseconds. Your prover takes minutes. Any
operator will pick the enclave; your system is a worse product with a nicer trust story.

**Answer.** §3.3 concedes the cost comparison outright and in the operator's favour, and §8.13 now
*measures* the floor instead of asserting it: the same statement runs natively in 262–431 µs against
176–1,792 s proved, a ratio of 6×10^5 to 2×10^6. (We had written "five orders of magnitude" before
measuring; it is six. The paper says so.) An operator whose threat model admits a TEE should use
one. The paper claims only that the trust bases are not nested,
and names the three deployment settings where the difference matters (cross-jurisdiction verification,
long-lived archived evidence, and re-verification without a live attestation service). It also states
plainly that everything except the proof backend transfers to a TEE implementation, which makes the
contributions backend-independent.

**Residual risk.** Low as a rejection reason, moderate as a "so what" reason. The floor is measured;
the enclave's own overhead is not, because this machine has neither SGX nor SEV-SNP. §3.3 says exactly
that and labels a head-to-head as the next experiment rather than estimating it.

---

## 5. "37 configurations and an invented prior. The leakage analysis is unfalsifiable."

**Strongest form.** You infer an attacker's advantage from a dozen distinct verdict vectors and a
smoothed marginal. Change the prior and your numbers change; you cannot validate the prior; therefore
the headline claim is a modelling artifact.

**Answer.** This is the objection §9.4 was rewritten to survive. Four priors are reported, including a
correlated template family that models the templated-fleet criticism directly, and the policy ordering
is stable across all of them. The claim the paper leads with is now the *prior-independent* one: the
disclosure channel is deterministic, so the threshold policy's min-entropy leakage is at most
$\log_2 2 = 1$ bit under any prior whatsoever. That is a theorem, not a measurement. Two independent
implementations (aggregate-state DP and exact enumeration over all $3^{13}$ vectors) agree to three
decimals, which is stated so a reader can check the arithmetic is not the weak link.

**Residual risk.** Low for the bound, moderate for the "33% → 100%" headline, which does depend on the
prior. The paper labels it as prior-dependent in the table caption and in the text.

---

## 6. "Minutes per device does not scale to a real fleet."

**Strongest form.** A carrier has 50,000 devices. At 176–1,792 s each, that is weeks of CPU per audit
cycle.

**Answer.** Per-device proving is embarrassingly parallel and one-off per period; the paper reports the
cost model (≈171 s per million cycles) so a reader can price it on their own hardware, and the fleet
experiment shows verifier cost flat at ~12 ms and proof size constant to the byte for 2 through 8
devices. The paper does not claim carrier scale: §9.9 lists GPU proving as untested and the largest
fleet measured is eight devices. It also declines to state a per-device constant, because cost tracks
member segment count and devices differ in size.

**Residual risk.** Moderate. Honest scoping helps; a reviewer wanting a 1,000-device demonstration will
not get it from this artifact.

---

## 7. "Device binding is simulated. The provenance claim is aspirational."

**Strongest form.** Software P-256 keys on a laptop are not a TPM on a router. A6 and A3 are doing all
the work and neither is demonstrated.

**Answer.** No longer simulated in the way that mattered. §8.11 runs the agent *on* an emulated
network OS, signing the device's own export with a P-256 key created inside a TPM 2.0
(`fixedtpm|fixedparent|sensitivedataorigin`, no export path), through `tpm2_sign` rather than our own
code; the verifier accepts against the enrolled key and refuses a substituted key, a replayed nonce, a
stale export and a weakened policy. What is still emulated is the *hardware*: swtpm demonstrates the
custody model, not physical tamper resistance.

**Residual risk.** Low. "Use a real TPM chip" is a fair ask and a day's work for someone with the
hardware; it changes no argument in the paper.

---

## 8. "Two vendors, thirteen controls, one framework. A toy."

**Strongest form.** Real compliance means hundreds of controls across firewalls, switches, load
balancers, cloud constructs and controller fabrics, in a dozen dialects.

**Answer.** The paper's claim about generality is narrow and defended: two configuration languages
with nothing structurally in common (indentation-scoped flat CLI; a hierarchy with two textual formats
and inactive statements) reduce to the *same sixteen normalized fields* that one engine evaluates and
one statement proves — and, since the third pass, *two different rule frameworks* run against the same
published guest (§8.14: a 14-control STIG-style pack, 827 configurations, 100% agreement, and 0.7%
*cheaper* than the 13-control CIS pack because parsing dominates). That is evidence the model is not
Cisco-shaped and not CIS-shaped; it is still not evidence of vendor coverage, and §9.10 says so. A
control needing a *new* field requires a new guest, which §8.8 reports as a finding rather than
hiding.

**Residual risk.** Moderate. Adding a firewall vendor is the cheapest available improvement.

---

## 9. "Every benchmark revision invalidates every proof. Unusable."

**Strongest form.** CIS revises yearly. Your design forces a full re-prove of every device for a
one-control change, and there is no way for a verifier to tell a cosmetic revision from a substantive
one.

**Answer.** Measured, not hand-waved: §9.7 reports that a three-edit revision moves 812 of 10,543
verdicts across 811 configurations — of which 811 are one added control and exactly one is a tightened
threshold flipping a PASS to FAIL — while invalidating 100% of outstanding proofs. The paper calls the
asymmetry the finding, and §11 proposes the construction that would fix it (per-control proofs
aggregated the way devices already are, with the verifier pinning a set of control hashes). We did not
build it.

**Residual risk.** Low as a rejection reason; the measurement turns a weakness into a result.

---

## 10. "Three-valued logic is Kleene 1952. Absence semantics is Reiter 1978."

**Strongest form.** Your evidence model is seventy years old and your closed-world assumption is fifty.

**Answer.** The paper says exactly this and claims no logical novelty (§4.3, §12). The claim is that
the third value becomes *load-bearing* under zero knowledge: in a conventional scanner an operator can
open the file and see that a control was never really checked, and here the verifier cannot, so the
statement itself must refuse to round up. Theorem 1 is the formal content — PASS implies the control
holds in every device state consistent with the observations — and it is stated relative to the
parser's observations, which is why §6 exists.

**Residual risk.** Low, provided the paper never implies the logic is new.

---

## 11. "Who publishes the program? The verifier trusts an image id it cannot audit."

**Strongest form.** Soundness is relative to a program identity. Whoever controls the published image
controls what "compliant" means, and a 2,700-line Rust program in a zkVM is not auditable by a
regulator.

**Answer.** Partly answered, partly open. Pinning $H(R)$ and the image id makes the *choice* public and
non-repudiable, and the rule pack is separately published and hashed so the security policy is
auditable even if the program is not. The three fidelity layers exist to make the program's behaviour
checkable by anyone who can run the reference auditor. But the paper should not claim that a regulator
can read the guest: it cannot, and the reproducible-build question (does this image id correspond to
this source?) is real and is standard practice in the zkVM ecosystem rather than something we solve.

**Residual risk.** Moderate. Worth one explicit paragraph; currently implicit.

---

## 12. "Coverage is relative to an inventory you did not build."

**Strongest form.** Theorem 3 forces the proven key set to equal the *enrolled* key set. An operator who
never enrolls its worst device satisfies your theorem and hides the problem anyway.

**Answer.** Correct, and the paper should state it more sharply than it does. Enrollment is the
verifier's act, not the prover's: the inventory root is published *by the verifier* over keys it
enrolled, so under-enrollment is a failure of the verifier's asset management, not a hole in the proof.
Device discovery — knowing what you own — is a different and unsolved problem, and the theorem is
deliberately relative to the inventory. The contribution is that *given* an inventory, omission
becomes impossible rather than merely detectable.

**Residual risk.** Low, but only if stated. An unstated version of this reads as an overclaim.

---

## Summary: which objections actually decide the paper

| # | Objection | Severity | Addressed? |
|---|---|---|---|
| 1 | "zkVM wrapper, not research" | **Decisive** | Reframed; still the main fight |
| 2 | Oracle has bugs | High | Conceded, bounded by C1/C2 |
| 3 | Nothing about the device | Medium | Conceded, plus 9 device probes (§8.10) |
| 5 | Prior-dependent leakage | Medium | Fixed by the prior-independent bound |
| 7 | Simulated device binding | Low | Agent on an emulated NOS, key inside a TPM (§8.11) |
| 4 | TEE is cheaper | Medium ("so what") | Conceded; no baseline built |
| 8 | Scope: 2 vendors | Medium | Scoped honestly |
| 6 | Fleet scale | Medium | Scoped honestly |
| 11 | Who publishes the program | Medium | Partly; needs a paragraph |
| 9 | Revision invalidates proofs | Low | Turned into a result |
| 12 | Inventory is not ours | Low | Needs one sharper sentence |
| 10 | Logic is old | Low | Claimed correctly |
