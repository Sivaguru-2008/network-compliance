# Change log: tier-1 upgrade pass

What changed in `zknetaudit.tex` and the artifact during the 2026-09-24 upgrade, why, and what it
cost. Ordered by significance. Nothing here is a wording change; grammar edits are not listed.

---

## 1. The central claim was re-stated, and split in two

**Before.** The paper said it proves that a configuration satisfies a rule pack, and mentioned the
semantic gap once, in the discussion.

**After.** §2.2 (new) defines C1 (auditor fidelity: $\mathcal{A}_{ours} = \mathcal{A}_{ref}$,
established here) against C2 (device semantic fidelity, **not** established, but measured on four
controls in §8.10 — see item 14), with a boxed list
of six things the system does not prove. The abstract, introduction and contributions all state the
split. The framing sentence is now *private, provenance-bound compliance attestation for heterogeneous
network configuration languages*.

**Why.** The old framing invited the strongest available rejection ("you prove nothing about the
device"). Conceding it precisely is stronger than conceding it late.

## 2. Parser fidelity became a contribution, and gained two more layers

**Before.** A subsection of Implementation: differential testing plus adversarial mutants.

**After.** Its own section (§6) with four named layers, the last two of which are new work:
**compliance-sensitive mutation testing** (§8.3) — 325 targeted weakenings and hardenings of specific
controls on production configurations, measuring verdict movement, collateral movement and false
PASS. Result: 325/325 detected, 0 false PASS, 0 collateral.

**Why.** An in-proof parser is the thing a reviewer will attack; "we ran a diff" is not an answer.

**Cost.** The experiment's first run was wrong twice (see §5 below), which is itself now in the paper.

## 3. Leakage analysis: a correlated prior, and a bound that needs no prior

**Added.** (a) A template prior family with per-control flip probability $\varepsilon$, modelling
fleets configured from templates — the standing objection to the independent prior. (b) A
prior-independent bound: the disclosure channel is deterministic, so min-entropy leakage $\le \log_2$
(number of outputs) for *any* prior; one bit for `threshold`. (c) A second implementation (exact
enumeration over all $3^{13}$ vectors) that reproduces the dynamic program's figures to three
decimals. New table, two new figures, `analysis/leakage_priors.py`.

**Why.** "Your prior is invented" was unanswerable before; now the headline claim is a theorem.

## 4. Rule-pack evolution (RQ7), an experiment the literature does not run

**Added.** §8.8 plus `analysis/rulepack_evolution.py` and `zk/scripts/bench_rulepack_evolution.sh`.
Measures hash change, verdict churn over 827 configurations, the four-way accept/refuse matrix, and
re-proving cost. Two findings: proof invalidation is total while semantic change is marginal (one
substantive verdict in ten thousand); and a revision needing a field the guest does not model is
**refused by the guest**, so the normalized field vocabulary is part of the trusted program.

## 5. Failures of our own method, now reported

- The IOS mutation harness synthesised a `line vty` block, confounding collateral (1.00 → 0.00 once
  fixed).
- The Junos harness appended `set`-format lines to brace-format files, which makes the parser
  reinterpret the whole document; collateral 4.60 → 0.00, and 27 spurious "false PASS" results
  disappeared. Junos mutations are now format-aware and structural.
- `NAME` inherited from the Windows environment broke the first rule-pack-evolution run silently.
- The fleet cost reading was corrected **twice** (see §6).

**Why.** Each of these would have been a wrong number in a published paper. The first two are also
substantive: the Junos one is a property of the language that any mutation study must respect.

## 6. Fleet scaling to eight devices, and a second self-correction

**Before.** 2/3/5 devices, with the conclusion "cost grows faster than linearly in member segments".

**After.** A second run at 2/4/8 devices and 3/7/15 member segments gives 33.1, 35.3 and 30.1 s per
segment — flat. The paper now reports a band (30–40 s per member segment), names run A's 11-segment
point as the outlier, and offers thermal throttling as the explanation. Table 9 shows both runs; no
growth model is claimed.

## 7. Security argument sharpened

- **Theorem 3** now requires $\mathrm{Keys}(\Pi) = S$ (equality, not $\subseteq$), with the proof
  showing why subset and superset are both excluded, plus a remark that a subset relation is exactly
  what a cherry-picking operator would satisfy.
- A second remark states that coverage is relative to the inventory *the verifier* enrolled, and that
  device discovery is out of scope.
- **Assumptions A1–A6** became a labelled list, each with what it buys and what breaks if it fails,
  and are tied explicitly to the C1/C2 split.

## 8. Leakage taxonomy L1/L2/L3

§5.4 replaces a paragraph of caveats with three named levels: L1 explicit output (measured), L2 proof
metadata — size, time, segments, memory (structural mitigations named, padding cost **not** measured),
L3 temporal and relational (one analytic point; the schedule-level measurement is named as the largest
unmeasured channel in the paper).

## 9. TEE comparison

New §3.3. Concedes the prover-cost comparison outright (measured in the second pass at six orders of magnitude), states where the
trust bases genuinely differ and the three settings that favour proofs, notes that everything except
the backend transfers to a TEE, and says plainly that **we did not build a TEE baseline** and will not
estimate one.

## 10. Evaluation restructured around RQ1–RQ10

Each question is labelled *measured*, *derived* or *theoretical*. Nothing is projected. Four new
questions (RQ3 mutation, RQ7 evolution, RQ9 device probes, RQ10 TPM attestation), and the fleet
question now carries the scaling run.

## 11. Threats to validity rewritten

Four categories (construct, internal, statistical, external) plus reproducibility. New admissions:
some measurements were taken under concurrent load; no significance tests are appropriate and none are
claimed; the IOS corpus has no `line vty` block, which silences three controls; $X$ (the exploitable
set) encodes our judgement.

## 12. Seven figures, all from measured data

Protocol diagram; cost vs size and cost vs cycles with the fitted slope; three-bar cycle decomposition
before and after each optimization; leakage by policy across seven priors with the one-bit bound; the
adversary's guessing probability; fleet scaling with the constant-size annotation; and the Kleene
evidence lattice with a worked NEEDS\_REVIEW example. No figure contains a number that was not
measured or exactly computed.

## 13. Language

"Hardware-backed" is gone (it was never true of our implementation): the paper says **device-bound
cryptographic provenance** and states that key custody is assumption A3. "First ever" claims are
scoped to "to our knowledge" with the sweep shipped as an artifact. "Zero leakage" never appears; the
threshold policy is described as leaking *at most one bit*.

## 14. A device in the loop (added 2026-09-24, second pass)

**New §8.10 and §8.11, plus `nos/` in the artifact.**

The paper's two open objections were "you have no evidence about devices" and "your device binding is
simulated". Both now have measurements.

*The device.* FRRouting 10.5.1 — the control plane of Cumulus Linux and SONiC — run as one daemon,
unprivileged, from a package extracted into a home directory. No hypervisor, no licensed image, no
root, and therefore reproducible by a reviewer. Its CLI is IOS-like but **is not IOS**, which the
paper states three times because it bounds the result.

*§8.10, fourteen probes over eight controls:* idle timeout (both directions, measured at the socket: the
device closed an idle session after 4.5 s with `exec-timeout 0 5` and never with `0 0`), management
ACL (admitted from a permitted source, refused from one outside the ACL, admitted with the ACL
removed), credential storage (plaintext absent with `service password-encryption`, present without),
and the service surface (the only socket the device holds is the management VTY). Result: **7 agree, 5 conservative, 0 false
assurance**, plus one finding nobody designed for: the device logs to a destination configured through
its own CLI while its `show running-config` reports no log destination at all — assumption A5
(completeness of the export) failing on a real device. Four of the five disagreements are dialect
mismatches, and naming them measures a piece of the C1→C2 gap instead of asserting it. The in-proof auditor was also run over the
five device captures: 65 verdicts, 80 fields, 100% agreement.

*§8.11, attestation end to end with a TPM:* swtpm/libtpms holds a P-256 key created inside the TPM
with `fixedtpm|fixedparent|sensitivedataorigin` (no export path). The on-box agent captures
`show running-config` from the device's own CLI, hashes it, and signs with `tpm2_sign` — a signature
produced entirely outside our Rust code, converted from DER to `r‖s` by the agent. Proof: 1 segment,
524,288 cycles, **77.7 s to prove, 23.0 ms to verify**. The verifier accepted the honest receipt and
refused a substituted device key, a nonce it had not issued, a one-second freshness window and a
weakened policy.

*Claims that changed as a result.* §2.2 now says C2 is measured on eight controls rather than merely
scoped out; the discussion's "simulated device binding" paragraph became "how far the device binding
is real"; the fidelity methodology grew a fourth layer; and the readiness score moved 6.5 → 7.0 with
the reasons for both the rise and the ceiling written down.

*What was not claimed.* swtpm is an emulator: it demonstrates key custody and the signing path, not
physical tamper resistance. Four controls on one open-source dialect is a spot check. Neither
sentence was softened anywhere in the paper.

## 15. Third pass (2026-09-24, later): breadth, a measured TEE floor, and a venue version

**Device probes extended from 4 controls to 8.** Added banner (both directions), cleartext management
transport, and a log destination. 14 probes now: **7 agree, 5 conservative, 0 false assurance**. The
new rows produced the pass's best finding: with `log file` configured through the device's own CLI,
the device writes to it while `show running-config` reports **no log destination at all**. That is
assumption A5 (completeness of the export) failing on a real NOS, found by probing rather than
reasoning, and invisible to every other experiment in the paper.

**RQ11, the native-execution floor (new).** §3.3 previously asserted "five orders of magnitude" for
the TEE comparison. `zkaudit native` now runs the *same* `statement::run` the guest proves, 100
repeats: 262–431 µs against 176–1,792 s, a ratio of 6×10^5 to 2×10^6. **The estimate was wrong in our
favour; it is six orders, and the paper says we had written five before measuring.** The measurement
also showed the cost shape inverting — natively the ECDSA check dominates (87% of the smallest
configuration), while in the guest parsing does, because a zkVM accelerates hashing and signatures
with precompiles and gives string handling no such help.

**RQ12, a second rule pack (new).** A 14-control STIG-style profile, stricter where a DoD profile is
stricter, reading only fields the guest already models. Result: **827 configs, 11,578 verdicts, 100%
agreement with the same published guest** — only H(R) changed. And adding a fourteenth control is
0.7% *cheaper* in cycles, because parsing dominates, not rule count. The oracle exporter gained a
`--pack` option so any published pack can be evaluated; a de-duplication bug it exposed (a file
counted twice when `--corpus` and `--real` overlapped) was fixed and the fidelity totals re-checked.

**Repeats for the cost table.** Every Cisco configuration proved three times: CV 5–11%, cycle counts
and seal sizes identical within each configuration. Three of four means exceed the original cold run,
consistent with thermal behaviour late in a long proving session — one more reason every optimization
claim rests on cycles.

**A venue version.** `zknetaudit-submission.tex`: two columns, 10pt, body ending on page 13 with
references and an appendix (full proofs, the prior family, the repeats table) after it — 7,900 words
against the technical report's 13,570, a 42% cut with no result dropped. Bibliography notes are
stripped for the submission (`strip_bib_notes.py`) and kept in the technical report. Tables that come
straight from result files are now *generated* by `analysis/make_tables.py` rather than transcribed,
so they cannot drift from the data.

## 16. Fourth pass: the L3 channel, measured

The paper had called a schedule of attestations "the largest unmeasured channel in this paper" in
three places. §8.12 (new) measures it, and the result has a shape worth having:

* **A device that does not change leaks 0.966 bits after twelve attestations — exactly what it leaked
  after one.** Every later bit is determined by the first. Leakage tracks the device's own churn rate,
  not the attestation count: 2.6 bits at ρ=0.01, 6.8 of the available 12 at ρ=0.10.
* **The history says little about the present.** The one-guess probability of naming the device's
  *current* exploitable-failure set never moves by more than 0.15 bits.
* **Under the deployed policy it is nearly nothing** (0.006 bits over twelve attestations) — but only
  because no configuration in our corpus passes `threshold:80:high`, so the figure uses a threshold at
  the population median instead. Reporting only the flattering number would have been misleading, and
  the method note in `RESEARCH_DESIGN.md` records that the first run did exactly that.

The L2 padding cost is now the only channel in the taxonomy that is named rather than priced.

*Also in this pass:* Docker Engine was installed in WSL and the Arista cEOS harness (`nos/ceos.sh`,
`nos/probe_ceos.sh`) written, but the vendor-device experiment is blocked on an image that needs an
Arista account. No public alternative is worth running: VyOS publishes no container image, and Nokia
SR Linux shares no syntax with our packs, so an IOS pack would read zero of thirteen controls — true
but a strawman. The harness ships ready.

---

## What did **not** change, deliberately

- No new experiments were invented to fill gaps. Where an experiment is missing (TEE baseline, GPU
  proving, device-in-the-loop, padding cost, L3 schedule leakage, STIG pack), the paper says so.
- The 100% differential-agreement figure is unchanged: 5,223 configurations, 64,220 verdicts.
- No citation was added to support a claim it does not make; the citation audit (`citation-audit.md`)
  lists what is verified and what should be pruned.
