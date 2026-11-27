# Gap analysis

What the literature already covers, what nobody covers, and what our paper is still missing to be
credible at CCS / USENIX Security / NDSS / S&P. Written 2026-09-23 after a structured sweep of nine
areas (see `novelty-sweep.md` for method and `references.bib` for the verified corpus).

---

## Part I — The literature, and where the hole is

### A. Network configuration analysis and verification (~25 papers)

Two decades of work reads configurations and reasons about them: Batfish generalised
configuration analysis; Minesweeper gave a graph-based encoding for control-plane verification;
Plankton and Tiramisu attacked scale; NetDice added probabilistic failure models; SelfStarter and
MAVERICK infer intent statistically to find outliers; Config2Spec mines specifications; Campion
localises differences between routers that should agree; NetKAT and KATch gave the field a
semantics and a fast verifier; a parallel line synthesises configurations rather than checking them.

**Uniform assumption:** the analyst holds the configurations in plaintext. Every system above is
designed for an operator analysing their own network, or a vendor analysing a customer's with an
NDA. None treats the configuration as a secret to be withheld from the party demanding assurance.
That is the hole.

### B. Misconfiguration as an empirical phenomenon (~9 papers)

Mahajan et al. measured BGP misconfiguration in the wild; Yin et al. and Xu et al. showed that
configuration errors dominate outages and that blaming operators is misdiagnosis; recent work
repeats the finding for Kubernetes manifests. This literature justifies *why* anyone audits
configurations at all, and we cite it for motivation rather than comparison.

### C. Compliance and scanners (~8 papers)

Compliance Cautions found security defects inside the standards themselves. Recent work compares
Kubernetes scanners for coverage, and probes cloud findings for exploitability. Scapolite treats
hardening guides as machine-readable artefacts.

**Gap:** all of it studies the *standard* or the *scanner*. None studies the *report* as a
sensitive artefact. Our leakage analysis is, as far as the sweep found, the first quantification of
what a compliance result discloses.

### D. Attestation and trusted computing (~10 papers)

RFC 9334 (RATS architecture) and RFC 9683 (TPM-based network device attestation) establish how a
device proves what software it runs. The closest conceptual ancestor to our work is property-based
attestation: prove a platform satisfies a *property* without revealing its configuration. Semantic
attestation generalised from binaries to behaviour; VRASED and the embedded line pushed attestation
down to microcontrollers.

**Gap:** property-based attestation maps *binary measurements* to properties through a certifier.
Nobody parses vendor configuration text and evaluates a published, hash-identified rule pack over
it. This is the neighbour a reviewer will name, so the paper must cite it and draw the line.

### E. Zero-knowledge proof systems (~10 papers)

Groth16, the Ben-Sasson line to vnTinyRAM, Nova's folding for recursion, and the modern zkVMs are
the machinery we use. We contribute nothing here and should say so plainly; our claim is a
statement and a system, not a proof system.

### F. Zero-knowledge applied to systems (~12 papers)

ZK middleboxes (traffic), DECO (TLS provenance), zkML/ezDPS (inference), the SBOM line
(VeriSBOM, zkSBOM, TrustBOM), ZKMLOps (ML pipelines), zkSTAR (ICS time series), SPIDeR/IVeri/Seagull
(interdomain routing, mostly MPC).

**Gap, stated precisely:** every one of these proves a property of *structured* data or of a
*computation*. None parses an unstructured, vendor-specific configuration language inside the proof.
That distinction is not cosmetic: it is what forces the fidelity argument, the parser's
absence semantics, and the three-valued evidence model.

### G. Quantitative information flow (~6 papers)

Smith's min-entropy leakage, the g-leakage generalisation, and the QIF-to-differential-privacy
bridge give us the measures. We apply them; we do not extend them. Our one wrinkle is the
attack-weighted target: we measure leakage about the *exploitable* failure set rather than about the
verdict vector as a whole, which is what an adversary reading a report actually wants.

### H. Three-valued logic and closed-world reasoning (~4 papers)

Kleene's strong connectives, Belnap's four-valued logic, Reiter's closed-world assumption, and
three-valued model checking (Bruns & Godefroid) are the foundations for "missing evidence is not a
pass". Nessus's pass/fail/warning shows practitioners reached the same conclusion informally.

**Gap:** nobody has connected absence semantics to *privacy-preserving* auditing, where the third
value stops being a UX nicety and becomes load-bearing: the verifier cannot inspect the evidence, so
the statement itself must refuse to round up.

### I. Differential and metamorphic testing (~6 papers)

Metamorphic testing surveys, compiler-testing classics, and Metha (which tests whether network
verifiers model real routers). Our differential harness is standard practice; Metha is the right
citation for the direction we do *not* take (device-in-the-loop), and it defines our T6 boundary.

### Summary of the hole

> Configuration analysis assumes plaintext access. ZK compliance systems assume structured input.
> Attestation proves what software runs, or properties of a binary measurement. Nobody proves, in
> zero knowledge, that a device's *configuration text* satisfies a *published rule pack*, bound to
> the configuration the device is actually running.

---

## Part II — What our paper is missing

Ordered by how likely each is to cost us the paper.

### Critical (fix before submission)

1. **Single-run measurements.** Every timing in the draft is n = 1. Tier-1 evaluation reports
   repeats with dispersion. *In progress:* five repeats of one configuration; the remaining tables
   need at least three runs each, or an explicit statement that cycle counts are deterministic
   (they are) and only wall-clock varies.
2. **No baseline comparison.** We assert that the alternatives are "hand over the configuration" or
   "self-attest", but measure neither, and we never compare against the obvious competitor: a TEE
   doing the same audit. A reviewer will ask for a table: plaintext audit, TEE-based audit, MPC,
   and ours, compared on trust assumptions, prover cost, verifier cost, and what leaks.
3. **Security argument is prose, not a proof in a model.** We have theorems with hand proofs.
   For a crypto-adjacent venue this is acceptable only if the statement is defined precisely; a
   stronger paper defines the ideal functionality and argues UC-style, or at minimum gives a
   game-based definition of "no false assurance" and of the disclosure guarantee.
4. **Leakage priors are thin.** 37 complete configurations, 12 distinct verdict vectors. The
   independent prior is a modelling choice we justify but cannot validate. Options: acquire more
   real configurations; or run the analysis over a parametric family and report how conclusions move.
5. **Device binding is simulated.** Software P-256 keys, no TPM, no on-box agent on a real or
   emulated device. "You did not attest anything real" is a one-line rejection.

### Important (expected by strong reviewers)

6. **No sequential/differencing leakage analysis.** We identify the channel (repeated attestations)
   and then do not measure it, although the machinery is in place.
7. **Configuration-size side channel unmeasured.** We note that composite proof size and proving
   time leak size, and propose padding, but never measure the padding cost.
8. **One benchmark family.** Only CIS-derived packs, 13 controls per vendor. A STIG pack, or a
   larger CIS profile, would show the approach is not tuned to one rule set.
9. **Fleet evaluation stops at five devices**, and the cost growth is uncharacterised. Tree
   aggregation is the obvious next experiment.
10. **No GPU or server proving numbers.** All claims rest on one laptop. A single cloud-GPU run
    would let us state the operational cost honestly.
11. **Parser fidelity is against a reference implementation, not against devices.** This is the T6
    boundary. At minimum, an emulated-device spot check on a handful of controls would move it from
    "assumed" to "sampled".
12. **No operator-facing evaluation.** Compliance is a socio-technical process. Even a small
    structured interview study ("would you accept a threshold bit instead of a report?") would
    strengthen the framing, and top venues in this space increasingly expect it.

### Worth having

13. Artifact evaluation packaging and a reproducibility statement.
14. Ethics statement. (Superseded 2026-09-25: the auditor is our own, not a third party, so there is no external disclosure to make. See publication-readiness.md.)
15. Formal treatment of the absence/closed-world assumption, connecting to Reiter and to
    three-valued model checking rather than asserting it.
16. A figure. The paper currently has none; a system diagram and a cost curve would do real work.
17. Cost model validation: predict prove time from configuration size on held-out configurations.

---

## Part III — What we add that the sweep says is genuinely new

1. Zero-knowledge compliance over **unstructured vendor configuration text**, with the parser inside
   the trusted statement, and a differential-fidelity methodology to make that defensible.
2. **Sound three-valued verdicts in zero knowledge**: a proof that missing evidence cannot be
   laundered into compliance. New in the privacy-preserving setting; the logic itself is classical.
3. **Quantified disclosure**: the compliance result as a measured attack surface, with policies that
   trade assurance against leakage.
4. **Inventory coverage**: fleet-level proofs where omission is impossible rather than discouraged.
5. Two **negative results** about zkVM cost models (ASCII fast path, interning) that contradict
   native-programming intuition.
