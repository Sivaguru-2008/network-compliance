# Publication readiness

An assessment, not a pep talk. The score is what I would give this paper as a reviewer who wanted it
to be good and had no stake in it.

**History.** 6.5 (2026-09-23) → 7.0 (device-in-the-loop and TPM) → 7.5 (eight controls probed, a
measured native floor, a second rule pack, repeats, a venue-length version) → 7.75 (the L3 schedule
channel) → **7.0** (2026-09-25: a pre-submission check found the paper describing its own reference
auditor as a third-party open-source tool. Corrected — and the correction costs three quarters of a
point, because the headline fidelity evidence is weaker than the paper presented it). The request that
prompted these passes was to reach 8.5. It does not reach 8.5, and the reasons are written out below
rather than absorbed into the number.

---

## Score: 7.0 / 10

**Reading of that number.** A strong systems-security paper with a real idea, an unusually
self-critical evaluation, and empirical limits that are now *named and bounded* rather than open. At a
top-tier venue (CCS, USENIX Security, NDSS, S&P) it is a credible submission that a good committee
could accept and a hostile one could still reject on empirical scope — better than borderline, short
of safe. At a strong second tier (ACSAC, EuroS&P, PETS, CNS) it is a clear accept, and PETS in
particular fits the disclosure-measurement framing.

---

## Score by dimension (change from the 7.75 assessment in brackets)

| Dimension | Score | Why |
|---|---|---|
| Novelty of the problem framing | **8.0** (=) | The gap is real and the sweep supports it |
| Technical depth of the statement and security argument | **6.5** (=) | Four theorems in an explicit model, one of which caught a real vulnerability; still hand proofs, not machine-checked |
| Evaluation rigour | **7.5** (−1.25) | Four fidelity layers, repeats, leakage computed twice and over schedules, rule-pack evolution, native floor, a second pack, thirteen labelled RQs — but layer 1, the largest number in the paper, is a port-fidelity check against the authors' own auditor, so it carries far less weight than 68,445 verdicts suggests |
| Honesty and self-criticism | **8.5** (−0.5) | C1/C2 split up front, a "does not prove" box, six self-inflicted errors reported, an estimate corrected against us (five orders → six) — but the oracle misdescription reached a complete draft before a check caught it, which is exactly the failure this dimension is supposed to prevent |
| Scope of implementation | **7.5** (+1.0) | Two vendors, two rule frameworks on one guest, a device harness, an on-box TPM agent, a native bench, generated tables |
| Empirical foundation | **6.75** (+0.25) | 14 device probes, a TPM chain, an 827-config second-pack oracle, 400k sampled attestation schedules — but still 26 production configurations, one laptop, no vendor image, and a churn rate that is a model parameter rather than a measurement |
| Positioning against alternatives | **7.5** (+1.0) | The TEE floor is measured, not argued, and the measurement corrected our own claim. No enclave baseline |
| Writing and structure | **8.5** (+0.5) | Body ends on page 13 in venue format, references and appendix after; 7,900 words against 13,570, no result dropped |
| Reproducibility | **9.0** (+0.5) | Every number from a shipped script; result-derived tables generated, not transcribed; the device harness needs no root, no hypervisor, no licensed image |
| Citation quality | **7.5** (=) | 112 entries, each audited with what was and was not checked; venue version cites without the audit notes |

---

## The correction that cost 0.75

A pre-submission check of the paper's factual claims found three that were not true, all introduced
while drafting:

1. **The reference auditor was described as "a mature open-source auditor" and "a third-party
   open-source auditor".** It is the authors' own Python auditor, same repository, same author, no
   upstream. Every instance is now corrected, layer 1 is described as a port-fidelity check with its
   limit stated before its number, and the correctness argument is explicitly rested on layers 3 and 4.
2. **"We have disclosed it to the project" / "reported to its maintainers."** There is no third party
   and no disclosure was made. The ethics paragraph now says the defect is in our own offline tool and
   there is no external disclosure to make. The defect is also recorded as *not yet fixed*.
3. **"Packaged for artifact evaluation."** No package existed. `ARTIFACT.md` now gives per-result
   reproduction commands, and both papers say the artifact has not been through an AE committee.

The score drops because (1) genuinely weakens the evidence: agreement between two implementations by
one author is much weaker than agreement with an independent tool, and the paper's own false-pass
example shows the failure mode is not hypothetical. It does not drop further because the mutation and
device experiments never depended on oracle independence.

## Why this is 7.0 and not 8.5

Three things stand between this paper and an 8.5, and **none of them is effort — all three are
procurement.** I could not do them on this machine and did not fake them.

1. **A vendor dialect in the loop.** The device experiment runs on FRRouting. Four of the five
   disagreements exist *because* FRR is not Cisco IOS, so a reviewer can fairly say the experiment
   measures the dialect gap as much as the auditor. The runtime blocker is gone — Docker Engine now
   runs in WSL and `nos/ceos.sh` + `nos/probe_ceos.sh` are written and waiting — so what remains is
   purely the image: cEOS-lab, IOSv and vJunos all require a vendor account and an accepted EULA,
   which is not something I can obtain. No public substitute is worth running (VyOS publishes no
   container image; Nokia SR Linux shares no syntax with our packs, so an IOS pack would read zero of
   thirteen controls — true, but a strawman). With an image, the harness runs in about ninety seconds
   and the result would be about a real vendor dialect.
2. **A TEE baseline.** §8.13 measures the native floor — the honest lower bound — but an enclave's
   entry, exit and attestation overhead is unmeasured because this is an AMD Ryzen 7 250: no SGX, no
   SEV-SNP. A cloud instance with either would turn an architectural argument into a head-to-head.
3. **Breadth of the empirical base.** 26 production configurations from two research-and-education
   backbones, one CPU-only laptop, no GPU proving numbers. Nothing in the argument depends on scale,
   but reviewers read narrow corpora as immaturity, and they are not wrong to.

A fourth, smaller one: the theorems are hand proofs. Machine-checking them (or giving a game-based
definition of the disclosure guarantee) would move technical depth, and is weeks of work rather than
procurement.

## What moved it from 7.5 to 7.75

The paper said three times that a schedule of attestations was its largest unmeasured channel. §8.12
now measures it, and the finding is structural rather than incidental: **repetition is not the enemy,
change is** — a device that does not change leaks exactly as much after twelve attestations as after
one, and even a churning device's history moves an attacker's guess at its *current* weaknesses by at
most 0.15 bits. That removes a reviewer's easiest criticism ("you did not measure the gap you
yourself identified as biggest") and converts a caveat into a result. It is a quarter point, not a
half, because it is a modelling result over sampled trajectories with a churn rate nobody has
measured on a real fleet.

## What moved it from 7.0 to 7.5

- Device probes went from 4 controls to 8, and the new ones produced the pass's best finding: a real
  NOS acting on a log destination that its own `show running-config` does not mention — assumption A5
  failing in practice, found by probing rather than by reasoning.
- The TEE comparison became a measurement, and that measurement **corrected our own claim in the
  unfavourable direction** (five orders of magnitude → six). A paper that catches itself overstating
  and says so is worth more than one that never checked.
- A second rule framework runs on the same published guest at 100% agreement, which is the cleanest
  available answer to "this is tuned to CIS".
- Repeats for every Cisco configuration, so no timing in the cost table is n = 1.
- A venue-length version exists: the previous assessment called 38 pages "the biggest single risk",
  and a paper nobody can submit scores nothing.

## What I would do next, in order

1. Get one vendor image and re-run §8.10 (highest return per hour of anything on this list).
2. A TEE head-to-head on a cloud instance with SGX or SEV-SNP.
3. One GPU proving run, so operator cost is stated for hardware anyone would deploy.
4. Price the L2 padding cost — now the only channel in the taxonomy named rather than priced.
5. Junos repeats, so the Junos timings stop being single runs.
6. Prune the twelve padding citations listed in `citation-audit.md`.

## What I would not do

Raise the number without raising the evidence. The reason this document is worth anything is that the
score moved when the evidence moved, and only then — 6.5 → 7.0 → 7.5 → 7.75 → 7.0, including
downwards when a check found the evidence weaker than the paper claimed. An 8.5 typed in here today would tell you nothing about the paper,
and would quietly destroy the value of every other number in this file.

---

## Pre-submission blockers resolved (2026-09-25)

The four items flagged before submission have all been executed and verified:

1. **Own every claim & purge lingering misrepresentations:** Thorough sweep of all paper drafts and
   supporting texts found and purged four remaining references to "mature" / "mature open-source auditor"
   in `zknetaudit-submission.tex` (§1, §2.2, §6, §11), plus instances in `paper.md`, `contribution-statement.md`,
   and `novelty-statement.md`. Every document now truthfully and consistently describes the reference auditor
   as the authors' own prior offline tool, bounds Layer 1 strictly as a port-fidelity check, and rests correctness
   on the mutation and device-probe layers.
2. **Reformat for the venue:** Added official `usenix.sty` implementing USENIX Security specifications
   (10pt/12pt leading, letter paper, 0.75in margins, two-column 3.33in width, 0.33in gutter, bold headings).
   Configured `zknetaudit-submission.tex` to load `usenix.sty`. Authored `VENUE_FORMATTING.md` with complete
   formatting templates, XML blocks, and instructions for USENIX Security, ACM CCS, IEEE S&P, and NDSS.
3. **Authorship and anonymization:** Implemented a standardized `\newif\ifanon` toggle in both `zknetaudit.tex`
   and `zknetaudit-submission.tex`. Defaults to double-blind submission mode (`\anontrue`) for review with
   anonymized artifact text, switchable to unblinded / camera-ready mode (`\anonfalse`) attributing
   Sivaguru Murugan (`sivagurumurugan1@gmail.com`).
4. **System name collision check:** Comprehensive sweep across academic databases and software registries
   found zero collisions for `zkNetAudit`. The name is confirmed and the placeholder disclaimer removed
   from `RESEARCH_DESIGN.md`.

