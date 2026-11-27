# Experimental gap list

Every experiment a strong reviewer could reasonably ask for, whether it exists, and what it would
take. Ordered by how much the paper's standing depends on it. Nothing here is estimated: if an
experiment was not run, the entry says what is unknown rather than what we expect.

Legend: **Done** = measured on this artifact · **Partial** = measured but scoped · **Missing** = not
evaluated in the current artifact, proposed as future work.

---

## Tier 1 — the paper is weaker without these

*Updated 2026-09-24: rows 1 and 2 were run. What follows records what they established and what they
left open, rather than being deleted — a gap list that only ever shrinks silently is not a gap list.*

| # | Experiment | State | Cost to close | What is unknown without it |
|---|---|---|---|---|
| 1a | **Vendor dialect in the loop**: the same probes against Arista EOS (cEOS-lab in a container) | **Prepared, blocked on the image alone** — `nos/ceos.sh` and `nos/probe_ceos.sh` are written and refuse cleanly without it. Docker Engine now runs in WSL (2026-09-24), so the runtime blocker is gone; what remains is that cEOS-lab, IOSv and vJunos each need a vendor account and an accepted EULA | The account plus a ~2 GB download; the harness then runs in ~90 s | Whether the RQ9 result holds on a dialect an operator would actually audit. Design note: of our 13 IOS controls, EOS spells 5 identically (`enable secret`, `snmp-server community`, `banner login`, `logging host`, `ntp server`) and 8 differently, so the experiment would also quantify how far an IOS pack travels across vendors. No public substitute is worth running: VyOS publishes no container image, and Nokia SR Linux shares no syntax with our packs |
| 1 | **Device-in-the-loop fidelity**: boot configurations in vendor images (or on hardware), probe the management plane, compare with the auditor's verdicts | **Partial** (done 2026-09-24 on FRRouting: 14 probes, 8 of 13 controls, 7 agree / 5 conservative / 0 false assurance, plus an A5 finding) | Weeks for licensed vendor images; the harness and the probe design now exist and run in ~90 s | Whether the result holds on a vendor dialect and across all 13 controls. The direction of error is now measured on one open-source NOS; Cisco IOS itself is still untested |
| 2 | **On-box device binding**: run the export agent on a real or emulated network OS with a TPM-held key | **Partial** (done 2026-09-24: agent on FRR, key created inside swtpm with no export path, proof in 77.7 s, all four verifier refusals correct) | Hardware TPM and a vendor NOS image | Whether a *hardware* TPM in a shipping router behaves the same. The custody model and signing path are demonstrated; physical tamper resistance is not |
| 3 | **TEE head-to-head**: same auditor, same corpus, SGX or SEV-SNP versus the zkVM | **Partial** — the native-execution *floor* is measured (§8.13: 262–431 µs vs 176–1,792 s, 6×10^5–2×10^6×). No enclave: this machine has neither SGX nor SEV-SNP | Cloud instance with SGX/SEV, days | Enclave entry/exit and attestation overhead, and what a TEE leaks in practice. The floor bounds the comparison from below; the real number is above it |
| 4 | **L3 temporal leakage**: leakage of a realistic attestation schedule, not a single proof | **Done** (§8.12: 12 periods, 400k trajectories per curve. A device that never changes leaks 0.966 bits after 12 attestations — exactly its 1-attestation figure; leakage tracks the device's churn rate, reaching 6.8 of 12 bits at ρ=0.10; attack leakage about the *current* exploitable set stays ≤0.15 bits) | — | Real churn rates: ρ is a model parameter, not measured from a fleet. Nobody publishes how often production configurations change |

## Tier 2 — expected by a thorough reviewer

| # | Experiment | State | Cost to close | What is unknown |
|---|---|---|---|---|
| 5 | **Padding cost** for the L2 size/timing channel: pad execution to a fixed segment count and measure the overhead | **Missing** | Hours of proving time | What closing the size channel actually costs. We name the mitigation without pricing it |
| 6 | **A second rule framework** (a STIG-derived pack) | **Done** (§8.14: 14 controls, 827 configs, 11,578 verdicts, 100% agreement, same guest, 0.7% cheaper) | — | Whether a pack needing *new fields* works: it does not without a new guest, which RQ7 already measured |
| 7 | **GPU / server proving** | **Missing** | Hours on a rented GPU | Absolute operator cost. Every number in §8.3 is one CPU-only laptop |
| 8 | **Fleet beyond eight devices, and tree aggregation** | **Partial** (2/3/5 and 2/4/8 measured) | Hours of proving per point | Whether the 30–40 s per member segment band holds at 50 or 500 devices, and whether tree-structured recursion changes the shape |
| 9 | **More vendors** (a firewall, a controller-based fabric, a cloud construct) | **Partial** (two vendors) | Weeks per vendor: parser plus fidelity corpus | Whether the sixteen-field model survives contact with a genuinely different configuration paradigm |
| 10 | **Repeats for every timing table**, not just one configuration | **Done** (three repeats of each Cisco configuration, CV 4–12%; cycles and seals identical within each) | — | Junos timings are still single runs |

## Tier 3 — would strengthen, not expected

| # | Experiment | State | What is unknown |
|---|---|---|---|
| 11 | Operator study: would a verifier accept a threshold bit instead of a report? | **Missing** | Whether the minimum-disclosure policies are acceptable to the humans who negotiate compliance |
| 12 | Larger leakage corpus (hundreds of real configurations) | **Missing** | Whether the empirical prior's shape is an artifact of 37 files. Mitigated by the template family and the prior-independent bound, not removed |
| 13 | Formal verification of the guest (or of the evaluator) | **Missing** | Whether the 2,700-line TCB has bugs the three testing layers miss |
| 14 | Cost-model validation on held-out configurations | **Partial** | We fit 171 s per million cycles on six points and do not test it out of sample |
| 15 | Mutation testing on the fragment and third-party corpora, not just production configurations | **Missing** | Whether mutation sensitivity holds on configurations with different shapes |
| 16 | Reproducible-build demonstration for the guest image id | **Missing** | Whether a verifier can independently confirm the published image corresponds to the published source |

---

## Gaps in *coverage* rather than in experiments

- **Three IOS controls are never exercised** by any experiment, because no Stanford configuration has
  a `line vty` block. They are NEEDS\_REVIEW everywhere, which is correct behaviour and zero evidence.
- **The mutation corpus tests our notion of weakening.** An attacker's semantics-preserving
  transformation that we did not think of is out of scope by construction.
- **All production configurations predate current hardware** and come from two research-and-education
  backbones. No enterprise, carrier or cloud network is represented.

## What we refuse to do

Report any of the above as an estimate, a projection, or a "we expect". Four of these sixteen rows
would change numbers in the paper if run; none of them has a number in the paper today.
