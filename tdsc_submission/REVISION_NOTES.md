# zkNetAudit — TDSC submission: final checklist

## What the paper now contains (verified data only)
- Original results: port fidelity (68,445 verdicts), mutation (325 mutants), CiscoConfParse2 oracle (97.5%, 0 false passes), FRRouting probes, attacks, proving costs, leakage analysis.
- NEW: Batfish oracle, computed from the raw Batfish exports (bf_vimodel_all.json, bf_nodeprops_all.json):
  - IOS: 215/215 decided verdicts agree, 0 false passes (Table 5).
  - Junos: 157/159 decided verdicts agree (Table 6). Two differences, both in sample_01.junos: one conservative parser defect (root hash with trailing comment), one local-file-only syslog counted as a destination (reported as a false pass under a remote-host reading).
- Deliberately NOT included: the hand-labelling study and the vendor-image probes. Those files were not usable as evidence.

## Reviewer-proofing changes in this version
- Introduction: explicit "What is new" paragraph (composition-level novelty) pointing to a capability matrix (Table 17).
- Abstract: cut to 210 words and the four headline numbers; leakage stated as a worst-case 1-bit bound per binary disclosure.
- Threat table (Table 2) now maps every threat to its defense and the experiment or proof that evaluates it, including T9 (runtime mismatch).
- New Fig. 2: how missing evidence becomes NEEDS_REVIEW instead of PASS.
- New Table 3: the four validation layers ordered by independence, with 95% Clopper-Pearson intervals.
- New Section 7.3 "Hardware Attestation Boundary": what the software-TPM testbed validates and what it does not.
- New Table 8: every oracle disagreement, its direction, and its resolution.
- RQ7 opens by scoping the system to periodic attestation (verifier cost is the objective).
- New Section 9.2 "Finding: Proof Correctness Cannot Compensate for Incomplete Evidence" with the C1/C2 evidence-chain diagram.
- Table 16 (ZK vs TEE vs native) rebuilt around verifier-relevant properties.
- "Production scale" wording replaced by "production-sized configuration workloads"; the host-TPM replay is stated plainly.
- Confidence intervals added throughout (mutation, differential, both oracles, Batfish IOS/Junos/combined).

## Do before submitting
1. Check the author block (single author, Amrita Vishwa Vidyapeetham, Chennai); add co-authors, your full name, and funding if any.
2. Done: Table 18 (FRRouting probes) now uses the exact harness tokens from results/rq9_device_probe.tsv (plaintext-absent, plaintext-present, plaintext-readable, banner-shown, tcp:127.0.0.1:2605).
3. Done: the unexplained 1,134,939 user-cycle figure was removed; Table 11's 1,131,518 executor cycles stand.
4. Keep the anonymous artifact URL during review; mint the Zenodo DOI at camera-ready. Add bf_oracle_from_raw.py, compare_ios.py, compare_junos.py and the two raw Batfish exports to the repo (Appendix B now names them; the legacy analysis/batfish_oracle.py is the CiscoConfParse2 AST oracle, not Batfish).
5. Done: hostnames confirmed (S11-cEdge01, lowercased by Batfish; TEST01_EX) and stated in Section 8.1.
6. Recommended, not required: fix the two sample_01.junos issues, re-run, and state "since fixed" in Section 8.1.
7. Done: IEEE AI-use disclosure is in the Acknowledgments. Edit the wording if needed, but keep it.
