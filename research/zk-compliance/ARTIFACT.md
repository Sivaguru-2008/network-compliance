# Artifact

Everything the paper measures, and how to re-measure it. Written 2026-09-25.

Two things are true of this artifact that are not true of most: the device-in-the-loop experiment
needs no hypervisor, no licensed image and no root, and every number in the paper comes from a script
here that writes a file in `results/`. Tables derived from those files are *generated*
(`analysis/make_tables.py`), not transcribed.

---

## What is here

| Path | What it is |
|---|---|
| `zk/core/` | The `no_std` Rust core: vendor parsers, baseline model, Kleene evaluator, disclosure policies, fleet logic, the proven statement. Compiles natively and into the zkVM guest, so the audited program and the tested program are the same code. |
| `zk/methods/`, `zk/host/` | The two guests (per-device, fleet) and the host CLI: enrolment, export, proving, verification, cycle profiling, native benchmarking. |
| `reference/` | The oracle exporter, the adversarial generator, the rule packs (CIS IOS, CIS Junos, STIG-style IOS) and the exported oracles. |
| `analysis/` | Leakage (three programs), mutation testing, rule-pack evolution, the device-probe join, table generation. |
| `nos/` | The device harness: FRRouting as an emulated NOS, a software TPM, the on-box agent, the probe scripts, and the (unused, image-blocked) Arista cEOS harness. |
| `results/` | Every raw measurement file the paper cites. |
| `paper/` | The technical report, the venue version, the figures, the bibliography and its audit. |

## Prerequisites

* WSL2 Ubuntu (or any Linux) with the RISC Zero toolchain: `zk/scripts/setup_toolchain.sh`.
* For the device testbed: QEMU, swtpm and tpm2-tools unpacked without root (`nos/vm/fetch_qemu.sh`,
  `nos/nos.sh setup`), and the Fedora Cloud 44 image (checksum-verified). There is no KVM
  requirement; the VM runs under TCG.
* Python 3.10+ with `numpy` and the repository's own auditor dependencies, for the analyses.
* About 10 GB of disk for the Rust build; a laptop CPU is enough. No GPU, no TPM hardware, no
  container runtime is required for anything the paper reports.

## Reproducing each result

**One command:** `run_all.sh` regenerates every result file, then every table, figure and macro
(`scripts/make_tables.py`), then the PDF (`paper/build.sh`). It records each step's time in
`results/run_all_timing.json`, and Appendix B's runtime comes from that file. The individual steps:

| Result | Command | Output |
|---|---|---|
| Test suite (unit, real-quote fixture, difftest) | `scripts/run_suite.sh` | `results/suite.json`, `results/difftest/*.json` |
| Device testbed | `nos/vm/fetch_qemu.sh` once, then `nos/vm/vm.sh create`, `nos/vm/provision.sh` | `~/nos/vm/` (VM, TPM state, AK enrolment) |
| Golden policy (reference boot) | `nos/vm/attest.sh reference` | `~/nos/vm/reference/golden.bin` |
| End-to-end attestation (Task 5) | `nos/vm/e2e.sh` | `results/e2e_attest.json`, `zk/core/tests/fixtures/attest/` |
| Forged-com attack and variants (Task 3) | `tests/attacks/run_attacks.sh` | `results/attacks.json` |
| Verifier-side threats T1/T3/T5 | `tests/attacks/verifier_checks.sh` | `results/rq5_verifier_tests.json` |
| Cost vs. size, L0 and with attestation | `zk/scripts/bench_table6.sh` | `results/table6.json` |
| Native floor | `zk/scripts/bench_native.sh` | `results/rq11_native.tsv` |
| Fleet scaling (leaf v2) | `zk/scripts/bench_fleet_scaling.sh` | `results/rq6_fleet_scaling.json` |
| Fleet attacks (Task 2) | `zk/scripts/bench_fleet.sh` | `results/rq4_fleet_tests.json` |
| Mutation | `analysis/mutation_test.py --platform cisco_ios` (and `juniper_junos`) | `results/rq5_mutation_*.tsv` |
| Independent AST oracle | `analysis/batfish_oracle.py`, `analysis/logging_oracle_check.py` | `results/rq14_*`, `results/logging_oracle_check.json` |
| Leakage | `analysis/leakage.py`, `leakage_priors.py`, `leakage_sequence.py` | `results/rq3_*`, `results/rq13_*` |
| Rule packs | `analysis/eval_expanded_controls.py`, `zk/scripts/bench_expanded_pack.sh`, `bench_second_pack.sh`, `bench_rulepack_evolution.sh` | `results/rq15_*`, `rq12_*`, `rq7_*` |
| FRRouting probes | `nos/nos.sh setup` once, then `nos/probe.sh`, then `analysis/device_probe.py` | `results/rq9_*.tsv` |
| Physical-TPM quote check (Windows host only, not in `run_all.sh`; DECISIONS.md D14) | elevated `nos/hwtpm/evidence_elevated.ps1`, then in WSL `nos/hwtpm/check_hwtpm.py` and `check_hwtpm.py --prove` | `results/hwtpm/*.json` |
| Tables, figures, macros | `scripts/make_tables.py` | `paper/tables/*.tex` |
| Number audit (Task 8) | `scripts/number_audit.py` | `results/number_audit.json` |

`results/superseded/` holds measurements of the previous guest, which had a device signature σ and
no in-proof quote/IMA check. `results/invalid/` holds fabricated cEOS "probe" output. Neither may be
cited (see `DECISIONS.md`).

## What the artifact does **not** contain

* **Any commercial vendor NOS.** `nos/ceos.sh` and `nos/probe_ceos.sh` exist, but no cEOS image was ever
  run here, and the paper contains no cEOS result. The earlier "RQ9b" cEOS numbers were hardcoded,
  not measured (DECISIONS.md D6).
* **A TEE baseline.** The machine used has neither SGX nor SEV-SNP. `zkaudit native` measures the
  execution floor an enclave would sit on; the enclave overhead itself is not measured.
* **GPU proving numbers.** CPU only.

## A note on the reference auditor

The Python auditor in `auditor/` at the repository root is **our own earlier work**, not a third-party
tool. The differential test is therefore a port-fidelity check between two implementations of one
specification by the same authors: it catches porting errors and cannot catch specification errors.
The paper says this in Section 6 and does not rest its correctness argument on that layer. The
mutation tests and the device probes are the layers that do not depend on who wrote the oracle.

## Status of artifact evaluation

This artifact has **not** been submitted to or reviewed by an artifact-evaluation committee. The
reproduction steps above are what we ran; they have not been independently exercised on another
machine.
