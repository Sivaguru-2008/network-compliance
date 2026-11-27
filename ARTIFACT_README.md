# zkNetAudit Artifact Repository

**Artifact for Paper:** *“Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration”*  
**Authors:** (Omitted for Double-Blind Review)  
**Target Venue:** Tier-1 Security / Systems Conference (USENIX Security, ACM CCS, IEEE S&P, NDSS)  
**Date:** September 2026  
**License:** Apache-2.0 / MIT

---

## 1. Executive Summary

This artifact contains the complete source code, cryptographic zkVM guest kernels, vendor configuration parsers, baseline evidence models, rule packs, differential oracles, mutation generators, leakage analysis pipelines, network OS emulation harnesses, and raw experimental measurements for **zkNetAudit**.

All empirical tables and figures presented in the manuscript are **generated directly from deterministic result files and measurement scripts**; none are transcribed by hand.

---

## 2. Directory Structure

```
.
├── REPRODUCIBILITY.md          # Step-by-step reproduction guide mapping RQ1–RQ8 to commands
├── ARTIFACT_README.md          # This document
├── reproduce.sh                # End-to-end master reproduction script
├── CITATION.cff                # Academic citation specification
│
├── research/
│   ├── audits/                 # Formal security proofs, QIF calculations, threat model & matrices
│   └── zk-compliance/          # Rust zkVM workspace (RISC Zero 3.0.6)
│
├── auditor/                    # Reference Python compliance auditor (baseline specification)
│   ├── engine/                 # Three-valued Kleene compliance engine
│   ├── models/                 # Security baseline observation schema & rule definitions
│   └── parsers/                # Cisco IOS, Juniper Junos, FortiOS, EOS, etc.
│
├── dataset/                    # Configuration corpora & provenance manifests
│   ├── real_world/             # Operational configs (Stanford campus backbone, NSDI '12)
│   ├── sanitized_real_device/  # Operational configs (Internet2 backbone, NSDI '20)
│   ├── MASTER_PROVENANCE_MANIFEST.json
│   └── MASTER_ACQUISITION_REPORT.md
│
├── research/zk-compliance/
│   ├── zk/                     # Rust zkVM workspace (RISC Zero 3.0.6)
│   │   ├── core/               # no_std Rust core: parsers, baseline, Kleene logic, fleet
│   │   ├── methods/            # Guest programs (per-device attestation, fleet aggregation)
│   │   ├── host/               # Host CLI (prover, verifier, profiler, native runner)
│   │   └── scripts/            # Benchmarking and profiling automation
│   │
│   ├── reference/              # Canonical rule packs, frozen oracles, and test mutants
│   │   ├── rulepack_cis_cisco_ios.json
│   │   ├── rulepack_cis_juniper_junos.json
│   │   ├── rulepack_stig_cisco_ios.json
│   │   ├── reference_cisco_ios.jsonl
│   │   ├── reference_juniper_junos.jsonl
│   │   ├── reference_fuzz.jsonl
│   │   ├── reference_fuzz_juniper_junos.jsonl
│   │   ├── reference_stig_cisco_ios.jsonl
│   │   └── mutants/            # 325 targeted security mutants (192 IOS, 133 Junos)
│   │
│   ├── analysis/               # Quantitative leakage, mutation testing, table generators
│   │   ├── leakage.py          # Shannon, min-entropy, and attack leakage across 3 priors
│   │   ├── leakage_priors.py   # Correlated template prior family & worst-case bound
│   │   ├── leakage_sequence.py # 12-period temporal attestation schedule analysis
│   │   ├── mutation_test.py    # Targeted compliance mutation test runner
│   │   ├── device_probe.py     # Join of NOS behavioral probes with configuration verdicts
│   │   └── make_tables.py      # Automated LaTeX table generator
│   │
│   ├── nos/                    # Device-in-the-loop harness (FRRouting + swtpm)
│   │   ├── nos.sh              # Unprivileged FRRouting daemon harness
│   │   ├── tpm.sh              # swtpm 2.0 provisioning and key generation
│   │   ├── probe.sh            # 14 behavioral socket, timeout, and ACL probes
│   │   ├── attest_e2e.sh       # End-to-end on-box agent attestation script
│   │   └── captures/           # Device configuration and export captures
│   │
│   ├── results/                # Raw experimental measurement TSVs and JSON logs
│   │
│   └── paper/                  # LaTeX sources, figures, bibliography, and compiled PDF
│       ├── zknetaudit-submission.tex # Submission manuscript (13-page body limit, USENIX style)
│       ├── zknetaudit.tex            # Extended technical report
│       ├── references-submission.bib # Verified submission bibliography
│       └── figs/                     # PGFPlots and TikZ figures and generated tables
```

---

## 3. Hardware and Software Prerequisites

* **Host Hardware:** Any commodity x86_64 CPU (evaluated on AMD Ryzen 7 250, 16 vCPUs, 12 GB RAM). No GPU is required; CPU proving is supported natively.
* **Operating System:** Linux (Ubuntu 22.04 / 24.04 / 26.04) or Windows 10/11 with WSL2.
* **Rust Toolchain:** Rust 1.98.1+ (`rustup default stable`).
* **RISC Zero zkVM:** RISC Zero 3.0.6 (`rzup install`).
* **Python Environment:** Python 3.10+ with `numpy` installed.
* **Document Compilation:** TeX Live 2024/2025 (`pdflatex`, `bibtex`).
* **NOS & TPM Emulation (Optional for live probing):** `swtpm`, `tpm2-tools`, `frr` package.

---

## 4. Master Reproduction Script

The master script `reproduce.sh` automates end-to-end validation:

```bash
chmod +x reproduce.sh
./reproduce.sh
```

This script sequentially executes:
1. Core unit tests and cryptographic constraints.
2. Targeted mutation evaluation across all 325 security mutants.
3. Differential port-fidelity testing across 5,548 configurations and 68,445 verdicts.
4. Quantitative information flow analysis and leakage bounds.
5. Device-in-the-loop probe verification.
6. STIG second rule-pack verification.
7. Automated LaTeX table generation.
8. Manuscript compilation to PDF.

---

## 5. Security Artifact Safety & Ethics

* **No Confidential Credentials:** All cryptographic keys in `nos/` and `zk/` are ephemeral test fixtures generated during testing. No production credentials, private keys, or certificates are stored in this artifact.
* **No Proprietary Configurations:** All network configurations are drawn from public academic repositories (Stanford HSA, NSDI '12; Internet2 Config2Spec, NSDI '20) or synthetically generated mutants.
* **No Commercial Images Distributed:** The Arista cEOS harness (`nos/ceos.sh`) is provided for operators who hold commercial licenses; no proprietary vendor container images or software packages are redistributed.
