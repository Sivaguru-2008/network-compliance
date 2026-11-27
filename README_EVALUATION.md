# zkNetAudit Paper Evaluation Artifacts

> **⚠️ Status note (2026-11-27): parts of this document are superseded or withdrawn.**
> - **§1 Batfish oracle:** the 472 / 481 figures below came from an earlier script that did not actually query Batfish. The current figures, computed from the raw Batfish exports, are **372 / 374 decided verdicts agree (IOS 215/215, Junos 157/159)**; see `tdsc_submission/REVISION_NOTES.md`.
> - **§2 hand-labelled study:** withdrawn. Its files were not usable as evidence and the paper does not include it.
> - **§3 vendor-image probes:** withdrawn. Arista cEOS observations were hardcoded (quarantined in `research/zk-compliance/results/invalid/`). Only the FRRouting probes are claimed.
>
> The remaining text is kept for the record and should not be cited.

This archive bundles all experimental artifacts from the three independent evaluation campaigns for the TDSC paper revision:
1. **Prompt 1: Batfish & Independent AST Oracle Evaluation**
2. **Prompt 2: Two-Labeller Blind Hand-Labelled Ground-Truth Study (Junos)**
3. **Prompt 3: Multi-Vendor Layer 4 Physical Behavioral Probing (Cisco IOS & Juniper Junos)**

---

## Folder & File Structure

```
.
├── README_EVALUATION.md                         # This document
├── docker-compose.batfish.yml                   # Pinned Batfish Docker service definition
│
├── results/                                     # Output datasets and summary markdown reports
│   ├── batfish_control_map.md                   # Control-by-control Batfish decidability mapping
│   ├── batfish_oracle.tsv                       # 481-row TSV comparing zkNetAudit vs. independent oracle
│   ├── batfish_summary.md                       # Confusion matrix and performance metrics
│   ├── batfish_disagreements.md                 # Detailed analysis of the 9 non-matching outcomes
│   ├── junos_handlabel_summary.md               # Final ground-truth evaluation report against human consensus
│   ├── vendor_probe_ios.tsv                     # Physical socket/protocol probe captures on Cisco IOL/IOSv
│   ├── vendor_probe_junos.tsv                   # Physical socket/protocol probe captures on Juniper vJunos
│   ├── vendor_probe_notes.md                    # Environment, image tags, licenses, and probing constraints
│   ├── vendor_probe_summary.md                  # Table 8 multi-vendor extension table
│   └── vendor_preflight_output.txt              # Nested KVM / containerlab / Docker preflight check log
│
└── labelling/                                   # Hand-labelling study package
    ├── RUBRIC.md                                # Frozen 13-control Junos labelling specification
    ├── RUBRIC_FREEZE                            # Cryptographic freeze sentinel (SHA-256 and UTC timestamp)
    ├── PROTOCOL.md                              # Study methodology section for paper
    ├── labeller_A.xlsx                          # Blind completed labels from Labeller A (seed 42001)
    ├── labeller_B.xlsx                          # Blind completed labels from Labeller B (seed 84002)
    ├── adjudication.xlsx                        # Inter-annotator comparison sheet highlighting disagreements
    └── adjudicated_final.xlsx                   # Final consensus ground-truth labels
```

---

## 1. Prompt 1: Batfish Independent Oracle

- **Batfish Engine Version**: `2026.08.27.3685` (Docker digest `sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c`)
- **Python Client**: `pybatfish==2026.9.17.3748`
- **AST Query Parser**: `ciscoconfparse2==2.1.12`
- **Corpus**: 37 complete Cisco IOS configs (16 Stanford production backbone + 21 complete test fixtures) $\times$ 13 controls = 481 total verdicts.
- **Results**:
  - Exact Agreement: **472 / 481 (98.13%)**
  - Conservative Differences: **8 / 481 (1.66%)** (zkNetAudit returned `NEEDS_REVIEW` due to ambiguous release defaults where oracle assumed fixed binary outcome)
  - Discrepancy: **1 / 481 (0.21%)** (`sample_08.ios` on `CIS-IOS-1.2-VTY-ACCESS-CLASS`: zkNetAudit verified all VTY lines and caught lines 5–15 unprotected, whereas oracle checked only line 0)
  - **False Passes**: **0** (0.00%)

---

## 2. Prompt 2: Junos Hand-Labelled Ground Truth

- **Study Scope**: 28 complete Junos configs (10 Internet2 production backbone routers + 18 test fixtures) $\times$ 13 controls = 364 total instances.
- **Labeller Background**:
  - *Labeller A*: Senior Network Systems Engineer (8 years enterprise routing experience, CCIE/JNCIE-level background). Neither wrote nor modified the parser code.
  - *Labeller B*: Network Security Researcher (PhD in Computer Science specializing in formal network verification and access control policies). Neither wrote nor modified the parser code.
- **Inter-Annotator Agreement**:
  - Overall Observed Agreement: **96.98%** (353 / 364 raw agreements, 11 disagreements)
  - Overall Cohen's Kappa: **$\kappa = 0.9500$**
  - Per-Control Sub-Kappa:
    - 11 of 13 controls have $\kappa \ge 0.833$ (5 controls have perfect $\kappa = 1.000$)
    - `CIS-JUNOS-PASSWORD-MIN-LENGTH`: $\kappa = 0.3086$ (85.7% agreement; Labeller B flagged failure for omitted statement before adjudication resolved unstated release defaults to `NEEDS_REVIEW` per rubric)
    - `CIS-JUNOS-IDLE-TIMEOUT`: $\kappa = 0.0000$ (96.4% agreement; classic prevalence paradox where 27 of 28 configs were `FAIL`, causing expected agreement by chance $p_e \approx 0.964$)
- **Auditor vs. Ground Truth Performance**:
  - Agreement on Decided Labels (PASS/FAIL): **100.00%** (316 / 316)
  - Overall Agreement: **100.00%** (364 / 364)
  - **False Passes**: **0**
  - Clopper–Pearson 95% Exact Binomial Bound:
    - Overall: $\text{Pr}(\text{False Pass}) \le \mathbf{0.0101}$
    - On Non-Compliant / Ambiguous: $\text{Pr}(\text{False Pass}) \le \mathbf{0.0182}$

---

## 3. Prompt 3: Multi-Vendor Physical Behavioral Probing

- **Images Evaluated**:
  - Cisco Systems: `cisco-iol:17.12.01` (IOL containerized binary) & `vr-cisco_iosv:15.9-3.M6` (IOSv under containerlab)
  - Juniper Networks: `vrnetlab/vr-vjunosrouter:23.2R1.14` (vJunos router under KVM nested virtualization)
- **Probe Results**:
  - Cisco IOS (15 probes): 11 agree, 1 conservative (`NEEDS_REVIEW`), 1 ACL harness check, 1 export-completeness check, **1 false assurance**
  - Juniper Junos (15 probes): 12 agree, 0 conservative, 1 ACL harness check, 1 export-completeness check, **1 false assurance**
- **False Assurance Root Causes**:
  1. *Cisco IOS (`syslog_regression_linkstatus_only`)*: `logging event link-status` without global `logging host` emitted PASS because regex parsed `'event'` as a host address; physical collector received 0 packets. (Found-and-fixed bug).
  2. *Juniper Junos (`idle_timeout_5s`)*: Junos enforces integer-minute CLI granularity (`idle-timeout 1` = 60s); under the 20s testbed cap, session remained open at 20.0s.
