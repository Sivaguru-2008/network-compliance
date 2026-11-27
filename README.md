<div align="center">

# 🛡️ ConfigIQ & zkNetAudit

### **Multi-Vendor Network Compliance Auditor & Zero-Knowledge Compliance Attestation (Research Prototype)**

[![SIH 2026](https://img.shields.io/badge/SIH_2026-PS_SIH26155-orange?style=for-the-badge)](docs/presentations/)
[![Paper](https://img.shields.io/badge/Paper-Preparing_for_IEEE_TDSC-blue?style=for-the-badge&logo=ieee&logoColor=white)](tdsc_submission/)
[![CI](https://github.com/Sivaguru-2008/network-compliance/actions/workflows/ci.yml/badge.svg)](https://github.com/Sivaguru-2008/network-compliance/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/Python-3.10_|_3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](requirements.txt)
[![Rust zkVM](https://img.shields.io/badge/RISC_Zero-zkVM-DEA584?style=for-the-badge&logo=rust&logoColor=white)](research/zk-compliance/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-yellow?style=for-the-badge&logo=apache&logoColor=white)](LICENSE)

<br/>

[**Web UI**](#-web-dashboard--interactive-ui) &nbsp;•&nbsp;
[**Architecture**](#-system-architecture) &nbsp;•&nbsp;
[**34-Platform Matrix**](#-supported-platforms-34) &nbsp;•&nbsp;
[**Audit Drafts**](research/audits/) &nbsp;•&nbsp;
[**Reproducibility**](REPRODUCIBILITY.md) &nbsp;•&nbsp;
[**Quickstart**](#-quick-start)

---

</div>

## 📌 Overview

**ConfigIQ** is an offline, multi-vendor network security compliance auditor built for the **Smart India Hackathon 2026 (Problem Statement SIH26155)**. It was later extended into **zkNetAudit**, a research prototype that proves configuration compliance in zero knowledge. A paper on zkNetAudit is being prepared for submission to **IEEE Transactions on Dependable and Secure Computing (TDSC)**; it has not been submitted or reviewed yet.

Networks mix Cisco, Juniper, Fortinet, Arista, SONiC, Check Point, Palo Alto, Huawei, and other devices, each with its own configuration grammar and implicit defaults. Auditing them raises two problems:
1. **False assurance:** naive regex or LLM scanners can treat a missing command as compliant, or misread cross-vendor semantics.
2. **Disclosure:** proving compliance to a regulator or client today usually means handing over raw configurations, including topology, internal addressing, ACLs, and secrets.

### Two Components

```
                                  ┌──────────────────────────────────────────────┐
                                  │           Raw Network Configurations         │
                                  └──────────────────────┬───────────────────────┘
                                                         │
                                    ┌────────────────────┴────────────────────┐
                                    ▼                                         ▼
                     ┌──────────────────────────────┐          ┌──────────────────────────────┐
                     │          ConfigIQ            │          │          zkNetAudit          │
                     │        Audit Engine          │          │  Zero-Knowledge Attestation  │
                     ├──────────────────────────────┤          ├──────────────────────────────┤
                     │ • 34 Platform Adapters       │          │ • Rust `no_std` Guest Engine │
                     │ • Unified Baseline Model     │          │ • RISC Zero zkVM Prover      │
                     │ • CIS, NIST, STIG, ISO 27001 │          │ • Cisco IOS & Junos only     │
                     │ • NLP Policy QA & Anomaly ML │          │ • ~223 KB Succinct Receipt   │
                     │ • FastAPI Web Dashboard      │          │ • TPM Quote (software TPM)   │
                     │ • Remediation Suggestions    │          │ • ≤1-bit Leak per Disclosure │
                     └──────────────────────────────┘          └──────────────────────────────┘
```

1. **ConfigIQ (auditor):** parses configurations from **34 platforms**, normalizes them into a vendor-neutral **`SecurityBaselineModel`**, evaluates them against **CIS Benchmarks, NIST 800-53, DISA STIG, and ISO 27001** rule packs, attaches line-level evidence to every verdict, and serves a **FastAPI web dashboard** with remediation suggestions.
2. **zkNetAudit (research prototype):** re-implements the Cisco IOS and Junos parsing and rule evaluation in Rust and runs it inside a **RISC Zero zkVM**, so a verifier learns the verdict but not the configuration. A succinct receipt is about **223 KB**. The Rust port agrees with the Python auditor on **68,445 / 68,445 verdicts** across **5,548 configurations**. Disclosing a binary verdict leaks at most **1 bit** per query in the worst case. Device binding is demonstrated with a **software TPM**, not hardware.

---

## 🖥️ Web Dashboard & Interactive UI

ConfigIQ ships a FastAPI web console with a vanilla JavaScript frontend that runs locally.

<div align="center">

| Dashboard Overview | Multi-Vendor Sample Lab |
| :---: | :---: |
| ![Dashboard Overview](docs/screenshots/01_dashboard_overview.png) | ![Sample Lab](docs/screenshots/08_multivendor_sample_lab.png) |

| Line-Level Evidence | ML Anomaly & Drift Detection |
| :---: | :---: |
| ![Insecure Audit Findings](docs/screenshots/04_audit_insecure_results.png) | ![Anomaly Detection](docs/screenshots/07_ml_anomaly_detection.png) |

| Policy & Compliance Assistant | Active Learning Training Center |
| :---: | :---: |
| ![AI Assistant](docs/screenshots/05_ai_nlm_assistant_chat.png) | ![Active Learning](docs/screenshots/10_active_learning_training_center.png) |

</div>

---

## 🏛️ System Architecture

ConfigIQ separates device configuration syntax from compliance evaluation:

```mermaid
flowchart TD
    subgraph INGESTION["1. Ingestion & Identity Layer"]
        RAW["Raw Network Configs\n(Cisco, Junos, FortiOS, Arista, SONiC, Palo Alto, etc.)"]
        DETECT["Vendor Auto-Detection\n(syntax fingerprinting)"]
        IDENTITY["Device Identity Extraction\n(Hostname, Model, OS Version, Serial)"]
    end

    subgraph NORMALIZATION["2. Semantic Normalization"]
        PARSER["Vendor-Specific Parser\n(CLI grammar, hierarchical braces, XML, JSON)"]
        BASELINE["SecurityBaselineModel\n(AAA, SSH, Ciphers, ACLs, NTP, SNMP, Logging, Banners)"]
        REDACT["Credential Sanitizer (--sanitize)\n(Redacts PSKs, hashes, passwords)"]
    end

    subgraph EVALUATION["3. Multi-Framework Compliance Engine"]
        RULES["Rule Packs\n(CIS, NIST 800-53, DISA STIG, ISO 27001)"]
        KLEENE["Three-Valued Kleene Evaluator\n(PASS / FAIL / NEEDS_REVIEW)"]
        PROVENANCE["Line Provenance\n(source line numbers & matched snippets)"]
    end

    subgraph OUTPUTS["4. Presentation & Remediation"]
        WEB["FastAPI Web Dashboard"]
        CLI["Terminal CLI"]
        PDF["PDF Audit Reports"]
        REMED["Remediation Generator"]
    end

    RAW --> DETECT --> PARSER
    DETECT --> IDENTITY
    PARSER --> REDACT --> BASELINE
    BASELINE --> KLEENE
    RULES --> KLEENE
    KLEENE --> PROVENANCE
    PROVENANCE --> WEB
    PROVENANCE --> CLI
    PROVENANCE --> PDF
    PROVENANCE --> REMED
```

### Core Design Invariants

* **Kleene three-valued logic (`PASS`, `FAIL`, `NEEDS_REVIEW`).** A control is `PASS` only when explicit positive evidence exists. Ambiguous defaults or missing sections become `NEEDS_REVIEW` or `FAIL`, never `PASS`.
* **Per-vendor absence semantics.** A missing command means different things on different vendors (e.g. Cisco IOS telnet defaults vs. Junos SSH defaults). Parsers encode absence rules per setting.
* **Line-level provenance.** Every finding carries the configuration line numbers and source lines behind the verdict.
* **Worst-case aggregation.** If any management interface, VTY line, or zone permits insecure transport or unauthenticated access, the aggregate verdict is `FAIL`.

---

## 🌐 Supported Platforms (34)

Each adapter below passed an end-to-end capability run (detect → parse → evaluate → render → remediation), recorded in [`evaluation/audit_34_results.json`](evaluation/audit_34_results.json). Those runs used sample configurations; depth of coverage varies by platform, and Cisco IOS and Junos are by far the most thoroughly tested. "Automated" remediation emits ready-to-apply commands; "Guided" means the fix needs operator input.

| Vendor | Platform | Adapter | Remediation |
| :--- | :--- | :--- | :---: |
| A10 Networks | ACOS | `a10_acos` | Automated |
| Alcatel-Lucent | OmniSwitch AOS | `alcatel_aos` | Guided |
| Arista | EOS | `arista_eos` | Automated |
| AWS | Security Groups | `aws_security_group` | Guided |
| Microsoft Azure | NSG | `azure_nsg` | Guided |
| Barracuda | CloudGen Firewall | `barracuda_cloudgen` | Guided |
| Cato Networks | SASE | `cato_networks` | Guided |
| Check Point | Gaia | `checkpoint_gaia` | Automated |
| Cisco | ASA | `cisco_asa` | Guided |
| Cisco | IOS / IOS-XE | `cisco_ios` | Automated |
| Extreme Networks | EXOS | `extreme_exos` | Automated |
| F5 | BIG-IP TMOS | `f5_bigip_tmos` | Guided |
| Forcepoint | NGFW | `forcepoint_ngfw` | Guided |
| Fortinet | FortiOS | `fortinet_fortios` | Automated |
| Hillstone | StoneOS | `hillstone_stoneos` | Automated |
| HPE Aruba | ArubaOS-Switch | `hpe_aruba` | Guided |
| HPE Aruba | AOS-CX | `hpe_aruba_aos_cx` | Automated |
| Huawei | VRP | `huawei_vrp` | Automated |
| Juniper | Junos | `juniper_junos` | Automated |
| MikroTik | RouterOS | `mikrotik_routeros` | Automated |
| Netgate | pfSense | `netgate_pfsense` | Guided |
| Nokia | SR OS | `nokia_sros` | Automated |
| Palo Alto Networks | PAN-OS | `paloalto_panos` | Guided |
| Ruckus (Brocade) | FastIron | `ruckus_fastiron` | Automated |
| Sangfor | NGAF | `sangfor_ngaf` | Guided |
| SONiC | `config_db.json` | `sonic` | Automated |
| SonicWall | SonicOS | `sonicwall_sonicos` | Automated |
| Sophos | SFOS | `sophos_sfos` | Automated |
| Stormshield | SNS | `stormshield_sns` | Automated |
| Ubiquiti | EdgeOS | `ubiquiti_edgeos` | Automated |
| Versa Networks | VOS | `versa_versos` | Guided |
| WatchGuard | Fireware | `watchguard_fireware` | Automated |
| Zscaler | ZIA | `zscaler_zia` | Guided |
| Zscaler | ZPA | `zscaler_zpa` | Guided |

An optional LLM fallback (`--allow-llm`) exists for unsupported vendors; it needs network access and is off by default.

---

## 🔒 Offline Operation

ConfigIQ is designed to run without network access:

1. **Network guard:** with `--offline`, the CLI replaces `socket.socket` for the duration of the audit, so any outbound connection raises a `RuntimeError`.
2. **Local knowledge base:** compliance rules are loaded from a local SQLite knowledge base (`knowledge.db`); nothing is fetched at runtime.
3. **Local ML:** the NLP and anomaly-detection models run locally with scikit-learn. No cloud LLM is used unless you opt in with `--allow-llm`.
4. **Credential sanitization:** with `--sanitize`, secrets, password hashes, private keys, and SNMP communities are redacted before analysis.

---

## 🔬 Verification & Benchmarks

| Metric | Scope | Result | Method |
| :--- | :--- | :---: | :--- |
| **Automated test suite** | `tests/` (parsers, engine, NLP, web) | **2,374 passed, 7 skipped, 0 failed** (local run, 2026-11-27) | Pytest; see [CI](https://github.com/Sivaguru-2008/network-compliance/actions/workflows/ci.yml) |
| **Port fidelity (zkNetAudit)** | 5,548 configs (26 real backbone + 5,522 synthetic), Cisco IOS & Junos | **68,445 / 68,445 verdicts agree** | Python auditor vs. Rust zkVM guest (same author, same spec) |
| **Field-level observations** | Baseline fields over the same corpus | **84,240 / 84,240 match** | Field-by-field differential comparison |
| **Mutation testing** | 325 compliance-sensitive mutants | **325 / 325 detected** | 0 false PASS |
| **AST oracle** | 353 decided verdicts | **97.5% agree** | CiscoConfParse2; 0 false PASS |
| **Batfish oracle** | 374 decided verdicts (IOS 215, Junos 159) | **372 / 374 agree (99.5%)** | Raw Batfish exports; both differences in one Junos file (see paper) |
| **Live device probes** | FRRouting 10.5 (emulated NOS) | **14 probes, 0 false assurance** | Behavioral probing |
| **Information leakage** | Binary verdict disclosure | **≤ 1 bit per query (worst case)** | Quantitative information flow |
| **Proof size** | RISC Zero succinct receipt | **~223 KB** | Constant size; composite receipts grow with segments |

Limitations, stated plainly:
* The zkVM port covers **Cisco IOS and Junos only**, not all 34 platforms.
* Port fidelity shows the Rust and Python implementations agree. Both come from the same author and spec, so it cannot catch spec errors; mutation testing and the external oracles address that.
* TPM attestation was tested with **swtpm** (software TPM), not hardware.
* zkNetAudit proves what the configuration text says, not how the device's hardware actually forwards traffic.
* Arista cEOS probe results from an earlier draft were found to be hardcoded and have been withdrawn ([`results/invalid/`](research/zk-compliance/results/invalid/)); no vendor-image probes are claimed.

---

## 🚀 Quick Start

### 1. Installation

```bash
git clone https://github.com/Sivaguru-2008/network-compliance.git
cd network-compliance

python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS

pip install -r requirements.txt
pip install -r requirements-web.txt   # web dashboard
pip install -r requirements-pdf.txt   # PDF reports
```

### 2. Audit a Single Configuration

```bash
python -m auditor samples/insecure_ios.conf --framework CIS --offline
```

*The vendor is auto-detected; use `--vendor` to override.*

### 3. Audit a Directory

```bash
python -m auditor --bulk samples/configs/ \
    --framework CIS --framework NIST_800_53 --framework STIG \
    --inventory-out reports/inventory.json --offline
```

### 4. Launch the Web Dashboard

```bash
uvicorn auditor.web.app:app --host 127.0.0.1 --port 8000 --reload
```
Open **`http://localhost:8000`** for:
* **Upload:** drag-and-drop configurations with auto-detection.
* **Sample lab:** preloaded configurations (Cisco, Junos, FortiOS, Arista, SONiC).
* **Findings:** rule results with expandable line-level evidence.
* **Remediation:** copy-paste remediation commands.
* **PDF export:** compliance assessment reports.

### 5. Run the Tests

```bash
python -m pytest
```

---

## 📂 Repository Layout

```
.
├── auditor/                     # ConfigIQ auditing engine
│   ├── parsers/                 # Vendor parsers (34 platform adapters)
│   ├── models/                  # SecurityBaselineModel, rule & result models
│   ├── engine/                  # Three-valued compliance evaluator
│   ├── rules/                   # CIS, NIST 800-53, DISA STIG, ISO 27001 rules
│   ├── identity/                # Vendor and platform auto-detection
│   ├── anomaly/                 # ML anomaly & drift detection
│   ├── report/                  # Terminal, JSON, and PDF reports
│   └── web/                     # FastAPI backend & web dashboard
├── nlp_pipeline/                # NLP policy extraction & QA engine
├── research/
│   ├── audits/                  # Superseded audit drafts (kept for the record)
│   └── zk-compliance/           # RISC Zero guest, Rust no_std auditor, paper sources
├── tdsc_source/                 # TDSC paper LaTeX source
├── tdsc_submission/             # TDSC submission package (not yet submitted)
├── evaluation/                  # Benchmarks, 34-platform audit, result bundles
├── dataset/                     # Public reference configs & vendor documents
├── docs/                        # Guides, presentations, screenshots
├── samples/                     # Sample network configurations
├── scripts/                     # Utilities, E2E browser tests, slide builders
├── tests/                       # Pytest suite
├── docker-compose.batfish.yml   # Batfish container for the oracle study
├── REPRODUCIBILITY.md           # Reproduction guide
├── reproduce.sh                 # Reproduction script
└── CITATION.cff                 # Citation metadata
```

---

## 📑 Research

* **Paper:** *"Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration"*
* **Status:** being prepared for submission to IEEE TDSC; not yet submitted or peer reviewed.
* **Reproducibility:** see [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md).
* **Earlier audit drafts:** [`research/audits/`](research/audits/) holds pre-revision drafts kept for the record; they are marked superseded and some of their numbers are withdrawn.
* **Citation:** see [`CITATION.cff`](CITATION.cff) and [`CITING.md`](CITING.md).

---

## 🏁 Smart India Hackathon

* **Event:** Smart India Hackathon 2026
* **Problem Statement:** SIH26155 (*Multi-Vendor Network Security Compliance Auditor*)

---

## 📄 License

Licensed under the **Apache License 2.0**; see [LICENSE](LICENSE).
