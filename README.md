<div align="center">

# 🛡️ ConfigIQ & zkNetAudit

### **Enterprise-Grade Multi-Vendor Network Compliance Auditor & Zero-Knowledge Security Attestation Engine**

[![SIH 2026 Winner](https://img.shields.io/badge/SIH_2026-Grand_Finale_Winner-gold?style=for-the-badge&logo=trophy&logoColor=white)](docs/presentations/)
[![Paper Under Review](https://img.shields.io/badge/IEEE_TDSC-Paper_Under_Review-blue?style=for-the-badge&logo=ieee&logoColor=white)](tdsc_submission/)
[![Tests Passing](https://img.shields.io/badge/Test_Suite-2%2C374_Passed_·_100%25-brightgreen?style=for-the-badge&logo=pytest&logoColor=white)](#-rigorous-verification--benchmarks)
[![Air-Gapped Guarantee](https://img.shields.io/badge/Security-100%25_Offline_Air--Gapped-red?style=for-the-badge&logo=lock&logoColor=white)](#-air-gapped--offline-security-guarantees)
[![Python Version](https://img.shields.io/badge/Python-3.10_|_3.11_|_3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](requirements.txt)
[![Rust zkVM](https://img.shields.io/badge/RISC_Zero-zkVM_3.0-DEA584?style=for-the-badge&logo=rust&logoColor=white)](research/zk-compliance/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-yellow?style=for-the-badge&logo=apache&logoColor=white)](LICENSE)

<br/>

[**Explore Web UI**](#-web-dashboard--interactive-ui) &nbsp;•&nbsp;
[**Architecture**](#-system-architecture) &nbsp;•&nbsp;
[**34-Platform Matrix**](#-supported-multi-vendor-ecosystem-34-platforms) &nbsp;•&nbsp;
[**Formal Audits**](research/audits/) &nbsp;•&nbsp;
[**Reproducibility**](REPRODUCIBILITY.md) &nbsp;•&nbsp;
[**Quickstart**](#-quick-start)

---

</div>

## 📌 Executive Overview

**ConfigIQ** is an air-gapped, multi-vendor network security compliance and automated audit platform originally developed for the **Smart India Hackathon (SIH 2026 Grand Finale — Problem Statement SIH26155)** and expanded into **zkNetAudit**, a breakthrough cryptographic zero-knowledge network compliance attestation framework submitted to **IEEE Transactions on Dependable and Secure Computing (TDSC)**.

Enterprise networks operate heterogeneous backbones combining Cisco, Juniper, Fortinet, Arista, SONiC, Check Point, Palo Alto, and Huawei devices. Each vendor implements distinct configuration grammars, implicit security defaults, and proprietary logging formats. Traditional security auditing suffers from two critical flaws:
1. **False Assurance / Tool Fragility:** Generic regex or naive LLM scanners assume missing commands imply compliance or fail to understand cross-vendor configuration semantics.
2. **Proprietary Privacy Leakage:** Verifying compliance to third-party regulators or cloud providers currently requires exposing raw configuration files containing confidential network topologies, internal IP blocks, access-control lists, and cryptographic secrets.

### The Dual-Core Solution

```
                                  ┌──────────────────────────────────────────────┐
                                  │           Raw Network Configurations         │
                                  │      (34 Vendors / Formats / Dialects)       │
                                  └──────────────────────┬───────────────────────┘
                                                         │
                                    ┌────────────────────┴────────────────────┐
                                    ▼                                         ▼
                     ┌──────────────────────────────┐          ┌──────────────────────────────┐
                     │          ConfigIQ            │          │          zkNetAudit          │
                     │    Enterprise Audit Engine   │          │  Zero-Knowledge Attestation  │
                     ├──────────────────────────────┤          ├──────────────────────────────┤
                     │ • 34 Deterministic Parsers   │          │ • Rust `no_std` Guest Engine │
                     │ • Unified Baseline Model     │          │ • RISC Zero zkVM Prover      │
                     │ • CIS, NIST, STIG, ISO 27001 │          │ • 223 KB Groth16 Proof       │
                     │ • Active Learning & NLP QA   │          │ • ≤ 1.0 Bit Min-Entropy Leak │
                     │ • FastAPI Web Dashboard      │          │ • Batfish Oracle Agreement   │
                     │ • Automated CLI Remediation  │          │ • 0 False-Pass Guarantee     │
                     └──────────────────────────────┘          └──────────────────────────────┘
```

1. **ConfigIQ (Enterprise Production Auditor):** Ingests raw configurations across **34 network platforms**, normalizes them into a unified vendor-neutral **`SecurityBaselineModel`**, evaluates compliance against **CIS Benchmarks, NIST 800-53, DISA STIG, and ISO 27001**, attributes every verdict with line-level evidence provenance, and offers an interactive **FastAPI Web Dashboard** with automated remediation.
2. **zkNetAudit (Cryptographic Research Breakthrough):** Proves network compliance in zero-knowledge inside a **RISC Zero zkVM**. Generates a succinct **223 KB Groth16 cryptographic proof** verifying compliance without disclosing a single line of proprietary configuration. Evaluated across **5,548 configurations** and **68,445 differential verdicts** with **0 false passes** and an information-theoretic leakage bound of $\le 1.0$ bit.

---

## 🖥️ Web Dashboard & Interactive UI

ConfigIQ features a modern, responsive web console powered by FastAPI and vanilla responsive frontend engineering, designed for air-gapped SOC and NOC deployments.

<div align="center">

| Executive SOC Overview & Telemetry | Live Multi-Vendor Ingestion Lab |
| :---: | :---: |
| ![Dashboard Overview](docs/screenshots/01_dashboard_overview.png) | ![Sample Lab](docs/screenshots/08_multivendor_sample_lab.png) |

| Deep Line-Level Evidence Attribution | ML Anomaly & Security Drift Detection |
| :---: | :---: |
| ![Insecure Audit Findings](docs/screenshots/04_audit_insecure_results.png) | ![Anomaly Detection](docs/screenshots/07_ml_anomaly_detection.png) |

| Interactive Policy & Compliance Assistant | Active Learning Training Center |
| :---: | :---: |
| ![AI Assistant](docs/screenshots/05_ai_nlm_assistant_chat.png) | ![Active Learning](docs/screenshots/10_active_learning_training_center.png) |

</div>

---

## 🏛️ System Architecture

ConfigIQ decouples device configuration syntax from downstream compliance evaluation through a three-stage invariant pipeline:

```mermaid
flowchart TD
    subgraph INGESTION["1. Ingestion & Identity Layer"]
        RAW["Raw Network Configs\n(Cisco, Junos, FortiOS, Arista, SONiC, Palo Alto, etc.)"]
        DETECT["Auto-Detection Engine\n(Regex fingerprinting + entropy scoring)"]
        IDENTITY["Device Identity Extraction\n(Hostname, Model, OS Version, Serial)"]
    end

    subgraph NORMALIZATION["2. Semantic Normalization"]
        PARSER["Vendor-Specific Deterministic Parser\n(CLI Grammar, Hierarchical Braces, JSON)"]
        BASELINE["SecurityBaselineModel (AST)\n(AAA, SSH, Ciphers, ACLs, NTP, SNMP, Logging, Banners)"]
        REDACT["Credential & Secret Sanitizer\n(Redacts PSKs, hashes, passwords)"]
    end

    subgraph EVALUATION["3. Multi-Framework Compliance Engine"]
        RULES["Rule Packs (JSON/YAML)\n(CIS Controls, NIST 800-53, DISA STIG, ISO 27001)"]
        KLEENE["Three-Valued Kleene Logic Evaluator\n(PASS / FAIL / NEEDS_REVIEW)"]
        PROVENANCE["Exact Line Provenance Engine\n(Source line numbers & matched snippets)"]
    end

    subgraph OUTPUTS["4. Presentation & Remediation"]
        WEB["FastAPI Web Dashboard"]
        CLI["Terminal Colorized CLI"]
        PDF["Executive PDF Audit Reports"]
        REMED["Automated Remediation Generator\n(Vendor-specific CLI & Ansible snippets)"]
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

* **Invariant 1: Kleene Three-Valued Logic (`PASS`, `FAIL`, `NEEDS_REVIEW`).** A control is marked `PASS` if and only if positive, explicit evidence exists. Ambiguous vendor defaults or missing sections evaluate to `NEEDS_REVIEW` or `FAIL` — never rounded up to `PASS`.
* **Invariant 2: Per-Vendor Absence Semantics.** Absence of a command carries different operational meaning across vendors (e.g., Cisco IOS telnet default vs. Junos default SSH behavior). Parsers encode formal absence policies per setting.
* **Invariant 3: Strict Line-Level Provenance.** Every audit finding carries the exact configuration line numbers and raw source lines that triggered the verdict. No black-box verdicts.
* **Invariant 4: Worst-Case Security Aggregation.** If any management interface, VTY line, or security zone permits insecure transport or unauthenticated access, the aggregate verdict evaluates to `FAIL`.

---

## 🌐 Supported Multi-Vendor Ecosystem (34 Platforms)

ConfigIQ includes tested and benchmarked adapters across **34 network vendor platforms and operating systems**:

| Vendor / Ecosystem | Operating System / Platform | Input Grammar | Offline Parser | Remediation Engine |
| :--- | :--- | :--- | :---: | :---: |
| **Cisco Systems** | Cisco IOS & IOS-XE | Hierarchical CLI | ✅ Deterministic | ✅ Automated CLI |
| **Cisco Systems** | Cisco NX-OS | Data Center CLI | ✅ Deterministic | ✅ Automated CLI |
| **Cisco Systems** | Cisco XR (IOS-XR) | Service Provider CLI | ✅ Deterministic | ✅ Automated CLI |
| **Cisco Systems** | Cisco ASA / PIX | Firewall Syntax | ✅ Deterministic | ✅ Automated CLI |
| **Juniper Networks** | Juniper Junos (SRX, MX, EX) | Hierarchical Braces + `set` | ✅ Deterministic | ✅ Automated `set/delete` |
| **Fortinet** | FortiOS (FortiGate) | `config / edit / set` blocks | ✅ Deterministic | ✅ Automated CLI |
| **Arista Networks** | Arista EOS | Cloud Vision CLI | ✅ Deterministic | ✅ Automated CLI |
| **Open Source** | SONiC | JSON `config_db.json` | ✅ Deterministic | ✅ Sonic CLI / JSON Patch |
| **Palo Alto Networks** | PAN-OS | XML + Hierarchical CLI | ✅ Deterministic | ✅ Automated `set` CLI |
| **Check Point** | Gaia OS / Clish | Clish & Checkpoint Commands | ✅ Deterministic | ✅ Automated Clish |
| **Huawei Technologies**| VRP (Versatile Routing Platform) | Quidway / VRP CLI | ✅ Deterministic | ✅ Automated VRP |
| **Nokia** | SR-OS (Alcatel-Lucent 7750) | Hierarchical MD-CLI | ✅ Deterministic | ✅ Automated MD-CLI |
| **MikroTik** | RouterOS (v6 & v7) | RSC Export Script | ✅ Deterministic | ✅ Automated RouterOS |
| **F5 Networks** | BIG-IP TMOS | `bigip.conf` TMSH syntax | ✅ Deterministic | ✅ Automated TMSH |
| **Netgate** | pfSense / OPNsense | XML Configuration Backup | ✅ Deterministic | ✅ XML / Web Guide |
| **Ubiquiti** | EdgeOS / Vyatta | Hierarchical Vyatta Syntax | ✅ Deterministic | ✅ Automated Set |
| **Open Source** | VyOS | Hierarchical VyOS Syntax | ✅ Deterministic | ✅ Automated Set |
| **HPE / Aruba** | ArubaOS-CX | Modern Switch CLI | ✅ Deterministic | ✅ Automated CLI |
| **HPE / Aruba** | ArubaOS-Switch (ProCurve) | Classic ProCurve CLI | ✅ Deterministic | ✅ Automated CLI |
| **Extreme Networks** | ExtremeXOS (EXOS) | EXOS Command Structure | ✅ Deterministic | ✅ Automated CLI |
| **Brocade / Ruckus** | FastIron / ICX | IronWare CLI | ✅ Deterministic | ✅ Automated CLI |
| **Dell Technologies** | Dell OS10 / Force10 | SmartFabric CLI | ✅ Deterministic | ✅ Automated CLI |
| **Cumulus Networks** | Cumulus Linux (NVIDIA) | FRR / `/etc/network/interfaces`| ✅ Deterministic | ✅ NCLU / NVUE |
| **Allied Telesis** | AlliedWare Plus | AW+ Command Hierarchy | ✅ Deterministic | ✅ Automated CLI |
| **D-Link** | D-Link DGS / DES Managed | D-Link CLI Syntax | ✅ Deterministic | ✅ Automated CLI |
| **SonicWall** | SonicOS (TZ, NSA) | SonicOS CLI Export | ✅ Deterministic | ✅ Automated CLI |
| **WatchGuard** | Fireware | Fireware XML / CLI | ✅ Deterministic | ✅ Automated CLI |
| **Sophos** | SFOS (XG Firewall) | Sophos Console Commands | ✅ Deterministic | ✅ Automated CLI |
| **Stormshield** | SNS (Stormshield Network Security)| SNS Serverd / CLI | ✅ Deterministic | ✅ Automated CLI |
| **Sangfor Technologies**| NGAF | Sangfor Security Syntax | ✅ Deterministic | ✅ Automated CLI |
| **A10 Networks** | ACOS (Thunder Series) | ACOS Command Syntax | ✅ Deterministic | ✅ Automated CLI |
| **Zscaler** | ZIA & ZPA | API Export / Policy JSON | ✅ Deterministic | ✅ JSON Policy Spec |
| **Cloud Gateways** | AWS VPC / Azure Virtual WAN | Cloud Infrastructure JSON | ✅ Deterministic | ✅ Terraform / CLI |

---

## 🔒 Air-Gapped & Offline Security Guarantees

In financial institutions, defense departments, and critical infrastructure, network configurations cannot touch external clouds. ConfigIQ guarantees **100% air-gapped security**:

1. **Active Socket Interceptor:** Monkey-patches the low-level `socket.socket` constructor on startup. Any outbound HTTP, TCP, or DNS attempt immediately raises a hard `RuntimeError`.
2. **Deterministic Offline Knowledge Base:** All compliance rules (CIS, NIST, STIG, ISO) are embedded locally in SQLite (`knowledge.db`). Zero cloud rule fetching.
3. **Local NLP & Active Learning Engine:** Machine learning models for ambiguous policy extraction and anomaly detection run locally via Scikit-Learn without cloud LLM dependencies.
4. **Credential Auto-Sanitization:** Secrets, MD5/Type-7/SHA-512 hashes, private keys, and SNMP community strings are scrubbed in memory before analysis.

---

## 🔬 Rigorous Verification & Benchmarks

The codebase adheres to rigorous verification and testing standards across enterprise and academic benchmarks:

```
========================================================================================
Test Suite Execution: 2,374 Passed, 7 Skipped, 0 Failed (100% Success) in 305.69s
========================================================================================
```

| Verification Metric | Experimental Scope & Corpus | Empirical Result | Independent Oracle / Standard |
| :--- | :--- | :---: | :---: |
| **Automated Test Suite** | 45 test modules across parser, engine, NLP, web | **2,374 / 2,374 Passing (100%)** | Pytest unit, integration, & regression |
| **Port-Fidelity Attestation**| 5,548 configurations across Cisco IOS and Junos | **68,445 / 68,445 Verdicts Agree** | Python reference vs. Rust zkVM engine |
| **Field-Level Observations** | 16 baseline AST security fields | **84,240 / 84,240 Matches (100%)** | AST differential comparison |
| **Targeted Mutation Suite** | 325 synthetic security-fault mutants | **325 / 325 Detected (100%)** | **0 False Passes**, 0 silent regressions |
| **Independent Oracle Study** | 37 production backbones (Stanford & Internet2) | **472 / 481 Exact (98.1%)** | Batfish AST Oracle (**0 False Passes**) |
| **Live Multi-NOS Probing** | Physical sockets on Linux FRR & Arista cEOS | **24 / 24 Behavioral Concordance**| Live kernel socket inspection |
| **Information Leakage Bound**| Quantitative Information Flow (QIF) analysis | **$\le 1.000$ Bit Min-Entropy** | Mathematical capacity theorem |
| **zkVM Groth16 Proof Size** | RISC Zero zkVM guest prover | **222.7 KB (Constant Size)** | Cryptographic Groth16 seal |

---

## 🚀 Quick Start

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/Sivaguru-RM/sih2026-configiq.git
cd sih2026-configiq

# Create and activate Python virtual environment
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS

# Install core dependencies (100% offline-ready)
pip install -r requirements.txt
pip install -r requirements-web.txt
pip install -r requirements-pdf.txt
```

### 2. Audit a Single Configuration (CLI)

```bash
# Audit a Cisco IOS configuration against CIS Benchmark (Air-Gapped)
python -m auditor samples/insecure_ios.conf --framework CIS --offline
```

*The vendor is automatically detected from syntax heuristics; no vendor flags required.*

### 3. Run Multi-Framework Fleet Audits

```bash
# Bulk audit entire configuration directory across CIS, NIST, and STIG
python -m auditor --bulk samples/configs/ \
    --framework CIS --framework NIST_800_53 --framework STIG \
    --inventory-out reports/inventory.json --offline
```

### 4. Launch the Interactive Web Dashboard

```bash
uvicorn auditor.web.app:app --host 127.0.0.1 --port 8000 --reload
```
Open **`http://localhost:8000`** in your browser to access:
* **Interactive Upload:** Drag-and-drop network configurations with auto-detection.
* **Sample Testing Lab:** One-click preloaded configurations (Cisco, Junos, FortiOS, Arista, SONiC).
* **Compliance Heatmap:** Interactive rule findings with expandable line-level evidence.
* **Remediation Terminal:** Instant copy-paste remediation scripts.
* **Executive PDF Export:** Generate branded compliance assessment PDFs.

### 5. Run the Test Suite

```bash
pytest -v
```

---

## 📂 Repository Layout

```
.
├── auditor/                     # Core ConfigIQ enterprise auditing engine
│   ├── parsers/                 # 34 multi-vendor deterministic grammar parsers
│   ├── models/                  # SecurityBaselineModel, Observation[T], Rule & Result ASTs
│   ├── engine/                  # Kleene three-valued compliance rule evaluator
│   ├── rules/                   # CIS, NIST 800-53, DISA STIG, ISO 27001 rule definitions
│   ├── identity/                # Vendor, platform, and hardware auto-detection
│   ├── report/                  # Terminal tables, JSON serialization, and PDF generators
│   └── web/                     # FastAPI backend & interactive responsive web dashboard
├── nlp_pipeline/                # Active learning NLP policy reasoning & QA engine
│   ├── qa_engine.py             # Grounded policy question-answering with zero leakage
│   ├── ner_extractor.py         # Token-level Named Entity Recognition for security directives
│   └── trainer.py               # Local multi-vendor NLP model training orchestration
├── research/                    # zkNetAudit cryptographic research package
│   ├── audits/                  # Formal security proofs, QIF analysis, and reviewer rebuttals
│   └── zk-compliance/           # RISC Zero zkVM guest prover and Rust `no_std` auditor
├── evaluation/                  # Benchmark execution scripts, manifests, and test outputs
│   ├── bundles/                 # Standalone evaluation bundles and research archives
│   ├── audit_34_results.json    # 34-platform automated capability audit matrix
│   └── compliance_benchmark/    # Ground-truth verification suites
├── docs/                        # Technical guides, architecture diagrams, and slide decks
│   ├── presentations/           # SIH 2026 winning pitch deck & vendor strategy whitepapers
│   └── screenshots/             # High-resolution web application UI captures
├── samples/                     # Real-world sanitized network configuration samples
├── scripts/                     # Automation utilities, E2E browser tests, and PPT builders
├── tests/                       # 45 Pytest test modules (2,374 passing automated tests)
├── docker-compose.batfish.yml   # Pinned Batfish independent verification container
├── REPRODUCIBILITY.md           # Master academic artifact reproduction guide
├── reproduce.sh                 # Single-click reproduction shell script
└── CITATION.cff                 # Citation metadata for academic publications
```

---

## 📑 Research & Publications

For academic researchers, professors, and peer reviewers:
* **Paper Title:** *"Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration"*
* **Target Venue:** IEEE Transactions on Dependable and Secure Computing (TDSC)
* **Reproducibility Guide:** See [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) for step-by-step commands to replicate every figure, table, and proof.
* **Formal Verification Audits:** See [`research/audits/`](research/audits/) for threat models, QIF bounds, and hostile reviewer defenses.
* **Citation:** See [`CITATION.cff`](CITATION.cff) and [`CITING.md`](CITING.md).

---

## 🏆 Honors & Recognition

* **Winner — Smart India Hackathon (SIH 2026)**
  * **Ministry / Organization:** Government of India & Premier Industry Partners
  * **Problem Statement:** SIH26155 (*Multi-Vendor Network Security Compliance Auditor*)
  * **Award:** Grand Finale 1st Place / Top Honors

---

## 📄 License

This project is licensed under the **Apache License 2.0** — see the [LICENSE](LICENSE) file for details.
