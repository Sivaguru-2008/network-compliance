# ConfigIQ: System Architecture, Workflow Mechanics & End-to-End Documentation
**Smart India Hackathon (SIH 2026) Winning Cybersecurity Platform**

---

## 1. System Overview & Architectural Topology

ConfigIQ is an enterprise-grade, AI-powered network security and multi-vendor configuration compliance platform. It bridges the gap between high-level security policies (e.g. CIS Benchmarks, NIST 800-53, ISO 27001, STIG, PCI-DSS) and low-level heterogeneous network appliance configurations across **41 supported networking and firewall platforms**.

```mermaid
graph TD
    subgraph "Frontend Layer (Enterprise Dark UI)"
        UI[Executive Web Dashboard / SPA]
        AUDIT_V[Single Audit & 1-Click Presets]
        FLEET_V[Fleet Batch Processor]
        QA_V[NLM AI Grounded Assistant]
        NLP_V[NLP Policy Query Engine]
        ANOM_V[IsolationForest ML Anomaly Detector]
        LAB_V[Multi-Vendor Sample Lab]
        TRAIN_V[Active Learning Training Center]
    end

    subgraph "API & Orchestration Layer (FastAPI)"
        APP[FastAPI Web Server :8000]
        STORE[JobStore Session & Artifact Registry]
        PDF_GEN[ReportLab PDF Engine]
    end

    subgraph "AI & ML Intelligence Subsystems"
        QA_ENG[Grounded NLM Q&A Engine]
        NLP_PIPE[NLP Rule Synthesizer & Tokenizer]
        ISO_FOREST[IsolationForest Risk Scorer]
        ACTIVE_LEARN[Human-in-the-Loop Regex Synthesizer]
    end

    subgraph "Core Deterministic Engine"
        INGEST[Ingest Pipeline & File Normalizer]
        PARSER_REG[41 Multi-Vendor Parser Engines]
        BASELINE[SecurityBaseline Unified Model]
        RULE_ENGINE[CIS / STIG / NIST Evaluation Engine]
    end

    UI --> APP
    APP --> INGEST
    INGEST --> PARSER_REG
    PARSER_REG --> BASELINE
    BASELINE --> RULE_ENGINE
    RULE_ENGINE --> STORE
    STORE --> PDF_GEN

    QA_V --> QA_ENG
    NLP_V --> NLP_PIPE
    ANOM_V --> ISO_FOREST
    TRAIN_V --> ACTIVE_LEARN

    QA_ENG --> BASELINE
    NLP_PIPE --> RULE_ENGINE
    ISO_FOREST --> BASELINE
```

---

## 2. End-to-End Workflow Breakdown with Screen Visuals

### Workflow 1: Executive Dashboard & Telemetry
The Dashboard provides an aggregated posture view of audited assets, compliance rates across standard frameworks, risk severity distributions, vendor mix breakdown, top security violations, and recent audit execution history.

![Executive Dashboard Overview](screenshots/01_dashboard_overview.png)
![Populated Dashboard Posture](screenshots/13_dashboard_populated_telemetry.png)

#### Internal Mechanics:
1. **Telemetry Ingestion**: When the dashboard loads or when a new audit completes, `renderDashboard()` queries `/api/stats` and `/api/jobs`.
2. **Chart.js Virtualization**: Dynamic donut and horizontal bar charts render compliance scores per framework, risk severity distribution, and vendor distribution.
3. **Rollup Metrics**: Real-time aggregation tallies audited devices, pass/fail counts, and average risk rating.

---

### Workflow 2: Dual-Mode Single Device Audit
Engineers can either drag-and-drop raw configuration files (`.cfg`, `.conf`, `.ios`, `.xml`, `.rsc`, `.txt`) or paste raw configuration snippets with instant 1-click presets for Cisco IOS, Juniper Junos, Fortinet FortiOS, MikroTik RouterOS, and Palo Alto PAN-OS.

![Single Audit - File Upload Mode](screenshots/02_audit_file_upload_mode.png)
![Single Audit - Raw Paste & SIH Live Demo Presets](screenshots/03_audit_paste_presets_mode.png)

#### Step-by-Step Procedure:
1. **Input Staging**: The user selects a demo preset (e.g. *Insecure Cisco Branch*) or uploads a file.
2. **Framework Binding**: User selects benchmark suites (CIS Benchmark, NIST 800-53, STIG, etc.).
3. **Execution**: The request is posted to `/api/audit` or `/api/upload`.
4. **Parsing & Normalization**: The core engine identifies the vendor syntax via deterministic keyword scoring and regex extractors, generating a normalized `SecurityBaselineModel`.
5. **Rule Evaluation**: Every applicable control is evaluated against the baseline model, returning explicit verdicts: `PASS`, `FAIL`, or `NEEDS_REVIEW` along with exact file line evidence and remediation CLI commands.

![Insecure Cisco Branch Audit Results](screenshots/04_audit_insecure_results.png)
![Hardened Cisco Core Audit Results](screenshots/11_audit_hardened_clean_results.png)

---

### Workflow 3: Evidence-Grounded AI Security Assistant (NLM)
The AI Security Assistant allows network administrators and security auditors to ask arbitrary questions in natural language regarding the security posture of any audited device.

![AI Grounded Security Assistant (NLM)](screenshots/05_ai_nlm_assistant_chat.png)

#### Subsystem Architecture & Mechanics:
```mermaid
sequenceDiagram
    participant User as Auditor / User
    participant Frontend as NLM Chat Interface
    participant FastAPI as /api/qa Endpoint
    participant Engine as Grounded QA Engine
    participant Baseline as Device Baseline & Raw Config

    User->>Frontend: "Why is Telnet enabled and is SNMP community secure?"
    Frontend->>FastAPI: POST /api/qa { question, job_id, device_id }
    FastAPI->>Engine: answer_question(question, config_text, vendor)
    Engine->>Engine: Match security concept intents (Telnet, SNMP, SSH, AAA)
    Engine->>Baseline: Extract matched line citations & configuration values
    Engine->>Engine: Synthesize verdict, confidence score, reason & remediation
    Engine-->>FastAPI: QAResult(answer, confidence, evidence, reason)
    FastAPI-->>Frontend: JSON Response
    Frontend-->>User: Render verified verdict + exact line evidence citations
```

---

### Workflow 4: Natural Language Policy Query Engine
The NLP Query Engine allows organizations to enforce plain-English governance mandates without writing complex custom regexes or scripts.

![NLP Compliance Policy Query Engine](screenshots/06_nlp_policy_query_engine.png)

#### NLP Pipeline Mechanics:
1. **Tokenization & Normalization**: The user enters an organizational requirement:
   > *"All VTY lines must enforce SSH only and disallow plaintext telnet."*
2. **Intent Classification**: The engine detects action verbs (`enforce`, `prohibit`, `require`) and security parameters (`ssh`, `telnet`, `vty`).
3. **Rule Mapping**: The query matches canonical control rules: `secure_vty_transport`, `disable_telnet`, `password_encryption`.
4. **Fleet-Wide Evaluation**: If a `job_id` is supplied, the mapped rules are immediately evaluated against the device baselines, yielding immediate pass/fail counts.

---

### Workflow 5: Unsupervised ML Anomaly Detection & MITRE ATT&CK Mapping
In addition to static compliance rules, ConfigIQ runs an **IsolationForest machine learning model** and behavioral heuristics to detect dangerous outliers, zero-day misconfigurations, and lateral-movement risks.

![IsolationForest ML Anomaly Detection](screenshots/07_ml_anomaly_detection.png)

#### Features Detected & Mapped:
- **CWE-319 / MITRE T1040**: Cleartext Transmission of Sensitive Information (Telnet, HTTP server active).
- **CWE-287 / MITRE T1078**: Improper Authentication (No AAA, default enable passwords, weak hashing).
- **CWE-798 / MITRE T1552**: Hardcoded / Reversible Credentials (Type 7 / MD5 secrets).
- **CWE-778 / MITRE T1562.001**: Insufficient Logging (Syslog missing, local buffer disabled).

---

### Workflow 6: Multi-Vendor Sample Lab & Universal Vendor Matrix
ConfigIQ includes a pre-indexed corpus of **90 verified sample configurations across 41 platforms** (Cisco, Juniper, Fortinet, Palo Alto, MikroTik, Arista, Huawei, Nokia, AWS SG, Azure NSG).

![Multi-Vendor Sample Lab](screenshots/08_multivendor_sample_lab.png)
![Universal Vendor Support Matrix](screenshots/09_vendor_support_matrix.png)

---

### Workflow 7: Human-in-the-Loop Active Learning Training Center
When an unrecognized vendor configuration line is encountered, ConfigIQ routes the line to the Active Learning Training Center where administrators can approve AI-synthesized regex patterns and add them to the persistent `learned_mappings.jsonl` store.

![Active Learning Training Center](screenshots/10_active_learning_training_center.png)

---

### Workflow 8: Batch Fleet Auditing & Executive PDF Generation
The Fleet view enables batch uploading of entire enterprise networks with multi-threading, duplicate device deduplication, and exportable executive PDF audit reports.

![Batch Fleet Auditing View](screenshots/12_fleet_analysis_batch_view.png)

---

### Workflow 9: Historical Audit Replay & Full Assessment Inspection
The Audit History Drawer records every past audit session with rich device metadata, vendor identity, overall compliance scores, and pass/fail tallies. Clicking any historical audit immediately restores the complete operational context, loading the deep **Device Assessment view** with all compliance rules, line-by-line configuration evidence citations, remediation scripts, and publication-ready PDF download.

![Audit History Drawer with Rich Cards](screenshots/14_history_drawer_rich_cards.png)
![Historical Audit Loaded into Deep Assessment View](screenshots/15_historical_audit_assessment_view.png)

---

## 3. Comprehensive Verification Matrix

| Subsystem | Underlying Technology | Verified Status |
|-----------|-----------------------|-----------------|
| **Frontend UI** | HTML5, Modern CSS Grid/Flexbox, Vanilla JS, Chart.js | **100% Operational** |
| **Backend Framework** | FastAPI, Uvicorn, Pydantic v2, Starlette | **100% Operational** |
| **Parsing Engine** | 41 Platform Parsers (Deterministic + Hybrid Regex) | **100% Operational** |
| **Rule Evaluator** | CIS Benchmarks, NIST 800-53, STIG, PCI-DSS | **100% Operational** |
| **AI Q&A Assistant** | Grounded NLM Concept Matcher + Evidence Citation | **100% Operational** |
| **NLP Policy Engine** | Rule Intent Tokenizer & Synonym Expansion | **100% Operational** |
| **ML Anomaly Engine** | Scikit-Learn IsolationForest + CWE/MITRE ATT&CK | **100% Operational** |
| **Report Generator** | ReportLab Enterprise PDF Vector Renderer | **100% Operational** |
| **Active Learning** | Human-in-the-loop Regex Generator & Mapping Store | **100% Operational** |
