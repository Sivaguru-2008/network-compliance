# Presentations & Executive Briefings

This directory houses executive slide decks, presentation PDFs, and vendor documentation strategies created for **ConfigIQ** and **zkNetAudit**.

---

## 📊 Presentation Assets

1. **[`SIH2026_ConfigIQ_Winning_Finale_Presentation.pptx`](./SIH2026_ConfigIQ_Winning_Finale_Presentation.pptx)** / **[`.pdf`](./SIH2026_ConfigIQ_Winning_Finale_Presentation.pdf)**:
   * **Smart India Hackathon (SIH 2026) Grand Finale Winning Presentation**
   * Problem Statement: **SIH26155** (*Multi-Vendor Network Security Compliance Auditor*)
   * Includes:
     * Problem background: Heterogeneous network syntax across modern multi-vendor backbones.
     * Core innovation: Unified `SecurityBaselineModel` & deterministic normalization.
     * Air-gapped offline operation: Zero cloud egress, zero data leakage.
     * Active Learning & NLP Policy Engine: Intelligent policy querying & automatic rule suggestion.
     * Live demo walkthrough, enterprise compliance heatmaps, and automated remediation.

2. **[`Network_Compliance_Vendor_Documentation_Strategy.pdf`](./Network_Compliance_Vendor_Documentation_Strategy.pdf)**:
   * Strategic Whitepaper detailing the multi-vendor ingestion grammar across 34 network platforms, including Cisco IOS/IOS-XE, Juniper Junos, Fortinet FortiOS, Arista EOS, and SONiC.

---

## 🛠 Script Automation

The slide decks can be regenerated or customized using the automation scripts in [`scripts/`](../../scripts/):
* `scripts/build_ppt.py`: Generates the automated executive presentation deck using `python-pptx`.
* `scripts/generate_ppt.py`: Programmatically renders slide elements, benchmark figures, and architectural charts.
