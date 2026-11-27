# Evaluation Suite & Benchmarking Results

This directory contains the automated evaluation benchmarks, real-world production test corpus results, and validation reports for **ConfigIQ** and **zkNetAudit**.

---

## 📁 Contents

* **`compliance_benchmark_results.json`**: Comprehensive benchmark results across CIS, NIST 800-53, DISA STIG, and ISO 27001 rulesets.
* **`audit_34_results.json`**: Full end-to-end audit evaluation across all 34 vendor adapters (ingestion, auto-detection, baseline normalization, finding generation, and remediation availability).
* **`e2e_results.json`** & **`unseen_e2e_results.json`**: End-to-end evaluation runs against unseen, wild network device configurations.
* **`supplementary_results.json`**: Extended supplementary test metrics and runtime performance profiles.
* **`e2e_real_production.py`**: Automated pipeline evaluating real production corpus configs against baseline ground truth.
* **`compliance_benchmark/`**: Detailed benchmark execution fixtures, test suites, and runners.
* **`bundles/`**: Compressed standalone evaluation archives (`zkNetAudit_paper_evaluation_bundle.zip`, `paper_evaluation_results.zip`, `labelling.zip`).

For independent oracle evaluation (Batfish), blind hand-labelling ground-truth studies, and multi-vendor behavioral probing, see [`README_EVALUATION.md`](../README_EVALUATION.md) and [`results/`](../results/).
