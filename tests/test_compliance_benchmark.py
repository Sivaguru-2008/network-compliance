"""Automated Regression Tests for the Controlled Compliance Evaluation Benchmark.

Verifies:
1. Ground truth manifest schema and completeness across all 13 security rules.
2. Full evaluation of independently labeled COMPLIANT, VIOLATION, and UNKNOWN/ABSENT cases.
3. Cryptographic integrity and zero mutation to 26 REAL_PRODUCTION source files.
4. Precision, Recall, F1, and confusion matrix calculations.
5. Remediation loop validation on controlled violation cases (automated and interactive required).
"""

import json
from pathlib import Path
import pytest

from auditor.pipeline import parse_config, select_parser, evaluate
from evaluation.compliance_benchmark.runner import run_benchmark, apply_remediation_to_text


BENCHMARK_DIR = Path("evaluation/compliance_benchmark")
GROUND_TRUTH_PATH = BENCHMARK_DIR / "ground_truth.json"


@pytest.fixture(scope="module")
def benchmark_results():
    return run_benchmark()


def test_ground_truth_manifest_structure():
    assert GROUND_TRUTH_PATH.is_file()
    with open(GROUND_TRUTH_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data["total_cases"] >= 60
    assert len(data["rules_covered"]) == 13
    assert len(data["cases"]) == data["total_cases"]

    required_keys = [
        "case_id",
        "target_rule",
        "vendor",
        "platform",
        "filename",
        "local_path",
        "case_type",
        "mutation_applied",
        "expected_status",
        "remediation_testable",
    ]

    for case in data["cases"]:
        for k in required_keys:
            assert k in case, f"Case {case.get('case_id')} missing key '{k}'"
        assert case["expected_status"] in ("PASS", "FAIL", "NEEDS_REVIEW")
        assert Path(case["local_path"]).is_file(), f"Case file {case['local_path']} missing"


def test_real_production_source_configs_unmodified():
    """Ensure benchmark uses separate evaluation files and never modifies 26 real production configs."""
    with open("dataset/manifest.json", "r", encoding="utf-8") as f:
        manifest = json.load(f)

    real_prod = manifest["categories"]["REAL_PRODUCTION"]
    assert len(real_prod) == 26

    import hashlib
    for entry in real_prod:
        p = Path(entry["local_path"])
        assert p.is_file()
        actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        assert actual_sha == entry["sha256"], f"REAL_PRODUCTION file {p} modified!"


def test_confusion_matrix_and_metrics(benchmark_results):
    summary = benchmark_results["benchmark_summary"]
    micro = summary["micro_metrics"]
    macro = summary["macro_metrics"]

    assert micro["fp"] == 0, f"False positives detected: {micro['fp']}"
    assert micro["fn"] == 0, f"False negatives detected: {micro['fn']}"
    assert micro["tp"] >= 26
    assert micro["tn"] >= 26
    assert micro["nr_correct"] >= 7
    assert micro["accuracy"] == 1.0
    assert micro["precision"] == 1.0
    assert micro["recall"] == 1.0
    assert micro["f1"] == 1.0
    assert micro["false_positive_rate"] == 0.0
    assert micro["false_negative_rate"] == 0.0

    assert macro["precision"] == 1.0
    assert macro["recall"] == 1.0
    assert macro["f1"] == 1.0
    assert macro["accuracy"] == 1.0


@pytest.mark.parametrize("rule_id", [
    "aaa_enabled",
    "secure_vty_transport",
    "vty_idle_timeout",
    "enable_secret_encrypted",
    "no_default_snmp_community",
    "http_server_disabled",
    "ssh_version_2",
    "logging_enabled",
    "management_acl",
    "login_banner",
    "password_min_length",
    "ntp_configured",
    "no_write_snmp_community",
])
def test_per_rule_compliance_accuracy(benchmark_results, rule_id):
    rule_metrics = benchmark_results["per_rule_metrics"][rule_id]
    assert rule_metrics["fp"] == 0, f"Rule {rule_id} has FP={rule_metrics['fp']}"
    assert rule_metrics["fn"] == 0, f"Rule {rule_id} has FN={rule_metrics['fn']}"
    assert rule_metrics["nr_incorrect"] == 0, f"Rule {rule_id} has incorrect NR={rule_metrics['nr_incorrect']}"
    assert rule_metrics["accuracy"] == 1.0


def test_remediation_pipeline_executes_on_violations(benchmark_results):
    summary = benchmark_results["benchmark_summary"]
    micro = summary["micro_metrics"]
    assert micro["remediation_attempted"] >= 26
    assert micro["remediation_automated_passed"] >= 20
    assert micro["remediation_interactive_required"] >= 5
    assert (micro["remediation_automated_passed"] + micro["remediation_interactive_required"]) == micro["remediation_attempted"]
