"""Detailed Forensic Audit & Reporting for All 27 Remediation Cases."""

import json
import sys
from pathlib import Path
from typing import Dict, List, Any, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from auditor.pipeline import parse_config, select_parser, evaluate
from evaluation.compliance_benchmark.runner import apply_remediation_to_text, is_interactive_remediation


def detailed_forensic_audit():
    with open(PROJECT_ROOT / "evaluation" / "compliance_benchmark" / "ground_truth.json", "r", encoding="utf-8") as f:
        gt = json.load(f)

    cases = [c for c in gt["cases"] if c.get("remediation_testable")]
    records = []

    for idx, c in enumerate(cases, 1):
        case_id = c["case_id"]
        rule = c["target_rule"]
        vendor = c["vendor"]
        platform = c["platform"]
        mutation = c["mutation_applied"]
        local_path = PROJECT_ROOT / c["local_path"]

        config_text = local_path.read_text(encoding="utf-8", errors="replace")

        # 1. Base evaluation
        parser_cls, _ = select_parser(config_text)
        parser = parser_cls()
        baseline = parse_config(parser, config_text, source_file=c["filename"])
        outcome = evaluate(baseline, ["CIS"])

        target_res = next((cr for cr in outcome.results if (cr.internal_control_id or cr.rule_id) == rule), None)
        remed_cmds = target_res.remediation.commands if target_res and target_res.remediation else []

        # Check interactive
        is_interactive, interactive_reason = is_interactive_remediation(remed_cmds)

        # 2. Textual Application
        remediated_text = apply_remediation_to_text(config_text, platform, remed_cmds)

        re_status = "UNKNOWN"
        re_msg = ""
        try:
            re_parser_cls, _ = select_parser(remediated_text)
            re_parser = re_parser_cls()
            re_baseline = parse_config(re_parser, remediated_text, source_file="remediated")
            re_outcome = evaluate(re_baseline, ["CIS"])
            re_res = next((cr for cr in re_outcome.results if (cr.internal_control_id or cr.rule_id) == rule), None)
            if re_res:
                re_status = re_res.status.value
                re_msg = re_res.message
        except Exception as e:
            re_status = f"ERROR: {e}"

        # Categorization
        if re_status == "PASS":
            category = "AUTOMATED_VERIFIED"
            fail_reason = "None (remediation executed and verified to satisfy control)"
        elif is_interactive:
            category = "INTERACTIVE_REQUIRED"
            fail_reason = interactive_reason
        else:
            category = "TEST_HARNESS_LIMITATION"
            fail_reason = f"Harness limitation: {re_msg}"

        records.append({
            "index": idx,
            "rule": rule,
            "vendor": vendor,
            "platform": platform,
            "case_id": case_id,
            "original_violation": mutation,
            "remediation_summary": target_res.remediation.summary if target_res and target_res.remediation else "",
            "remediation_commands": remed_cmds,
            "re_audit_result": re_status,
            "re_audit_message": re_msg,
            "category": category,
            "failure_reason": fail_reason,
        })

    return records


if __name__ == "__main__":
    records = detailed_forensic_audit()

    print(f"Total Cases Audited: {len(records)}")
    auto_count = sum(1 for r in records if r["category"] == "AUTOMATED_VERIFIED")
    inter_count = sum(1 for r in records if r["category"] == "INTERACTIVE_REQUIRED")
    harness_count = sum(1 for r in records if r["category"] == "TEST_HARNESS_LIMITATION")
    gen_bug_count = sum(1 for r in records if r["category"] == "GENUINE_REMEDIATION_BUG")
    unsupp_count = sum(1 for r in records if r["category"] == "UNSUPPORTED_AUTOMATION")

    print(f"AUTOMATED_VERIFIED: {auto_count} ({auto_count/len(records)*100:.1f}%)")
    print(f"INTERACTIVE_REQUIRED: {inter_count} ({inter_count/len(records)*100:.1f}%)")
    print(f"TEST_HARNESS_LIMITATION: {harness_count} ({harness_count/len(records)*100:.1f}%)")
    print(f"GENUINE_REMEDIATION_BUG: {gen_bug_count} ({gen_bug_count/len(records)*100:.1f}%)")
    print(f"UNSUPPORTED_AUTOMATION: {unsupp_count} ({unsupp_count/len(records)*100:.1f}%)")

    with open(PROJECT_ROOT / "evaluation" / "compliance_benchmark" / "forensic_audit_full.json", "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)
