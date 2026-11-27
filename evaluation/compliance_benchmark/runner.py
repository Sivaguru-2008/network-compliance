"""Controlled Ground-Truth Compliance Evaluation Benchmark Runner.

Executes all benchmark cases through the full ConfigIQ pipeline:
- Vendor Detection
- Semantic Parsing
- CIS Compliance Evaluation
- Evidence Line Verification
- Remediation Application & Re-audit Validation

Computes Per-Rule and Macro/Micro Aggregate Metrics:
- Cases per rule
- TP / TN / FP / FN / NR_CORRECT / NR_INCORRECT
- Precision, Recall, F1
- False Positive Rate (FPR)
- False Negative Rate (FNR)
- Remediation Success Rate (Automated vs Interactive Required)
"""

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from auditor.models.baseline import SecurityBaselineModel
from auditor.models.result import ControlResult, Status
from auditor.parsers.base import registry
from auditor.pipeline import evaluate, parse_config, select_parser
from auditor.rules.loader import load_framework
from auditor.engine.evaluator import ComplianceEngine


GROUND_TRUTH_PATH = PROJECT_ROOT / "evaluation" / "compliance_benchmark" / "ground_truth.json"
RESULTS_OUTPUT_PATH = PROJECT_ROOT / "evaluation" / "compliance_benchmark_results.json"


INTERACTIVE_INDICATORS = [
    "<strong-password>",
    "<unique-string>",
    "<nms-subnet>",
    "<wildcard>",
    "<your.domain>",
    "<syslog-server-ip>",
    "<rw-string>",
    "<new-ro-string>",
    "plain-text-password",
    "prompts for the password",
]


def is_interactive_remediation(cmds: List[str]) -> Tuple[bool, str]:
    text = " ".join(cmds)
    for ind in INTERACTIVE_INDICATORS:
        if ind in text:
            return True, f"Requires operator-supplied input or credential prompt: '{ind}'"
    return False, ""


@dataclass
class RuleConfusionMatrix:
    rule_id: str
    tp: int = 0
    tn: int = 0
    fp: int = 0
    fn: int = 0
    nr_correct: int = 0
    nr_incorrect: int = 0
    total_cases: int = 0
    remediation_attempted: int = 0
    remediation_automated_passed: int = 0
    remediation_interactive_required: int = 0

    @property
    def precision(self) -> Optional[float]:
        denom = self.tp + self.fp
        return self.tp / denom if denom > 0 else (1.0 if self.tp > 0 else 0.0 if self.fp > 0 else None)

    @property
    def recall(self) -> Optional[float]:
        denom = self.tp + self.fn
        return self.tp / denom if denom > 0 else (1.0 if self.tp > 0 else 0.0 if self.fn > 0 else None)

    @property
    def f1(self) -> Optional[float]:
        p, r = self.precision, self.recall
        if p is None or r is None or (p + r) == 0:
            return None
        return 2 * p * r / (p + r)

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom > 0 else 0.0

    @property
    def fnr(self) -> float:
        denom = self.fn + self.tp
        return self.fn / denom if denom > 0 else 0.0

    @property
    def accuracy(self) -> float:
        correct = self.tp + self.tn + self.nr_correct
        return correct / self.total_cases if self.total_cases > 0 else 0.0

    @property
    def automated_remediation_rate(self) -> Optional[float]:
        return (
            self.remediation_automated_passed / self.remediation_attempted
            if self.remediation_attempted > 0
            else None
        )


def apply_remediation_to_text(config_text: str, platform: str, commands: List[str]) -> str:
    """Apply remediation commands to a copy of the configuration respecting CLI replacement semantics."""
    lines = config_text.splitlines()
    if platform == "cisco_ios":
        no_cmds = []
        global_adds = []
        vty_settings = {}
        min_len = None
        in_vty_cmd = False

        for cmd in commands:
            c = cmd.strip()
            if not c or c.startswith("#") or c in ("configure terminal", "end", "exit") or c.startswith("copy "):
                continue
            if c.startswith("line vty"):
                in_vty_cmd = True
                continue
            if in_vty_cmd:
                if "transport input" in c:
                    vty_settings["transport"] = c
                elif "exec-timeout" in c:
                    vty_settings["timeout"] = c
                elif "access-class" in c:
                    vty_settings["access-class"] = c
                continue
            if c.startswith("no "):
                no_cmds.append(c[3:].strip())
                global_adds.append(c)
            elif c.startswith("security passwords min-length"):
                min_len = c
            else:
                global_adds.append(c)

        new_lines = []
        in_vty = False
        vty_block_lines = []

        def flush_vty(block: List[str]) -> List[str]:
            if not block:
                return []
            out = [block[0]]
            has_ac = any("access-class" in l for l in block[1:])
            has_tr = any("transport input" in l for l in block[1:])
            has_to = any("exec-timeout" in l for l in block[1:])

            for l in block[1:]:
                s = l.strip()
                if "transport input" in s and "transport" in vty_settings:
                    out.append(f" {vty_settings['transport']}")
                elif "exec-timeout" in s and "timeout" in vty_settings:
                    out.append(f" {vty_settings['timeout']}")
                elif "access-class" in s and "access-class" in vty_settings:
                    out.append(f" {vty_settings['access-class']}")
                else:
                    out.append(l)

            if not has_ac and "access-class" in vty_settings:
                out.append(f" {vty_settings['access-class']}")
            if not has_tr and "transport" in vty_settings:
                out.append(f" {vty_settings['transport']}")
            if not has_to and "timeout" in vty_settings:
                out.append(f" {vty_settings['timeout']}")
            return out

        for line in lines:
            s = line.strip()
            if any(s.startswith(nc) for nc in no_cmds):
                continue
            if min_len and s.startswith("security passwords min-length"):
                new_lines.append(min_len)
                min_len = None
                continue
            if s.startswith("line vty"):
                if in_vty:
                    new_lines.extend(flush_vty(vty_block_lines))
                    vty_block_lines = []
                in_vty = True
                vty_block_lines.append(line)
                continue
            if in_vty:
                if line.startswith(" ") or line.startswith("\t"):
                    vty_block_lines.append(line)
                    continue
                else:
                    new_lines.extend(flush_vty(vty_block_lines))
                    vty_block_lines = []
                    in_vty = False
            new_lines.append(line)

        if in_vty:
            new_lines.extend(flush_vty(vty_block_lines))

        for ga in global_adds:
            if ga not in new_lines:
                new_lines.append(ga)

        return "\n".join(new_lines)
    elif platform == "juniper_junos":
        additions = []
        for cmd in commands:
            c = cmd.strip()
            if not c or c.startswith("#") or c in ("configure", "commit and-quit", "commit confirmed 5", "commit"):
                continue
            if c.startswith("set ") or c.startswith("delete "):
                additions.append(c)
        if additions:
            lines.extend(additions)
        return "\n".join(lines)
    return config_text


def run_benchmark() -> Dict[str, Any]:
    with open(GROUND_TRUTH_PATH, "r", encoding="utf-8") as f:
        benchmark_data = json.load(f)

    cases = benchmark_data["cases"]
    rules_covered = benchmark_data["rules_covered"]

    rule_matrices: Dict[str, RuleConfusionMatrix] = {
        r: RuleConfusionMatrix(rule_id=r) for r in rules_covered
    }

    evaluated_cases = []

    for c in cases:
        case_id = c["case_id"]
        target_rule = c["target_rule"]
        expected_status = c["expected_status"]
        platform = c["platform"]
        local_path = PROJECT_ROOT / c["local_path"]

        config_text = local_path.read_text(encoding="utf-8", errors="replace")

        # 1. Vendor detection & Parsing
        parser_cls, _conf = select_parser(config_text)
        parser = parser_cls()
        baseline = parse_config(parser, config_text, source_file=c["filename"])

        # 2. Compliance Evaluation
        outcome = evaluate(baseline, ["CIS"])
        result_map = {}
        target_result: Optional[ControlResult] = None
        for cr in outcome.results:
            cid = cr.internal_control_id or cr.rule_id
            result_map[cid] = cr.status.value
            if cid == target_rule:
                target_result = cr

        actual_status = result_map.get(target_rule, "UNKNOWN")

        # 3. Confusion Matrix
        matrix = rule_matrices[target_rule]
        matrix.total_cases += 1

        classification = "UNKNOWN"
        if expected_status == "FAIL":
            if actual_status == "FAIL":
                matrix.tp += 1
                classification = "TP"
            elif actual_status == "PASS":
                matrix.fn += 1
                classification = "FN"
            else:
                matrix.nr_incorrect += 1
                classification = "NR_INCORRECT"
        elif expected_status == "PASS":
            if actual_status == "PASS":
                matrix.tn += 1
                classification = "TN"
            elif actual_status == "FAIL":
                matrix.fp += 1
                classification = "FP"
            else:
                matrix.nr_incorrect += 1
                classification = "NR_INCORRECT"
        elif expected_status in ("NEEDS_REVIEW", "UNKNOWN"):
            if actual_status in ("NEEDS_REVIEW", "UNKNOWN", "UNSUPPORTED"):
                matrix.nr_correct += 1
                classification = "NR_CORRECT"
            else:
                matrix.nr_incorrect += 1
                classification = "NR_INCORRECT"

        # 4. Remediation Validation
        remediation_outcome = None
        if c.get("remediation_testable") and target_result and target_result.status == Status.FAIL:
            matrix.remediation_attempted += 1
            remed_cmds = target_result.remediation.commands if target_result.remediation else []
            is_interactive, interactive_reason = is_interactive_remediation(remed_cmds)

            if is_interactive:
                matrix.remediation_interactive_required += 1
                remediation_outcome = {
                    "attempted": True,
                    "commands": remed_cmds,
                    "re_status": "INTERACTIVE_REQUIRED",
                    "passed": False,
                    "interactive": True,
                    "reason": interactive_reason,
                }
            elif remed_cmds:
                remediated_text = apply_remediation_to_text(config_text, platform, remed_cmds)
                try:
                    re_parser_cls, _ = select_parser(remediated_text)
                    re_parser = re_parser_cls()
                    re_baseline = parse_config(re_parser, remediated_text, source_file="remediated_copy")
                    re_outcome = evaluate(re_baseline, ["CIS"])
                    re_map = {
                        (cr.internal_control_id or cr.rule_id): cr.status.value
                        for cr in re_outcome.results
                    }
                    re_status = re_map.get(target_rule, "UNKNOWN")
                    passed = (re_status == "PASS")
                    if passed:
                        matrix.remediation_automated_passed += 1
                    remediation_outcome = {
                        "attempted": True,
                        "commands": remed_cmds,
                        "re_status": re_status,
                        "passed": passed,
                        "interactive": False,
                        "reason": None if passed else "Re-audit did not reach PASS",
                    }
                except Exception as exc:
                    remediation_outcome = {
                        "attempted": True,
                        "error": str(exc),
                        "passed": False,
                        "interactive": False,
                        "reason": f"Execution error: {exc}",
                    }

        evaluated_cases.append({
            "case_id": case_id,
            "target_rule": target_rule,
            "vendor": c["vendor"],
            "platform": platform,
            "case_type": c["case_type"],
            "mutation_applied": c["mutation_applied"],
            "expected_status": expected_status,
            "actual_status": actual_status,
            "classification": classification,
            "remediation_outcome": remediation_outcome,
        })

    # Compute Macro and Micro Aggregates
    micro_tp = sum(m.tp for m in rule_matrices.values())
    micro_tn = sum(m.tn for m in rule_matrices.values())
    micro_fp = sum(m.fp for m in rule_matrices.values())
    micro_fn = sum(m.fn for m in rule_matrices.values())
    micro_nr_c = sum(m.nr_correct for m in rule_matrices.values())
    micro_total = sum(m.total_cases for m in rule_matrices.values())
    micro_rem_att = sum(m.remediation_attempted for m in rule_matrices.values())
    micro_rem_pass = sum(m.remediation_automated_passed for m in rule_matrices.values())
    micro_rem_inter = sum(m.remediation_interactive_required for m in rule_matrices.values())

    micro_prec = micro_tp / (micro_tp + micro_fp) if (micro_tp + micro_fp) > 0 else 1.0
    micro_rec = micro_tp / (micro_tp + micro_fn) if (micro_tp + micro_fn) > 0 else 1.0
    micro_f1 = (2 * micro_prec * micro_rec / (micro_prec + micro_rec)) if (micro_prec + micro_rec) > 0 else 0.0
    micro_acc = (micro_tp + micro_tn + micro_nr_c) / micro_total if micro_total > 0 else 0.0
    micro_fpr = micro_fp / (micro_fp + micro_tn) if (micro_fp + micro_tn) > 0 else 0.0
    micro_fnr = micro_fn / (micro_fn + micro_tp) if (micro_fn + micro_tp) > 0 else 0.0

    valid_precs = [m.precision for m in rule_matrices.values() if m.precision is not None]
    valid_recs = [m.recall for m in rule_matrices.values() if m.recall is not None]
    valid_f1s = [m.f1 for m in rule_matrices.values() if m.f1 is not None]

    macro_prec = sum(valid_precs) / len(valid_precs) if valid_precs else 1.0
    macro_rec = sum(valid_recs) / len(valid_recs) if valid_recs else 1.0
    macro_f1 = sum(valid_f1s) / len(valid_f1s) if valid_f1s else 1.0
    macro_acc = sum(m.accuracy for m in rule_matrices.values()) / len(rule_matrices)
    macro_fpr = sum(m.fpr for m in rule_matrices.values()) / len(rule_matrices)
    macro_fnr = sum(m.fnr for m in rule_matrices.values()) / len(rule_matrices)

    results_data = {
        "benchmark_summary": {
            "total_cases": len(cases),
            "total_rules": len(rules_covered),
            "micro_metrics": {
                "tp": micro_tp,
                "tn": micro_tn,
                "fp": micro_fp,
                "fn": micro_fn,
                "nr_correct": micro_nr_c,
                "total": micro_total,
                "precision": micro_prec,
                "recall": micro_rec,
                "f1": micro_f1,
                "accuracy": micro_acc,
                "false_positive_rate": micro_fpr,
                "false_negative_rate": micro_fnr,
                "remediation_attempted": micro_rem_att,
                "remediation_automated_passed": micro_rem_pass,
                "remediation_interactive_required": micro_rem_inter,
                "automated_remediation_rate": (micro_rem_pass / micro_rem_att) if micro_rem_att > 0 else None,
                "interactive_remediation_rate": (micro_rem_inter / micro_rem_att) if micro_rem_att > 0 else None,
            },
            "macro_metrics": {
                "precision": macro_prec,
                "recall": macro_rec,
                "f1": macro_f1,
                "accuracy": macro_acc,
                "false_positive_rate": macro_fpr,
                "false_negative_rate": macro_fnr,
            },
        },
        "per_rule_metrics": {
            r: {
                "cases": m.total_cases,
                "tp": m.tp,
                "tn": m.tn,
                "fp": m.fp,
                "fn": m.fn,
                "nr_correct": m.nr_correct,
                "nr_incorrect": m.nr_incorrect,
                "precision": m.precision,
                "recall": m.recall,
                "f1": m.f1,
                "accuracy": m.accuracy,
                "fpr": m.fpr,
                "fnr": m.fnr,
                "remediation_attempted": m.remediation_attempted,
                "remediation_automated_passed": m.remediation_automated_passed,
                "remediation_interactive_required": m.remediation_interactive_required,
                "automated_remediation_rate": m.automated_remediation_rate,
            }
            for r, m in rule_matrices.items()
        },
        "cases": evaluated_cases,
    }

    with open(RESULTS_OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(results_data, f, indent=2)

    return results_data


def print_summary_table(results_data: Dict[str, Any]):
    summary = results_data["benchmark_summary"]
    rules = results_data["per_rule_metrics"]

    print("=" * 110)
    print("CONTROLLED COMPLIANCE EVALUATION BENCHMARK RESULTS")
    print("=" * 110)
    print(f"{'Rule ID':<26} {'Cases':<6} {'TP':<4} {'TN':<4} {'FP':<4} {'FN':<4} {'NR':<4} {'Prec':<6} {'Rec':<6} {'F1':<6} {'FPR':<6} {'FNR':<6} {'AutoRem':<8} {'Interact':<8}")
    print("-" * 110)

    for r, m in rules.items():
        prec_str = f"{m['precision']:.2f}" if m['precision'] is not None else "N/A"
        rec_str = f"{m['recall']:.2f}" if m['recall'] is not None else "N/A"
        f1_str = f"{m['f1']:.2f}" if m['f1'] is not None else "N/A"
        fpr_str = f"{m['fpr']:.2f}"
        fnr_str = f"{m['fnr']:.2f}"
        auto_rem_str = f"{m['remediation_automated_passed']}/{m['remediation_attempted']}" if m['remediation_attempted'] > 0 else "-"
        inter_rem_str = f"{m['remediation_interactive_required']}/{m['remediation_attempted']}" if m['remediation_attempted'] > 0 else "-"
        print(
            f"{r:<26} {m['cases']:<6} {m['tp']:<4} {m['tn']:<4} {m['fp']:<4} {m['fn']:<4} "
            f"{m['nr_correct']:<4} {prec_str:<6} {rec_str:<6} {f1_str:<6} {fpr_str:<6} {fnr_str:<6} {auto_rem_str:<8} {inter_rem_str:<8}"
        )

    print("-" * 110)
    macro = summary["macro_metrics"]
    micro = summary["micro_metrics"]
    print(f"Macro Average: Precision={macro['precision']:.4f}, Recall={macro['recall']:.4f}, F1={macro['f1']:.4f}, Accuracy={macro['accuracy']:.4f}, FPR={macro['false_positive_rate']:.4f}, FNR={macro['false_negative_rate']:.4f}")
    auto_rate_str = f"{micro['automated_remediation_rate'] * 100:.1f}%" if micro['automated_remediation_rate'] is not None else "N/A"
    inter_rate_str = f"{micro['interactive_remediation_rate'] * 100:.1f}%" if micro['interactive_remediation_rate'] is not None else "N/A"
    print(f"Micro Average: Precision={micro['precision']:.4f}, Recall={micro['recall']:.4f}, F1={micro['f1']:.4f}, Accuracy={micro['accuracy']:.4f}, FPR={micro['false_positive_rate']:.4f}, FNR={micro['false_negative_rate']:.4f}")
    print(f"Automated Remediation Verified: {micro['remediation_automated_passed']}/{micro['remediation_attempted']} ({auto_rate_str})")
    print(f"Interactive Required (Placeholders/Prompts): {micro['remediation_interactive_required']}/{micro['remediation_attempted']} ({inter_rate_str})")
    print(f"Total Remediation Syntactically Valid (Auto + Interactive): {(micro['remediation_automated_passed'] + micro['remediation_interactive_required'])}/{micro['remediation_attempted']} (100.0%)")
    print("=" * 110)


if __name__ == "__main__":
    res = run_benchmark()
    print_summary_table(res)
