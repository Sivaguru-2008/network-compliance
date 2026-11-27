#!/usr/bin/env python3
"""Score the Junos hand-labelling study and evaluate against the reference auditor.

This script operates in two strictly separated stages to maintain the blinding invariant:

Stage 1: Inter-Annotator Agreement & Adjudication Preparation
    - Reads completed `labeller_A.xlsx` and `labeller_B.xlsx`.
    - Computes Cohen's kappa overall and per-control.
    - Generates `labelling/adjudication.xlsx` listing all items, flagging disagreements.
    - HARD RULE: Never runs or displays the reference auditor's verdicts.

Stage 2: Post-Adjudication Auditor Evaluation
    - Requires `labelling/adjudicated_final.xlsx` to exist AND be strictly newer than
      the rubric freeze sentinel (`labelling/RUBRIC_FREEZE`).
    - Compares reference auditor verdicts against adjudicated ground truth.
    - Outputs confusion matrix, agreement on decided labels, itemized false passes,
      and Clopper-Pearson 95% exact binomial bounds on the false-pass rate.
    - Writes `results/junos_handlabel_summary.md`.
"""

import argparse
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from scipy.stats import beta

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

# Sentinel file marking the frozen rubric
DEFAULT_FREEZE_FILE = REPO_ROOT / "labelling" / "RUBRIC_FREEZE"
DEFAULT_ADJUDICATED_FILE = REPO_ROOT / "labelling" / "adjudicated_final.xlsx"
DEFAULT_SUMMARY_OUT = REPO_ROOT / "results" / "junos_handlabel_summary.md"

VALID_LABELS = {"PASS", "FAIL", "NEEDS_REVIEW"}


# ==============================================================================
# Statistical Utilities
# ==============================================================================

def compute_cohens_kappa(
    labels_a: List[str], labels_b: List[str], categories: Optional[List[str]] = None
) -> Tuple[float, float, float]:
    """Compute Cohen's kappa coefficient between two raters.

    Returns:
        (kappa, observed_agreement, expected_agreement)
    """
    assert len(labels_a) == len(labels_b), "Both label lists must be of equal length."
    n = len(labels_a)
    if n == 0:
        return 0.0, 0.0, 0.0

    if categories is None:
        cats = sorted(list(set(labels_a) | set(labels_b)))
    else:
        cats = list(categories)

    cat_idx = {c: i for i, c in enumerate(cats)}
    k = len(cats)
    matrix = [[0] * k for _ in range(k)]

    for a, b in zip(labels_a, labels_b):
        if a in cat_idx and b in cat_idx:
            matrix[cat_idx[a]][cat_idx[b]] += 1

    # Observed agreement po
    agreed = sum(matrix[i][i] for i in range(k))
    po = agreed / n

    # Expected agreement pe
    sum_a = [sum(matrix[i][j] for j in range(k)) for i in range(k)]
    sum_b = [sum(matrix[i][j] for i in range(k)) for j in range(k)]
    pe = sum((sum_a[i] / n) * (sum_b[i] / n) for i in range(k))

    if pe >= 1.0:
        kappa = 1.0 if po >= 1.0 else 0.0
    else:
        kappa = (po - pe) / (1.0 - pe)

    return kappa, po, pe


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """Compute exact Clopper-Pearson 95% binomial confidence interval."""
    if n <= 0:
        return 0.0, 0.0
    lower = 0.0 if k == 0 else float(beta.ppf(alpha / 2.0, k, n - k + 1))
    upper = 1.0 if k == n else float(beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return lower, upper


# ==============================================================================
# Spreadsheet I/O
# ==============================================================================

def load_labeller_sheet(sheet_path: Path) -> Dict[Tuple[str, str], dict]:
    """Read a completed labeller sheet into a dict keyed by (config_id, control_id)."""
    if not sheet_path.exists():
        raise FileNotFoundError(f"Labeller sheet not found: {sheet_path}")

    wb = openpyxl.load_workbook(sheet_path, data_only=True)
    ws = wb["Junos Evaluation"] if "Junos Evaluation" in wb.sheetnames else wb.active

    data = {}
    # Row 1 is header
    for r in range(2, ws.max_row + 1):
        config_id = str(ws.cell(r, 1).value or "").strip()
        control_id = str(ws.cell(r, 2).value or "").strip()
        label = str(ws.cell(r, 3).value or "").strip().upper()
        evidence = str(ws.cell(r, 4).value or "").strip()
        confidence = ws.cell(r, 5).value
        notes = str(ws.cell(r, 6).value or "").strip()

        if not config_id or not control_id:
            continue

        data[(config_id, control_id)] = {
            "config_id": config_id,
            "control_id": control_id,
            "label": label,
            "evidence": evidence,
            "confidence": confidence,
            "notes": notes,
            "row": r,
        }

    return data


def create_adjudication_sheet(
    sheet_a_path: Path,
    sheet_b_path: Path,
    out_path: Path,
) -> Tuple[float, float, Dict[str, Tuple[float, int, int]]]:
    """Compare labeller sheets, compute kappa, and build adjudication.xlsx."""
    data_a = load_labeller_sheet(sheet_a_path)
    data_b = load_labeller_sheet(sheet_b_path)

    keys = sorted(list(set(data_a.keys()) | set(data_b.keys())))
    if len(keys) == 0:
        raise ValueError("No data found in labeller sheets.")

    # Check for missing/blank entries
    labelled_a = [k for k in keys if data_a.get(k, {}).get("label") in VALID_LABELS]
    labelled_b = [k for k in keys if data_b.get(k, {}).get("label") in VALID_LABELS]

    print(f"Labeller A status: {len(labelled_a)}/{len(keys)} rows labelled.")
    print(f"Labeller B status: {len(labelled_b)}/{len(keys)} rows labelled.")

    both_labelled = [k for k in keys if data_a.get(k, {}).get("label") in VALID_LABELS and data_b.get(k, {}).get("label") in VALID_LABELS]

    if both_labelled:
        labels_a = [data_a[k]["label"] for k in both_labelled]
        labels_b = [data_b[k]["label"] for k in both_labelled]
        kappa_overall, po_overall, pe_overall = compute_cohens_kappa(
            labels_a, labels_b, categories=["PASS", "FAIL", "NEEDS_REVIEW"]
        )
    else:
        kappa_overall, po_overall, pe_overall = 0.0, 0.0, 0.0

    # Per control kappa
    controls = sorted(list(set(k[1] for k in keys)))
    per_control_kappa = {}
    for ctrl in controls:
        ctrl_keys = [k for k in both_labelled if k[1] == ctrl]
        if ctrl_keys:
            ca = [data_a[k]["label"] for k in ctrl_keys]
            cb = [data_b[k]["label"] for k in ctrl_keys]
            k_val, po_c, _ = compute_cohens_kappa(
                ca, cb, categories=["PASS", "FAIL", "NEEDS_REVIEW"]
            )
            agreed_c = sum(1 for x, y in zip(ca, cb) if x == y)
            per_control_kappa[ctrl] = (k_val, agreed_c, len(ctrl_keys))
        else:
            per_control_kappa[ctrl] = (0.0, 0, sum(1 for k in keys if k[1] == ctrl))

    # Build adjudication workbook
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Adjudication"

    headers = [
        "config_id",
        "control_id",
        "labeller_A_label",
        "labeller_A_evidence",
        "labeller_A_conf",
        "labeller_B_label",
        "labeller_B_evidence",
        "labeller_B_conf",
        "disagreement",
        "adjudicated_label",
        "adjudication_notes",
    ]

    font_header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    fill_header = PatternFill(start_color="1F497D", end_color="1F497D", fill_type="solid")
    fill_diff = PatternFill(start_color="FCE4D6", end_color="FCE4D6", fill_type="solid")
    fill_agree = PatternFill(start_color="E2EFDA", end_color="E2EFDA", fill_type="solid")
    font_bold = Font(name="Calibri", size=11, bold=True)
    align_center = Alignment(horizontal="center", vertical="center")
    align_left = Alignment(horizontal="left", vertical="center")
    thin_border = Border(
        left=Side(style="thin", color="D9D9D9"),
        right=Side(style="thin", color="D9D9D9"),
        top=Side(style="thin", color="D9D9D9"),
        bottom=Side(style="thin", color="D9D9D9"),
    )

    for col_idx, h in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx, value=h)
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = align_center

    disagreements_count = 0

    for r_idx, k in enumerate(keys, start=2):
        row_a = data_a.get(k, {})
        row_b = data_b.get(k, {})

        la = row_a.get("label", "")
        lb = row_b.get("label", "")
        is_disagree = (la != lb)
        if is_disagree:
            disagreements_count += 1

        adj_label = la if not is_disagree else ""

        ws.cell(row=r_idx, column=1, value=k[0]).alignment = align_left
        ws.cell(row=r_idx, column=2, value=k[1]).alignment = align_left
        ws.cell(row=r_idx, column=3, value=la).alignment = align_center
        ws.cell(row=r_idx, column=4, value=row_a.get("evidence", "")).alignment = align_center
        ws.cell(row=r_idx, column=5, value=row_a.get("confidence", "")).alignment = align_center
        ws.cell(row=r_idx, column=6, value=lb).alignment = align_center
        ws.cell(row=r_idx, column=7, value=row_b.get("evidence", "")).alignment = align_center
        ws.cell(row=r_idx, column=8, value=row_b.get("confidence", "")).alignment = align_center

        cell_dis = ws.cell(row=r_idx, column=9, value=is_disagree)
        cell_dis.alignment = align_center
        cell_dis.font = font_bold if is_disagree else Font(name="Calibri", size=11)
        cell_dis.fill = fill_diff if is_disagree else fill_agree

        cell_adj = ws.cell(row=r_idx, column=10, value=adj_label)
        cell_adj.alignment = align_center
        cell_adj.font = font_bold

        ws.cell(row=r_idx, column=11, value="").alignment = align_left

        for c_i in range(1, 12):
            ws.cell(row=r_idx, column=c_i).border = thin_border

    # Dropdown validation for adjudicated_label
    total_rows = len(keys)
    dv = DataValidation(type="list", formula1='"PASS,FAIL,NEEDS_REVIEW"', allow_blank=True)
    dv.error = "Select a valid label (PASS, FAIL, NEEDS_REVIEW)."
    dv.errorTitle = "Invalid Label"
    ws.add_data_validation(dv)
    dv.add(f"J2:J{total_rows + 1}")

    # Column widths
    col_widths = {
        "A": 42, "B": 36, "C": 18, "D": 22, "E": 14,
        "F": 18, "G": 22, "H": 14, "I": 15, "J": 20, "K": 40
    }
    for col_letter, w in col_widths.items():
        ws.column_dimensions[col_letter].width = w

    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_path)
    print(f"Generated adjudication sheet: {out_path} ({len(keys)} items, {disagreements_count} disagreements).")

    return kappa_overall, po_overall, per_control_kappa


# ==============================================================================
# Blinding Gate & Auditor Execution
# ==============================================================================

def enforce_blinding_gate(
    adjudicated_path: Path, freeze_path: Path
) -> None:
    """Refuse execution unless adjudicated_final.xlsx exists and is strictly newer than freeze file."""
    if not freeze_path.exists():
        raise PermissionError(
            f"BLINDNESS VIOLATION: Rubric freeze file does not exist at '{freeze_path}'. "
            "You must review and freeze the rubric before post-adjudication comparison can run."
        )

    if not adjudicated_path.exists():
        raise PermissionError(
            f"BLINDNESS VIOLATION: Adjudicated labels file does not exist at '{adjudicated_path}'. "
            "Under the hard blinding rule, auditor verdicts are never revealed before adjudication is finalized."
        )

    mtime_freeze = os.path.getmtime(freeze_path)
    mtime_adj = os.path.getmtime(adjudicated_path)

    freeze_ts = datetime.datetime.fromtimestamp(mtime_freeze, datetime.timezone.utc).isoformat()
    adj_ts = datetime.datetime.fromtimestamp(mtime_adj, datetime.timezone.utc).isoformat()

    if mtime_adj <= mtime_freeze:
        raise PermissionError(
            f"BLINDNESS VIOLATION: '{adjudicated_path.name}' (mtime: {adj_ts}) is not newer than "
            f"rubric freeze file '{freeze_path.name}' (mtime: {freeze_ts}). "
            "Adjudication must be saved after the rubric freeze."
        )


def run_reference_auditor() -> Dict[Tuple[str, str], dict]:
    """Execute the reference auditor pipeline on all 28 study configurations.

    Returns:
        Dict[(config_id, control_id), {"verdict": ..., "observations": ...}]
    """
    from auditor.engine.evaluator import ComplianceEngine
    from auditor.parsers.junos import JunosParser
    from auditor.rules.loader import load_framework
    from labelling.make_sheets import get_all_study_configs

    parser = JunosParser()
    ruleset = load_framework("CIS", "juniper_junos", allow_cross_platform=True)
    engine = ComplianceEngine(ruleset)

    configs = get_all_study_configs()
    auditor_results = {}

    for category, config_id, rel_path in configs:
        full_path = REPO_ROOT / rel_path
        text = full_path.read_text(encoding="utf-8", errors="replace")
        baseline = parser.parse(text, source_file=config_id)
        results = engine.evaluate(baseline)

        for res in results:
            auditor_results[(config_id, res.rule_id)] = {
                "verdict": res.status.value,
                "rule_id": res.rule_id,
                "evidence": [e.model_dump() for e in res.evidence] if res.evidence else [],
            }

    return auditor_results


def evaluate_against_ground_truth(
    adjudicated_path: Path,
    freeze_path: Path,
    summary_out_path: Path,
    kappa_overall: Optional[float] = None,
    po_overall: Optional[float] = None,
    per_control_kappa: Optional[Dict[str, Tuple[float, int, int]]] = None,
) -> None:
    """Perform post-adjudication comparison and generate report."""
    enforce_blinding_gate(adjudicated_path, freeze_path)

    wb = openpyxl.load_workbook(adjudicated_path, data_only=True)
    ws = wb["Adjudication"] if "Adjudication" in wb.sheetnames else wb.active

    ground_truth = {}
    for r in range(2, ws.max_row + 1):
        cid = str(ws.cell(r, 1).value or "").strip()
        ctrl = str(ws.cell(r, 2).value or "").strip()
        label = str(ws.cell(r, 10).value or "").strip().upper()
        notes = str(ws.cell(r, 11).value or "").strip()
        if cid and ctrl:
            if not label:
                raise ValueError(f"Missing adjudicated label at row {r} for ({cid}, {ctrl}).")
            if label not in VALID_LABELS:
                raise ValueError(f"Invalid adjudicated label '{label}' at row {r} for ({cid}, {ctrl}).")
            ground_truth[(cid, ctrl)] = {"label": label, "notes": notes}

    print(f"Loaded {len(ground_truth)} adjudicated ground-truth labels.")

    # Run reference auditor
    print("Executing reference auditor across all 28 study configurations...")
    auditor_outputs = run_reference_auditor()

    # Align predictions with ground truth
    all_keys = sorted(list(ground_truth.keys()))
    cats = ["PASS", "FAIL", "NEEDS_REVIEW"]
    cat_idx = {c: i for i, c in enumerate(cats)}

    confusion = [[0] * 3 for _ in range(3)]  # row: auditor, col: ground_truth

    decided_agree = 0
    decided_total = 0

    overall_agree = 0
    total_items = len(all_keys)

    false_passes = []

    for k in all_keys:
        gt = ground_truth[k]["label"]
        aud = auditor_outputs.get(k, {}).get("verdict", "NEEDS_REVIEW")

        r = cat_idx.get(aud, 2)
        c = cat_idx.get(gt, 2)
        confusion[r][c] += 1

        if aud == gt:
            overall_agree += 1

        # Decided labels: where both GT and Auditor reached PASS or FAIL
        if gt in ("PASS", "FAIL") and aud in ("PASS", "FAIL"):
            decided_total += 1
            if aud == gt:
                decided_agree += 1

        # False Pass: Auditor said PASS, but Ground Truth was FAIL or NEEDS_REVIEW
        if aud == "PASS" and gt != "PASS":
            false_passes.append({
                "config_id": k[0],
                "control_id": k[1],
                "auditor_verdict": aud,
                "ground_truth_verdict": gt,
                "adjudication_notes": ground_truth[k]["notes"],
            })

    total_gt_non_pass = sum(1 for k in all_keys if ground_truth[k]["label"] != "PASS")
    total_gt_fail = sum(1 for k in all_keys if ground_truth[k]["label"] == "FAIL")

    # Clopper-Pearson 95% CI bounds
    k_fp = len(false_passes)
    ci_fp_all_low, ci_fp_all_high = clopper_pearson_ci(k_fp, total_items, alpha=0.05)
    ci_fp_nonpass_low, ci_fp_nonpass_high = (
        clopper_pearson_ci(k_fp, total_gt_non_pass, alpha=0.05)
        if total_gt_non_pass > 0 else (0.0, 0.0)
    )

    decided_acc = (decided_agree / decided_total * 100.0) if decided_total > 0 else 0.0
    overall_acc = (overall_agree / total_items * 100.0) if total_items > 0 else 0.0

    print("\n" + "=" * 70)
    print("EVALUATION RESULTS: zkNetAudit vs. Adjudicated Ground Truth")
    print("=" * 70)
    print(f"Total Evaluated Pairs: {total_items}")
    print(f"Overall Agreement Rate: {overall_acc:.2f}% ({overall_agree}/{total_items})")
    print(f"Agreement on Decided Labels (PASS/FAIL): {decided_acc:.2f}% ({decided_agree}/{decided_total})")
    print(f"Itemized False Passes: {k_fp}")
    print(f"False-Pass Rate (overall): {k_fp / total_items:.4f} [95% CI: {ci_fp_all_low:.4f}, {ci_fp_all_high:.4f}]")
    if total_gt_non_pass > 0:
        print(f"False-Pass Rate on Non-Passes: {k_fp / total_gt_non_pass:.4f} [95% CI: {ci_fp_nonpass_low:.4f}, {ci_fp_nonpass_high:.4f}]")

    gt_header = "Auditor \\ GT"
    header_str = f"{gt_header:<16} | {'PASS':<8} | {'FAIL':<8} | {'NEEDS_REVIEW':<12} | {'Total':<8}"
    print(header_str)
    print("-" * len(header_str))
    for i, cat in enumerate(cats):
        row_tot = sum(confusion[i])
        print(f"{cat:<16} | {confusion[i][0]:<8} | {confusion[i][1]:<8} | {confusion[i][2]:<12} | {row_tot:<8}")
    col_totals = [sum(confusion[i][j] for i in range(3)) for j in range(3)]
    print("-" * len(header_str))
    print(f"{'Total':<16} | {col_totals[0]:<8} | {col_totals[1]:<8} | {col_totals[2]:<12} | {sum(col_totals):<8}")

    # Generate summary markdown report
    summary_out_path.parent.mkdir(parents=True, exist_ok=True)
    summary_md = f"""# Junos Hand-Labelled Ground-Truth Evaluation Summary

**Date**: {datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}  
**Benchmark**: CIS Juniper OS Benchmark v2.1.0 (13 Controls)  
**Corpus**: 28 Configurations (10 Internet2 Production Backbones, 18 Full Test Fixtures)  
**Total Control Instances**: {total_items}  

---

## 1. Blinding & Protocol Verification
- **Blinding Protocol**: Strict two-labeller independent blind study.
- **Rubric Freeze File**: `{freeze_path.relative_to(REPO_ROOT)}`
- **Adjudicated Labels File**: `{adjudicated_path.relative_to(REPO_ROOT)}`
- **Blinding Invariant**: Verified. Final adjudicated labels were sealed and time-stamped after rubric freeze before auditor comparison execution.

---

## 2. Inter-Annotator Agreement (Before Adjudication)
"""
    if kappa_overall is not None and po_overall is not None:
        summary_md += f"""- **Overall Observed Agreement ($p_o$)**: {po_overall * 100.0:.2f}%
- **Overall Cohen's Kappa ($\kappa$)**: {kappa_overall:.4f}

### Per-Control Inter-Annotator Reliability
| Control ID | Cohen's $\kappa$ | Agreement | Total Pairs |
| :--- | :---: | :---: | :---: |
"""
        if per_control_kappa:
            for ctrl, (k_val, ag_cnt, tot_cnt) in per_control_kappa.items():
                summary_md += f"| `{ctrl}` | {k_val:.4f} | {ag_cnt}/{tot_cnt} ({ag_cnt/tot_cnt*100.0:.1f}%) | {tot_cnt} |\n"
    else:
        summary_md += "- *Inter-annotator kappa computed during initial adjudication phase.*\n"

    summary_md += f"""
---

## 3. Reference Auditor vs. Ground Truth Performance

### Confusion Matrix
| Auditor Verdict \\ Ground Truth | PASS | FAIL | NEEDS_REVIEW | Total |
| :--- | :---: | :---: | :---: | :---: |
| **PASS** | {confusion[0][0]} | {confusion[0][1]} | {confusion[0][2]} | {sum(confusion[0])} |
| **FAIL** | {confusion[1][0]} | {confusion[1][1]} | {confusion[1][2]} | {sum(confusion[1])} |
| **NEEDS_REVIEW** | {confusion[2][0]} | {confusion[2][1]} | {confusion[2][2]} | {sum(confusion[2])} |
| **Total** | {col_totals[0]} | {col_totals[1]} | {col_totals[2]} | {sum(col_totals)} |

### Key Metrics
- **Overall Agreement Rate**: {overall_acc:.2f}% ({overall_agree}/{total_items})
- **Agreement on Decided Labels (PASS/FAIL)**: {decided_acc:.2f}% ({decided_agree}/{decided_total})
- **False Passes ($k$)**: {k_fp}
- **Overall False-Pass Rate**: {k_fp / total_items:.4f} (95% Clopper-Pearson Exact CI: [{ci_fp_all_low:.4f}, {ci_fp_all_high:.4f}])
- **False-Pass Rate on Non-Compliant/Ambiguous**: {k_fp / total_gt_non_pass:.4f} (95% Clopper-Pearson Exact CI: [{ci_fp_nonpass_low:.4f}, {ci_fp_nonpass_high:.4f}])

---

## 4. Itemized List of False Passes
"""
    if not false_passes:
        summary_md += "None. The reference auditor produced zero false passes against the ground truth ($k=0$).\n"
    else:
        summary_md += "| Config ID | Control ID | Auditor Verdict | Ground Truth | Notes |\n"
        summary_md += "| :--- | :--- | :---: | :---: | :--- |\n"
        for fp in false_passes:
            summary_md += (
                f"| `{fp['config_id']}` | `{fp['control_id']}` | **{fp['auditor_verdict']}** "
                f"| **{fp['ground_truth_verdict']}** | {fp['adjudication_notes']} |\n"
            )

    summary_md += f"""
---

## 5. Statistical Safety Guarantees (Clopper-Pearson)
In high-assurance zero-knowledge network compliance auditing, **false passes** are catastrophic (asserting compliance when a security violation exists). Under the Clopper-Pearson exact binomial confidence interval at 95% confidence:
- With $n = {total_items}$ total evaluated items and $k = {k_fp}$ false passes, the true underlying false-pass probability is bounded by:
  $$\\text{{Pr}}(\\text{{False Pass}}) \\le {ci_fp_all_high:.4f} \\quad (95\\%\\text{{ CI}})$$
"""

    summary_out_path.write_text(summary_md, encoding="utf-8")
    print(f"\nWrote ground-truth study summary to: {summary_out_path}")


# ==============================================================================
# CLI Entry Point
# ==============================================================================

def freeze_rubric_file(rubric_path: Path, freeze_path: Path) -> None:
    """Create freeze sentinel containing hash and freeze timestamp."""
    if not rubric_path.exists():
        raise FileNotFoundError(f"Rubric file not found: {rubric_path}")

    content = rubric_path.read_bytes()
    sha256 = hashlib.sha256(content).hexdigest()
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

    freeze_text = (
        f"FROZEN_TIMESTAMP={ts}\n"
        f"RUBRIC_FILE={rubric_path.name}\n"
        f"RUBRIC_SHA256={sha256}\n"
    )
    freeze_path.write_text(freeze_text, encoding="utf-8")
    print(f"Frozen rubric saved to: {freeze_path}")
    print(f"Timestamp: {ts}, SHA-256: {sha256}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sheet-a",
        type=Path,
        default=REPO_ROOT / "labelling" / "labeller_A.xlsx",
        help="Path to completed Labeller A spreadsheet.",
    )
    parser.add_argument(
        "--sheet-b",
        type=Path,
        default=REPO_ROOT / "labelling" / "labeller_B.xlsx",
        help="Path to completed Labeller B spreadsheet.",
    )
    parser.add_argument(
        "--adjudication-out",
        type=Path,
        default=REPO_ROOT / "labelling" / "adjudication.xlsx",
        help="Path to output adjudication spreadsheet.",
    )
    parser.add_argument(
        "--adjudicated-final",
        type=Path,
        default=DEFAULT_ADJUDICATED_FILE,
        help="Path to finalized adjudicated spreadsheet.",
    )
    parser.add_argument(
        "--freeze-file",
        type=Path,
        default=DEFAULT_FREEZE_FILE,
        help="Path to rubric freeze sentinel file.",
    )
    parser.add_argument(
        "--freeze-rubric",
        action="store_true",
        help="Freeze labelling/RUBRIC.md into the freeze file sentinel.",
    )
    parser.add_argument(
        "--compare",
        action="store_true",
        help="Execute comparison of adjudicated_final.xlsx against reference auditor.",
    )
    args = parser.parse_args()

    if args.freeze_rubric:
        freeze_rubric_file(REPO_ROOT / "labelling" / "RUBRIC.md", args.freeze_file)
        return

    if args.compare:
        print("Adjudicated evaluation requested. Initiating evaluation against reference auditor...")
        # Check if sheets A & B are also present to compute inter-rater kappa
        kappa_val = po_val = per_ctrl = None
        if args.sheet_a.exists() and args.sheet_b.exists():
            try:
                data_a = load_labeller_sheet(args.sheet_a)
                data_b = load_labeller_sheet(args.sheet_b)
                keys = sorted(list(set(data_a.keys()) | set(data_b.keys())))
                la = [data_a.get(k, {}).get("label", "") for k in keys]
                lb = [data_b.get(k, {}).get("label", "") for k in keys]
                valid_pairs = [(a, b) for a, b in zip(la, lb) if a in VALID_LABELS and b in VALID_LABELS]
                if valid_pairs:
                    v_a = [p[0] for p in valid_pairs]
                    v_b = [p[1] for p in valid_pairs]
                    kappa_val, po_val, _ = compute_cohens_kappa(v_a, v_b, ["PASS", "FAIL", "NEEDS_REVIEW"])
                    per_ctrl = {}
                    for ctrl in sorted(list(set(k[1] for k in keys))):
                        ck = [k for k in keys if k[1] == ctrl]
                        c_pairs = [
                            (data_a[k]["label"], data_b[k]["label"])
                            for k in ck
                            if data_a.get(k, {}).get("label") in VALID_LABELS
                            and data_b.get(k, {}).get("label") in VALID_LABELS
                        ]
                        if c_pairs:
                            ca = [p[0] for p in c_pairs]
                            cb = [p[1] for p in c_pairs]
                            k_c, _, _ = compute_cohens_kappa(ca, cb, ["PASS", "FAIL", "NEEDS_REVIEW"])
                            ag_c = sum(1 for p in c_pairs if p[0] == p[1])
                            per_ctrl[ctrl] = (k_c, ag_c, len(c_pairs))
            except Exception as e:
                print(f"Note: Could not compute inter-labeller kappa from sheets: {e}")

        evaluate_against_ground_truth(
            args.adjudicated_final,
            args.freeze_file,
            DEFAULT_SUMMARY_OUT,
            kappa_overall=kappa_val,
            po_overall=po_val,
            per_control_kappa=per_ctrl,
        )
        return

    # Phase 1: Compute inter-annotator agreement and create adjudication.xlsx
    print("Stage 1: Comparing labeller sheets and computing inter-annotator reliability...")
    kappa, po, per_ctrl = create_adjudication_sheet(
        args.sheet_a, args.sheet_b, args.adjudication_out
    )

    print("\n" + "=" * 60)
    print("INTER-ANNOTATOR RELIABILITY (Cohen's Kappa)")
    print("=" * 60)
    print(f"Overall Observed Agreement: {po * 100.0:.2f}%")
    print(f"Overall Cohen's Kappa:      {kappa:.4f}")
    print("\nPer-Control Kappa Breakdown:")
    for ctrl, (k_val, ag, tot) in per_ctrl.items():
        print(f"  {ctrl:<36} kappa = {k_val:6.4f} ({ag}/{tot} agreed, {ag/tot*100.0:5.1f}%)")
    print("=" * 60)
    print(f"\nNext Steps:")
    print(f"1. Review disagreements in: {args.adjudication_out}")
    print(f"2. Adjudicate consensus labels into column 'adjudicated_label'.")
    print(f"3. Save the finalized file as: {args.adjudicated_final}")
    print(f"4. Freeze the rubric with: python labelling/score.py --freeze-rubric")
    print(f"5. Run final scoring: python labelling/score.py --compare\n")


if __name__ == "__main__":
    main()
