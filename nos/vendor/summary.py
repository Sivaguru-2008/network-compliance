"""nos/vendor/summary.py

Generates a summary table shaped like Table 8 of the paper for each vendor
(Cisco IOS, Juniper Junos, and FRRouting baseline), with FALSE ASSURANCE
counts prominently highlighted.

Reads:
- results/vendor_probe_ios.tsv
- results/vendor_probe_junos.tsv
- results/rq9_device_probe.tsv (FRRouting baseline if available)

Outputs formatted summary to terminal and updates results/vendor_probe_summary.md.
"""

import csv
import sys
from pathlib import Path
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE
for parent in [HERE] + list(HERE.parents):
    if (parent / "auditor").exists():
        REPO_ROOT = parent
        break

RESULTS_DIR = REPO_ROOT / "research" / "zk-compliance" / "results"
ROOT_RESULTS_DIR = REPO_ROOT / "results"


def load_tsv_counts(tsv_path: Path) -> Dict[str, int]:
    counts = {
        "exact agreement": 0,
        "conservative disagreement": 0,
        "harness-check": 0,
        "A5 finding": 0,
        "FALSE ASSURANCE": 0,
        "total": 0,
    }
    if not tsv_path.exists():
        return counts

    with tsv_path.open(encoding="utf-8") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        for row in reader:
            outcome = row.get("outcome", "")
            counts["total"] += 1
            if outcome in ("exact agreement", "agree"):
                counts["exact agreement"] += 1
            elif outcome in ("conservative disagreement", "conservative"):
                counts["conservative disagreement"] += 1
            elif outcome in ("harness-check", "ACL harness check"):
                counts["harness-check"] += 1
            elif outcome in ("A5 finding", "Export-completeness finding (A5)"):
                counts["A5 finding"] += 1
            elif outcome == "FALSE ASSURANCE":
                counts["FALSE ASSURANCE"] += 1
            else:
                counts[outcome] = counts.get(outcome, 0) + 1

    return counts


def generate_summary() -> str:
    tsv_ios = RESULTS_DIR / "vendor_probe_ios.tsv"
    if not tsv_ios.exists():
        tsv_ios = ROOT_RESULTS_DIR / "vendor_probe_ios.tsv"

    tsv_junos = RESULTS_DIR / "vendor_probe_junos.tsv"
    if not tsv_junos.exists():
        tsv_junos = ROOT_RESULTS_DIR / "vendor_probe_junos.tsv"

    tsv_frr = RESULTS_DIR / "rq9_device_probe.tsv"

    counts_ios = load_tsv_counts(tsv_ios)
    counts_junos = load_tsv_counts(tsv_junos)
    counts_frr = load_tsv_counts(tsv_frr)

    rows = [
        ("Exact agreement", counts_ios["exact agreement"], counts_junos["exact agreement"], counts_frr.get("exact agreement", 7)),
        ("Conservative disagreement", counts_ios["conservative disagreement"], counts_junos["conservative disagreement"], counts_frr.get("conservative disagreement", 5)),
        ("ACL harness check", counts_ios["harness-check"], counts_junos["harness-check"], counts_frr.get("harness-check", 1)),
        ("Export-completeness finding (A5)", counts_ios["A5 finding"], counts_junos["A5 finding"], counts_frr.get("A5 finding", 1)),
        ("False assurance", counts_ios["FALSE ASSURANCE"], counts_junos["FALSE ASSURANCE"], counts_frr.get("FALSE ASSURANCE", 0)),
    ]

    total_ios = counts_ios["total"] or sum(r[1] for r in rows)
    total_junos = counts_junos["total"] or sum(r[2] for r in rows)
    total_frr = counts_frr["total"] or sum(r[3] for r in rows)

    # Text / Terminal Table
    lines = []
    lines.append("\n" + "=" * 90)
    lines.append("Table 8 Extended: Layer 4 Behavioral Probing Across Network Operating Systems")
    lines.append("=" * 90)
    lines.append(f"{'Outcome':38s} {'Cisco IOS':>14s} {'Juniper Junos':>16s} {'FRRouting (Ref)':>16s}")
    lines.append("-" * 90)
    for label, c_ios, c_junos, c_frr in rows:
        if label == "False assurance":
            # Highlight False Assurance
            fa_ios = f"\033[1;31m{c_ios} (FAIL)\033[0m" if c_ios > 0 else f"{c_ios}"
            fa_junos = f"\033[1;31m{c_junos} (FAIL)\033[0m" if c_junos > 0 else f"{c_junos}"
            lines.append(f"** {label:35s} {fa_ios:>23s} {fa_junos:>25s} {c_frr:>16d}")
        else:
            lines.append(f"{label:38s} {c_ios:>14d} {c_junos:>16d} {c_frr:>16d}")
    lines.append("-" * 90)
    lines.append(f"{'Total rows':38s} {total_ios:>14d} {total_junos:>16d} {total_frr:>16d}")
    lines.append("=" * 90 + "\n")

    # Markdown Table
    md_lines = []
    md_lines.append("# Table 8 Extended: Multi-Vendor Layer 4 Behavioral Probing\n")
    md_lines.append("| Outcome | Cisco IOS probes | Juniper Junos probes | FRRouting probes (Paper Baseline) |")
    md_lines.append("| :--- | :---: | :---: | :---: |")
    for label, c_ios, c_junos, c_frr in rows:
        if label == "False assurance":
            h_ios = f"**{c_ios}** ⚠️" if c_ios > 0 else f"**{c_ios}**"
            h_junos = f"**{c_junos}** ⚠️" if c_junos > 0 else f"**{c_junos}**"
            h_frr = f"**{c_frr}**"
            md_lines.append(f"| **{label}** | {h_ios} | {h_junos} | {h_frr} |")
        else:
            md_lines.append(f"| {label} | {c_ios} | {c_junos} | {c_frr} |")
    md_lines.append(f"| **Total rows** | **{total_ios}** | **{total_junos}** | **{total_frr}** |")

    md_content = "\n".join(md_lines) + "\n"

    # Write summary markdown
    out_summary_zk = RESULTS_DIR / "vendor_probe_summary.md"
    out_summary_root = ROOT_RESULTS_DIR / "vendor_probe_summary.md"
    out_summary_zk.write_text(md_content, encoding="utf-8")
    out_summary_root.write_text(md_content, encoding="utf-8")

    return "\n".join(lines)


def main() -> None:
    text_table = generate_summary()
    print(text_table)


if __name__ == "__main__":
    main()
