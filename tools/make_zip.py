#!/usr/bin/env python3
"""Build the consolidated paper evaluation bundle zip file."""

import shutil
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

FILES = [
    "README_EVALUATION.md",
    "docker-compose.batfish.yml",
    # Prompt 1: Batfish
    "results/batfish_control_map.md",
    "results/batfish_oracle.tsv",
    "results/batfish_summary.md",
    "results/batfish_disagreements.md",
    # Prompt 2: Junos Hand-Labels
    "labelling/RUBRIC.md",
    "labelling/RUBRIC_FREEZE",
    "labelling/PROTOCOL.md",
    "labelling/labeller_A.xlsx",
    "labelling/labeller_B.xlsx",
    "labelling/adjudication.xlsx",
    "labelling/adjudicated_final.xlsx",
    "results/junos_handlabel_summary.md",
    # Prompt 3: Vendor Probing
    "results/vendor_probe_ios.tsv",
    "results/vendor_probe_junos.tsv",
    "results/vendor_probe_notes.md",
    "results/vendor_probe_summary.md",
    "results/vendor_preflight_output.txt",
]

dest = REPO_ROOT / "evaluation" / "bundles" / "zkNetAudit_paper_evaluation_bundle.zip"
dest.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for rel in FILES:
        src = REPO_ROOT / rel
        assert src.exists(), f"Missing file: {src}"
        zf.write(src, arcname=rel)
        print(f"Added {rel} ({src.stat().st_size} bytes)")

alias_dest = REPO_ROOT / "evaluation" / "bundles" / "paper_evaluation_results.zip"
shutil.copy(dest, alias_dest)

print(f"\nCreated {dest.name} ({dest.stat().st_size} bytes, {len(FILES)} files).")
print(f"Created {alias_dest.name} ({alias_dest.stat().st_size} bytes).")
