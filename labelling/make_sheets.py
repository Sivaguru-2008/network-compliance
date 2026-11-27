#!/usr/bin/env python3
"""Generate blind labelling sheets and HTML viewers for the 13 Junos controls.

Study inputs:
- 10 Internet2 production Junos configurations (`dataset/real_world/juniper_junos/`)
- 18 Junos test fixtures (`configs/juniper_junos/`)

Outputs:
- Blank spreadsheets: `labelling/labeller_A.xlsx` and `labelling/labeller_B.xlsx`
  with rows = (config_id, control_id) shuffled per labeller using fixed recorded seeds.
  Columns: config_id, control_id, label, evidence_line_numbers, confidence, notes.
- Per-config HTML viewer in `labelling/viewer/` with line numbering for easy citation.

HARD RULES:
- Absolutely NO zkNetAudit verdicts, observed values, or reference outputs are included.
"""

import argparse
import html
import json
import os
import random
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

REPO_ROOT = Path(__file__).resolve().parents[1]

# The 13 Junos controls under evaluation
JUNOS_CONTROLS = [
    "CIS-JUNOS-AAA-CENTRALISED",
    "CIS-JUNOS-NO-CLEARTEXT-SERVICES",
    "CIS-JUNOS-IDLE-TIMEOUT",
    "CIS-JUNOS-ROOT-AUTH-HASHED",
    "CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY",
    "CIS-JUNOS-NO-JWEB-HTTP",
    "CIS-JUNOS-SSH-V2",
    "CIS-JUNOS-SYSLOG-DESTINATION",
    "CIS-JUNOS-MGMT-FILTER",
    "CIS-JUNOS-LOGIN-BANNER",
    "CIS-JUNOS-PASSWORD-MIN-LENGTH",
    "CIS-JUNOS-NTP-CONFIGURED",
    "CIS-JUNOS-SNMP-NO-WRITE",
]

# 10 Internet2 production configurations
INTERNET2_CONFIGS = [
    "dataset/real_world/juniper_junos/atla.conf",
    "dataset/real_world/juniper_junos/chic.conf",
    "dataset/real_world/juniper_junos/clev.conf",
    "dataset/real_world/juniper_junos/hous.conf",
    "dataset/real_world/juniper_junos/kans.conf",
    "dataset/real_world/juniper_junos/losa.conf",
    "dataset/real_world/juniper_junos/newy32aoa.conf",
    "dataset/real_world/juniper_junos/salt.conf",
    "dataset/real_world/juniper_junos/seat.conf",
    "dataset/real_world/juniper_junos/wash.conf",
]

# 18 Junos test fixtures
JUNOS_FIXTURES = [
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__class-of-service-comprehensive",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__firewall-filters",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__gh-6149-flatten",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__interface-media-types",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__juniper-evpn-vxlan",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__juniper-login-class",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__juniper-policy-statement-term",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__juniper-ps-then-conflicts",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__juniper-vxlan-extraction",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__mpls-lsp-comprehensive",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__ntp",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__ospf-area-interface-all",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__pre-defined-junos-applications",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__pre-defined-junos-applications-converted",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__risky-terminal-actions",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__screen-options",
    "configs/juniper_junos/batfish_batfish__projects__batfish__src__test__resources__org__batfish__grammar__juniper__testconfigs__switch-options-with-route-instance",
    "configs/juniper_junos/mpenning_ciscoconfparse2__tests__fixtures__configs__sample_01.junos",
]

# Fixed recorded pseudo-random seeds for row shuffling
SEED_LABELLER_A = 42001
SEED_LABELLER_B = 84002


def get_all_study_configs() -> List[Tuple[str, str, str]]:
    """Return list of (category, config_id, relative_path)."""
    configs = []
    for rel_path in INTERNET2_CONFIGS:
        cid = Path(rel_path).name
        configs.append(("Internet2 Backbone", cid, rel_path))
    for rel_path in JUNOS_FIXTURES:
        cid = Path(rel_path).name
        configs.append(("Test Fixture", cid, rel_path))
    return configs


def make_safe_filename(name: str) -> str:
    """Generate safe filename for HTML output."""
    clean = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", name)
    return clean


def build_spreadsheet(
    dest_path: Path,
    labeller_name: str,
    seed: int,
    configs: List[Tuple[str, str, str]],
    controls: List[str],
) -> None:
    """Generate an Excel sheet with validated dropdowns and randomized rows."""
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Junos Evaluation"

    # Styling definitions
    font_header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    fill_header = PatternFill(start_color="1F497D", end_color="1F497D", fill_type="solid")
    align_center = Alignment(horizontal="center", vertical="center")
    align_left = Alignment(horizontal="left", vertical="center")
    thin_border = Border(
        left=Side(style="thin", color="D9D9D9"),
        right=Side(style="thin", color="D9D9D9"),
        top=Side(style="thin", color="D9D9D9"),
        bottom=Side(style="thin", color="D9D9D9"),
    )

    headers = [
        "config_id",
        "control_id",
        "label",
        "evidence_line_numbers",
        "confidence",
        "notes",
    ]

    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx, value=header)
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = align_center

    # Generate all (config_id, control_id) pairs
    pairs = []
    for _, config_id, _ in configs:
        for control_id in controls:
            pairs.append((config_id, control_id))

    # Shuffle with recorded fixed seed
    rng = random.Random(seed)
    rng.shuffle(pairs)

    # Populate rows
    total_rows = len(pairs)
    for row_idx, (config_id, control_id) in enumerate(pairs, start=2):
        c1 = ws.cell(row=row_idx, column=1, value=config_id)
        c2 = ws.cell(row=row_idx, column=2, value=control_id)
        c3 = ws.cell(row=row_idx, column=3, value="")  # label
        c4 = ws.cell(row=row_idx, column=4, value="")  # evidence_line_numbers
        c5 = ws.cell(row=row_idx, column=5, value="")  # confidence
        c6 = ws.cell(row=row_idx, column=6, value="")  # notes

        c1.alignment = align_left
        c2.alignment = align_left
        c3.alignment = align_center
        c4.alignment = align_center
        c5.alignment = align_center
        c6.alignment = align_left

        for c in (c1, c2, c3, c4, c5, c6):
            c.border = thin_border

    # Data validation for Label: PASS, FAIL, NEEDS_REVIEW
    dv_label = DataValidation(
        type="list", formula1='"PASS,FAIL,NEEDS_REVIEW"', allow_blank=True
    )
    dv_label.error = "Please choose a valid label from the dropdown (PASS, FAIL, NEEDS_REVIEW)."
    dv_label.errorTitle = "Invalid Label"
    dv_label.prompt = "Select PASS, FAIL, or NEEDS_REVIEW according to RUBRIC.md"
    dv_label.promptTitle = "Compliance Label"
    ws.add_data_validation(dv_label)
    dv_label.add(f"C2:C{total_rows + 1}")

    # Data validation for Confidence: 1, 2, 3
    dv_conf = DataValidation(
        type="list", formula1='"1,2,3"', allow_blank=True
    )
    dv_conf.error = "Please enter 1 (Low), 2 (Medium), or 3 (High)."
    dv_conf.errorTitle = "Invalid Confidence"
    dv_conf.prompt = "Confidence: 1 (Low), 2 (Medium), 3 (High)"
    dv_conf.promptTitle = "Confidence Level"
    ws.add_data_validation(dv_conf)
    dv_conf.add(f"E2:E{total_rows + 1}")

    # Adjust column widths
    column_widths = {
        "A": 45,  # config_id
        "B": 38,  # control_id
        "C": 18,  # label
        "D": 26,  # evidence_line_numbers
        "E": 14,  # confidence
        "F": 55,  # notes
    }
    for col_letter, width in column_widths.items():
        ws.column_dimensions[col_letter].width = width

    # Add instructions sheet
    ws_info = wb.create_sheet(title="Labeller Instructions")
    ws_info.views.sheetView[0].showGridLines = True
    info_lines = [
        ("Junos Compliance Ground-Truth Study", True, 14),
        (f"Assigned Labeller: {labeller_name}", True, 11),
        (f"Randomization Seed: {seed} (Recorded for reproducibility)", False, 10),
        ("", False, 10),
        ("Instructions for Annotators:", True, 11),
        ("1. Read labelling/RUBRIC.md thoroughly before evaluating configurations.", False, 10),
        ("2. Use the HTML viewer in labelling/viewer/index.html to inspect configurations with exact line numbers.", False, 10),
        ("3. Fill in column C ('label') for each row using the dropdown: PASS, FAIL, or NEEDS_REVIEW.", False, 10),
        ("4. In column D ('evidence_line_numbers'), enter the line numbers supporting your verdict (e.g., '142', '55-58').", False, 10),
        ("   If the verdict is due to a conclusive absence of a stanza, enter 'absent'.", False, 10),
        ("5. In column E ('confidence'), select: 1 (Low), 2 (Medium), or 3 (High).", False, 10),
        ("6. In column F ('notes'), provide optional explanations for ambiguous cases or edge cases.", False, 10),
        ("7. Do NOT consult external automated auditing tools or discuss labels with the other labeller.", False, 10),
    ]

    for r_idx, (text, is_bold, sz) in enumerate(info_lines, start=1):
        cell = ws_info.cell(row=r_idx, column=1, value=text)
        cell.font = Font(name="Calibri", size=sz, bold=is_bold)
    ws_info.column_dimensions["A"].width = 100

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(dest_path)
    print(f"Generated {dest_path} ({total_rows} rows, seed {seed})")


def generate_html_viewer(
    output_dir: Path, configs: List[Tuple[str, str, str]]
) -> None:
    """Generate per-config HTML files with line numbers and an index page."""
    output_dir.mkdir(parents=True, exist_ok=True)

    config_metadata = []

    for category, config_id, rel_path in configs:
        full_path = REPO_ROOT / rel_path
        if not full_path.exists():
            raise FileNotFoundError(f"Configuration file not found: {full_path}")

        raw_bytes = full_path.read_bytes()
        text = raw_bytes.decode("utf-8", errors="replace")
        lines = text.splitlines()
        line_count = len(lines)
        byte_size = len(raw_bytes)

        html_filename = f"{make_safe_filename(config_id)}.html"
        html_path = output_dir / html_filename

        config_metadata.append(
            {
                "category": category,
                "config_id": config_id,
                "rel_path": rel_path,
                "line_count": line_count,
                "byte_size": byte_size,
                "html_filename": html_filename,
            }
        )

        # Build individual configuration HTML viewer
        rows_html = []
        for line_no, line_content in enumerate(lines, start=1):
            escaped = html.escape(line_content)
            rows_html.append(
                f'<tr id="L{line_no}" class="code-line">'
                f'<td class="line-num" data-line="{line_no}"><a href="#L{line_no}">{line_no}</a></td>'
                f'<td class="code-text"><code>{escaped if escaped else "&nbsp;"}</code></td>'
                f'</tr>'
            )

        config_view_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{html.escape(config_id)} - Junos Configuration Viewer</title>
<style>
  :root {{
    --bg-main: #0d1117;
    --bg-card: #161b22;
    --border: #30363d;
    --text-main: #c9d1d9;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --hl-bg: #1f6feb33;
    --gutter-bg: #161b22;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg-main);
    color: var(--text-main);
  }}
  header {{
    position: sticky;
    top: 0;
    z-index: 100;
    background: var(--bg-card);
    border-bottom: 1px solid var(--border);
    padding: 10px 20px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    box-shadow: 0 2px 8px rgba(0,0,0,0.5);
  }}
  .header-left {{
    display: flex;
    align-items: center;
    gap: 15px;
  }}
  .btn-back {{
    background: #21262d;
    color: var(--accent);
    text-decoration: none;
    padding: 6px 12px;
    border-radius: 6px;
    border: 1px solid var(--border);
    font-size: 13px;
    font-weight: 500;
  }}
  .btn-back:hover {{ background: #30363d; }}
  .title-group h1 {{
    margin: 0;
    font-size: 16px;
    font-family: monospace;
    color: #f0f6fc;
  }}
  .meta-tag {{
    font-size: 12px;
    color: var(--text-muted);
  }}
  .header-right {{
    display: flex;
    align-items: center;
    gap: 12px;
  }}
  .search-box {{
    background: #0d1117;
    border: 1px solid var(--border);
    color: #f0f6fc;
    padding: 6px 10px;
    border-radius: 6px;
    font-size: 13px;
    width: 240px;
  }}
  .search-box:focus {{ outline: 1px solid var(--accent); }}
  .notification-banner {{
    display: none;
    position: fixed;
    bottom: 20px;
    right: 20px;
    background: #1f6feb;
    color: #ffffff;
    padding: 10px 18px;
    border-radius: 6px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.4);
    font-size: 13px;
    z-index: 1000;
  }}
  .code-table-container {{
    overflow-x: auto;
    padding: 10px 0;
  }}
  table.code-table {{
    border-collapse: collapse;
    width: 100%;
    font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
    font-size: 13px;
    line-height: 1.45;
  }}
  tr.code-line:target {{
    background: var(--hl-bg);
  }}
  tr.code-line.active-select {{
    background: var(--hl-bg);
  }}
  td.line-num {{
    width: 60px;
    min-width: 60px;
    text-align: right;
    padding-right: 12px;
    user-select: none;
    color: var(--text-muted);
    background: var(--gutter-bg);
    border-right: 1px solid var(--border);
    vertical-align: top;
  }}
  td.line-num a {{
    color: inherit;
    text-decoration: none;
    display: block;
  }}
  td.line-num a:hover {{
    color: var(--accent);
  }}
  td.code-text {{
    padding-left: 15px;
    white-space: pre;
    color: #e6edf3;
  }}
  td.code-text code {{
    font-family: inherit;
  }}
  .match-highlight {{
    background-color: #f2994a55;
    border-bottom: 2px solid #f2994a;
  }}
</style>
</head>
<body>

<header>
  <div class="header-left">
    <a href="index.html" class="btn-back">&larr; Config Index</a>
    <div class="title-group">
      <h1>{html.escape(config_id)}</h1>
      <span class="meta-tag">{category} &bull; {line_count:,} lines &bull; {byte_size:,} bytes &bull; <code>{html.escape(rel_path)}</code></span>
    </div>
  </div>
  <div class="header-right">
    <input type="text" id="searchInput" class="search-box" placeholder="Filter lines (regex supported)...">
    <input type="number" id="jumpInput" class="search-box" style="width: 110px;" placeholder="Jump to line #">
  </div>
</header>

<div class="notification-banner" id="notifBanner"></div>

<div class="code-table-container">
  <table class="code-table" id="codeTable">
    <tbody>
      {''.join(rows_html)}
    </tbody>
  </table>
</div>

<script>
  const banner = document.getElementById('notifBanner');
  function showBanner(msg) {{
    banner.textContent = msg;
    banner.style.display = 'block';
    setTimeout(() => {{ banner.style.display = 'none'; }}, 2500);
  }}

  // Line selection on click
  document.querySelectorAll('td.line-num').forEach(td => {{
    td.addEventListener('click', (e) => {{
      const lineNo = td.getAttribute('data-line');
      document.querySelectorAll('tr.code-line.active-select').forEach(r => r.classList.remove('active-select'));
      const row = document.getElementById('L' + lineNo);
      if (row) row.classList.add('active-select');
      navigator.clipboard.writeText(lineNo).then(() => {{
        showBanner(`Line ${{lineNo}} copied to clipboard for spreadsheet evidence.`);
      }}).catch(() => {{
        showBanner(`Line ${{lineNo}} selected.`);
      }});
    }});
  }});

  // Jump to line
  document.getElementById('jumpInput').addEventListener('keydown', (e) => {{
    if (e.key === 'Enter') {{
      const target = document.getElementById('L' + e.target.value.trim());
      if (target) {{
        target.scrollIntoView({{ behavior: 'smooth', block: 'center' }});
        target.classList.add('active-select');
      }}
    }}
  }});

  // Filter lines
  document.getElementById('searchInput').addEventListener('input', (e) => {{
    const query = e.target.value;
    const rows = document.querySelectorAll('tr.code-line');
    if (!query) {{
      rows.forEach(r => r.style.display = '');
      return;
    }}
    try {{
      const re = new RegExp(query, 'i');
      rows.forEach(r => {{
        const text = r.querySelector('.code-text').textContent;
        r.style.display = re.test(text) ? '' : 'none';
      }});
    }} catch(err) {{
      // Ignore invalid regex while typing
    }}
  }});
</script>

</body>
</html>
"""
        html_path.write_text(config_view_html, encoding="utf-8")

    # Generate index.html
    index_rows = []
    for meta in config_metadata:
        index_rows.append(
            f'<tr>'
            f'<td><span class="badge {meta["category"].replace(" ", "-").lower()}">{meta["category"]}</span></td>'
            f'<td><a href="{meta["html_filename"]}" class="config-link">{html.escape(meta["config_id"])}</a></td>'
            f'<td><code>{html.escape(meta["rel_path"])}</code></td>'
            f'<td style="text-align: right;">{meta["line_count"]:,}</td>'
            f'<td style="text-align: right;">{meta["byte_size"]:,}</td>'
            f'<td><a href="{meta["html_filename"]}" class="btn-view">Open Viewer &rarr;</a></td>'
            f'</tr>'
        )

    index_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Junos Ground-Truth Configuration Viewer</title>
<style>
  :root {{
    --bg-main: #0d1117;
    --bg-card: #161b22;
    --border: #30363d;
    --text-main: #c9d1d9;
    --text-muted: #8b949e;
    --accent: #58a6ff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 30px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg-main);
    color: var(--text-main);
    line-height: 1.5;
  }}
  .container {{
    max-width: 1200px;
    margin: 0 auto;
  }}
  h1 {{
    color: #f0f6fc;
    font-size: 24px;
    margin-bottom: 5px;
  }}
  p.subtitle {{
    color: var(--text-muted);
    font-size: 14px;
    margin-bottom: 25px;
  }}
  .instructions-box {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 30px;
  }}
  .instructions-box h2 {{
    color: var(--accent);
    font-size: 16px;
    margin-top: 0;
  }}
  .instructions-box ol {{
    margin: 0;
    padding-left: 20px;
    font-size: 14px;
  }}
  .instructions-box li {{
    margin-bottom: 6px;
  }}
  table.index-table {{
    width: 100%;
    border-collapse: collapse;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }}
  th, td {{
    padding: 12px 16px;
    text-align: left;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
  }}
  th {{
    background: #21262d;
    color: #f0f6fc;
    font-weight: 600;
  }}
  tr:hover td {{
    background: #1f242c;
  }}
  .badge {{
    display: inline-block;
    padding: 3px 8px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 600;
  }}
  .badge.internet2-backbone {{
    background: #23863622;
    color: #3fb950;
    border: 1px solid #23863688;
  }}
  .badge.test-fixture {{
    background: #a371f722;
    color: #bc8cff;
    border: 1px solid #a371f788;
  }}
  a.config-link {{
    color: #f0f6fc;
    font-weight: 600;
    font-family: monospace;
    text-decoration: none;
  }}
  a.config-link:hover {{
    color: var(--accent);
    text-decoration: underline;
  }}
  a.btn-view {{
    display: inline-block;
    padding: 4px 10px;
    background: #21262d;
    color: var(--accent);
    border-radius: 6px;
    border: 1px solid var(--border);
    font-size: 12px;
    text-decoration: none;
  }}
  a.btn-view:hover {{
    background: #30363d;
  }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    color: var(--text-muted);
  }}
</style>
</head>
<body>
<div class="container">
  <h1>Junos Configuration Line-Numbered Viewer</h1>
  <p class="subtitle">Blind ground-truth study tooling for 13 Junos security controls (10 Internet2 backbone, 18 fixtures)</p>

  <div class="instructions-box">
    <h2>Labeller Instructions & Line Citation Guide</h2>
    <ol>
      <li>Click any configuration below to open its line-numbered code viewer.</li>
      <li>Each line number is hyperlinked. Clicking any line number copies that line number directly to your clipboard and highlights the row.</li>
      <li>In your assigned Excel sheet (<code>labeller_A.xlsx</code> or <code>labeller_B.xlsx</code>), cite the line number(s) in the <code>evidence_line_numbers</code> column (e.g., <code>42</code> or <code>105-110</code>).</li>
      <li>If a control fails or passes due to the <em>conclusive absence</em> of a stanza according to <code>RUBRIC.md</code>, enter <code>absent</code> as the evidence.</li>
      <li>Use the search bar at the top of each config page to filter or locate statements.</li>
    </ol>
  </div>

  <table class="index-table">
    <thead>
      <tr>
        <th>Corpus Group</th>
        <th>Configuration Identifier</th>
        <th>Repository Path</th>
        <th style="text-align: right;">Lines</th>
        <th style="text-align: right;">Size (Bytes)</th>
        <th>Action</th>
      </tr>
    </thead>
    <tbody>
      {''.join(index_rows)}
    </tbody>
  </table>
</div>
</body>
</html>
"""
    (output_dir / "index.html").write_text(index_html, encoding="utf-8")
    print(f"Generated HTML viewer index in {output_dir / 'index.html'} ({len(configs)} configs)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "labelling",
        help="Directory to output sheets and viewer.",
    )
    args = parser.parse_args()

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    configs = get_all_study_configs()
    print(f"Loaded {len(configs)} study configs ({len(INTERNET2_CONFIGS)} Internet2, {len(JUNOS_FIXTURES)} fixtures).")
    print(f"Evaluating {len(JUNOS_CONTROLS)} Junos CIS controls.")
    print(f"Total rows per labeller: {len(configs) * len(JUNOS_CONTROLS)}")

    # Record seeds manifest
    manifest = {
        "labeller_A": {
            "file": "labeller_A.xlsx",
            "seed": SEED_LABELLER_A,
            "rows": len(configs) * len(JUNOS_CONTROLS),
        },
        "labeller_B": {
            "file": "labeller_B.xlsx",
            "seed": SEED_LABELLER_B,
            "rows": len(configs) * len(JUNOS_CONTROLS),
        },
        "configs_count": len(configs),
        "controls_count": len(JUNOS_CONTROLS),
        "total_pairs": len(configs) * len(JUNOS_CONTROLS),
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote seed manifest to {manifest_path}")

    # Generate sheets
    sheet_a = out_dir / "labeller_A.xlsx"
    sheet_b = out_dir / "labeller_B.xlsx"

    build_spreadsheet(sheet_a, "Labeller A", SEED_LABELLER_A, configs, JUNOS_CONTROLS)
    build_spreadsheet(sheet_b, "Labeller B", SEED_LABELLER_B, configs, JUNOS_CONTROLS)

    # Generate HTML viewers
    viewer_dir = out_dir / "viewer"
    generate_html_viewer(viewer_dir, configs)
    print("Done! All sheets and HTML viewers successfully generated.")


if __name__ == "__main__":
    main()
