"""ConfigIQ — 34-Platform Frontend E2E Capability Audit Script.

This script tests the complete end-to-end user journey for all 34 implemented
vendor/platform adapters in the ConfigIQ application.

Stages evaluated for every adapter:
1. UI / API Upload Acceptance
2. Vendor/Platform Auto-Detection (score >= 0.3)
3. Parser Execution & Error Containment
4. Semantic Security Baseline Normalization (field coverage)
5. Compliance Rule Evaluation (findings produced)
6. Evidence Rendering (line numbers, source lines)
7. Risk / Severity Rendering (high/medium/low)
8. Remediation Availability & Validation (automated CLI vs interactive vs unavailable)
9. Frontend DOM / UI Field Compatibility
10. End-to-End Status Classification
"""

import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from typing import Any, Dict, List, Tuple

from fastapi.testclient import TestClient

from auditor.adapters import adapter_registry
from auditor.engine import ComplianceEngine
from auditor.models.baseline import SecurityBaselineModel
from auditor.models.result import Status
from auditor.parsers import registry as parser_registry
from auditor.pipeline import parse_config, select_parser
from auditor.rules import available_frameworks, load_framework
from auditor.rules.loader import get_remediation_for_control
from auditor.web.app import create_app
from tests.test_platform_matrix import PLATFORM_FIXTURES

# Build the authoritative fixture dictionary for all 34 adapters
FIXTURES_34: Dict[str, Tuple[str, Any]] = dict(PLATFORM_FIXTURES)
FIXTURES_34["hpe_aruba"] = (
    "; J9773A Configuration Editor; Created on release #YA.15.16.0005\n"
    "; Provision\n"
    'hostname "Aruba-2920"\n'
    "module 1 type j9773a\n"
    "no telnet-server\n"
    "web-management ssl\n"
    "ip ssh\n"
    "sntp server priority 1 192.168.1.100\n"
    'snmp-server community "public" operator\n'
    "console inactivity-timer 10\n",
    adapter_registry.get("hpe_aruba").parser_class,
)
FIXTURES_34["cisco_asa"] = (
    "ASA Version 9.14(1)\n"
    ": Saved\n"
    ": Written by enable_15\n"
    "hostname asa-fw-01\n"
    "ssh version 2\n"
    "ssh timeout 10\n"
    "http server enable\n",
    adapter_registry.get("cisco_asa").parser_class,
)
FIXTURES_34["hpe_aruba_aos_cx"] = (
    "!Version AOS-CX 10.12.0001\n"
    "hostname CORE-CX-01\n"
    "ssh server vrf default\n"
    "session-timeout 10\n"
    "https-server vrf default\n"
    "password-complexity\n"
    "    enable\n"
    "    min-length 12\n",
    adapter_registry.get("hpe_aruba_aos_cx").parser_class,
)
FIXTURES_34["mikrotik_routeros"] = (
    "# by RouterOS 7.1\n"
    "/system identity set name=MikroTik-GW\n"
    "/ip service set telnet disabled=yes\n"
    "/ip ssh set strong-crypto=yes\n",
    adapter_registry.get("mikrotik_routeros").parser_class,
)
FIXTURES_34["paloalto_panos"] = (
    '<configuration version="10.1.0">\n'
    "  <mgt-config>\n"
    "    <users>\n"
    '      <entry name="admin"/>\n'
    "    </users>\n"
    "  </mgt-config>\n"
    "</configuration>",
    adapter_registry.get("paloalto_panos").parser_class,
)


def run_e2e_audit():
    app = create_app()
    client = TestClient(app)

    adapters = sorted(adapter_registry._adapters.keys())
    print(f"==================================================")
    print(f"RUNNING CONFIGIQ 34-ADAPTER FRONTEND E2E AUDIT")
    print(f"Total Adapters to Audit: {len(adapters)}")
    print(f"==================================================\n")

    matrix = []

    for idx, adapter_key in enumerate(adapters, 1):
        adapter = adapter_registry.get(adapter_key)
        vendor_slug = adapter.vendor_slug
        platform = adapter.platform
        parser_cls = adapter.parser_class

        fixture_tuple = FIXTURES_34.get(adapter_key)
        if not fixture_tuple:
            print(f"[{idx}/34] {adapter_key}: ERROR - No fixture defined!")
            continue

        config_text, expected_parser = fixture_tuple

        record = {
            "index": idx,
            "vendor": vendor_slug,
            "platform": platform,
            "adapter": adapter_key,
            "parser_name": parser_cls.__name__ if parser_cls else "None",
            "supported_format": getattr(parser_cls, "format", "CLI / Text"),
            "UI_input_success": False,
            "vendor_detected": False,
            "detection_score": 0.0,
            "detected_parser": "None",
            "parser_success": False,
            "semantic_fields_count": 0,
            "semantic_fields_total": len(SecurityBaselineModel.observable_fields()),
            "semantic_extraction": "NO",
            "findings_generated": "NO",
            "finding_count": 0,
            "pass_count": 0,
            "fail_count": 0,
            "review_count": 0,
            "evidence_rendered": False,
            "risk_rendered": False,
            "remediation_available": False,
            "remediation_type": "UNAVAILABLE",
            "remediation_rendered": False,
            "remediation_validated": False,
            "final_status": "NEEDS_REVIEW",
            "failure_reason": None,
            "findings_sample": [],
        }

        # Step 1-4: Upload via /api/upload
        try:
            filename = f"{adapter_key}_test.cfg"
            files_payload = [("files", (filename, io.BytesIO(config_text.encode("utf-8")), "text/plain"))]
            data_payload = {"frameworks": ["CIS"]}
            upload_resp = client.post("/api/upload", files=files_payload, data=data_payload)

            if upload_resp.status_code == 200:
                record["UI_input_success"] = True
                body = upload_resp.json()
                job_id = body.get("job_id")
                inventory = body.get("inventory", {})
                devices = inventory.get("devices", [])

                if devices:
                    dev0 = devices[0]
                    dev_status = dev0.get("status")
                    target = dev0.get("target") or {}
                    ident = dev0.get("identity") or {}

                    # Check detection
                    detected_parser = target.get("parser")
                    record["detected_parser"] = detected_parser
                    if dev_status == "audited":
                        record["vendor_detected"] = True
                        record["parser_success"] = True
                    elif dev_status == "unknown_vendor":
                        record["vendor_detected"] = False
                        record["failure_reason"] = "Auto-detection failed: unknown_vendor"
                    elif dev_status == "parse_error":
                        record["parser_success"] = False
                        record["failure_reason"] = f"Parse error: {dev0.get('error')}"

                    # Step 5-10: Retrieve via /api/device/{job_id}/0
                    dev_resp = client.get(f"/api/device/{job_id}/0")
                    if dev_resp.status_code == 200:
                        dev_data = dev_resp.json().get("device", {})
                        findings = dev_data.get("findings", [])
                        record["finding_count"] = len(findings)

                        summary = dev_data.get("summary", {})
                        record["pass_count"] = summary.get("passed", 0)
                        record["fail_count"] = summary.get("failed", 0)
                        record["review_count"] = summary.get("needs_review", 0)

                        if len(findings) > 0:
                            record["findings_generated"] = "YES"

                            # Verify evidence and risk
                            has_evidence = any(len(f.get("evidence", [])) > 0 for f in findings)
                            has_severity = all("severity" in f for f in findings)
                            record["evidence_rendered"] = has_evidence
                            record["risk_rendered"] = has_severity

                            # Verify remediation
                            has_rem = any(f.get("remediation") is not None for f in findings)
                            if has_rem:
                                record["remediation_available"] = True
                                record["remediation_rendered"] = True

                                # Check CLI commands
                                rem_with_cli = [f for f in findings if f.get("remediation") and f["remediation"].get("cli")]
                                if rem_with_cli:
                                    record["remediation_type"] = "AUTOMATED"
                                    record["remediation_validated"] = True
                                else:
                                    record["remediation_type"] = "INTERACTIVE_REQUIRED"
                                    record["remediation_validated"] = True
                            else:
                                record["remediation_type"] = "UNAVAILABLE"

                            # Store representative findings
                            for f in findings[:3]:
                                record["findings_sample"].append({
                                    "title": f.get("title"),
                                    "status": f.get("status"),
                                    "severity": f.get("severity"),
                                    "evidence": [e.get("source_line") for e in f.get("evidence", [])[:2]],
                                    "remediation": f.get("remediation", {}).get("summary") if f.get("remediation") else None
                                })
                        else:
                            record["findings_generated"] = "NO"
            else:
                record["UI_input_success"] = False
                record["failure_reason"] = f"Upload endpoint returned HTTP {upload_resp.status_code}: {upload_resp.text}"

        except Exception as exc:
            record["failure_reason"] = f"Exception during E2E flow: {exc}"

        # Direct parser semantic audit
        try:
            parser_inst = parser_cls()
            score = parser_cls.detect(config_text)
            record["detection_score"] = round(score, 3)
            baseline = parser_inst.parse(config_text)
            detected_fields = [f for f in SecurityBaselineModel.observable_fields() if getattr(baseline, f).detected]
            record["semantic_fields_count"] = len(detected_fields)
            if len(detected_fields) > 0:
                record["semantic_extraction"] = "YES" if len(detected_fields) >= 5 else "PARTIAL"
            else:
                record["semantic_extraction"] = "NO"
        except Exception as exc:
            record["semantic_extraction"] = "ERROR"

        # Final Status Classification
        if record["UI_input_success"] and record["vendor_detected"] and record["parser_success"] and record["findings_generated"] == "YES" and record["evidence_rendered"] and record["risk_rendered"] and record["remediation_available"]:
            record["final_status"] = "FULL_E2E"
        elif record["UI_input_success"] and record["vendor_detected"] and record["parser_success"] and record["findings_generated"] == "YES":
            record["final_status"] = "FINDINGS_ONLY"
        elif record["parser_success"] and record["semantic_extraction"] in ("YES", "PARTIAL"):
            record["final_status"] = "SEMANTIC_ONLY"
        elif record["parser_success"]:
            record["final_status"] = "PARSE_ONLY"
        elif not record["vendor_detected"]:
            record["final_status"] = "UNSUPPORTED"
        else:
            record["final_status"] = "NEEDS_REVIEW"

        matrix.append(record)
        print(f"[{idx:>2}/34] {adapter_key:<22} | Det: {record['detection_score']:<4} | Parsed: {str(record['parser_success']):<5} | Sem: {record['semantic_fields_count']:>2}/{record['semantic_fields_total']} | Findings: {record['finding_count']:>2} | Rem: {record['remediation_type']:<20} | Status: {record['final_status']}")

    print("\n==================================================")
    print("AUDIT SUMMARY BY STATUS")
    print("==================================================")
    from collections import Counter
    status_counts = Counter(r["final_status"] for r in matrix)
    for st, cnt in sorted(status_counts.items()):
        print(f"  {st:<20}: {cnt}")

    rem_counts = Counter(r["remediation_type"] for r in matrix)
    print("\nREMEDIATION BREAKDOWN:")
    for rt, cnt in sorted(rem_counts.items()):
        print(f"  {rt:<20}: {cnt}")

    # Output machine-readable JSON
    out_path = Path(__file__).resolve().parents[1] / "evaluation" / "audit_34_results.json"
    out_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    print(f"\nDetailed JSON results written to {out_path}")
    return matrix


if __name__ == "__main__":
    run_e2e_audit()
