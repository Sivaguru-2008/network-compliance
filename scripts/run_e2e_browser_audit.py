import os
import sys
import time
import json
import threading
from pathlib import Path
from typing import Dict, Any, List

import uvicorn
import requests
from playwright.sync_api import sync_playwright

from auditor.web.app import create_app
from test_spec import EXPECTATIONS, CORPUS_DIR, PORT, BASE_URL

class ServerThread(threading.Thread):
    def __init__(self, port: int):
        super().__init__(daemon=True)
        self.port = port
        self.app = create_app(store_root=Path("d:/sih/audit_temp_jobs"))
        self.server = None

    def run(self):
        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.server.run()

    def stop(self):
        if self.server:
            self.server.should_exit = True

def wait_for_server(url: str, timeout: float = 10.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            r = requests.get(f"{url}/", timeout=1.0)
            if r.status_code == 200:
                return True
        except Exception:
            time.sleep(0.2)
    return False

def run_all_tests():
    print("=" * 60)
    print("STARTING BRUTAL UNSEEN-CONFIG FRONTEND E2E VALIDATION")
    print("=" * 60)

    server_thread = ServerThread(PORT)
    server_thread.start()

    if not wait_for_server(BASE_URL):
        print("ERROR: FastAPI server failed to start on", BASE_URL)
        return

    print("FastAPI server running at", BASE_URL)

    test_results = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context()
        page = context.new_page()

        for filename, spec in EXPECTATIONS.items():
            filepath = CORPUS_DIR / filename
            print(f"\n---> Testing unseen file: {filename} ({filepath.stat().st_size} bytes)")

            result_entry = {
                "file": filename,
                "size_bytes": filepath.stat().st_size,
                "upload_success": False,
                "job_id": None,
                "device_id": None,
                "ui_hostname": None,
                "ui_vendor": None,
                "ui_version": None,
                "ui_status": None,
                "ui_counts": {},
                "ui_findings_count": 0,
                "ui_findings_sample": [],
                "ui_risk_rendered": False,
                "ui_remediation_present": False,
                "ui_evidence_present": False,
                "backend_comparison": {},
                "correctness": True,
                "defects": []
            }

            try:
                # 1. Open frontend
                page.goto(f"{BASE_URL}/", wait_until="networkidle")

                # Verify upload panel is visible
                upload_panel = page.locator("#view-upload")
                if not upload_panel.is_visible():
                    result_entry["defects"].append("Upload panel not visible on initial load")
                    result_entry["correctness"] = False

                # 2. Use file picker
                file_input = page.locator("#picker")
                file_input.set_input_files(str(filepath))

                # Wait for file list update and button enable
                page.wait_for_timeout(300)
                go_btn = page.locator("#go")
                if not go_btn.is_enabled():
                    result_entry["defects"].append("Run audit button remained disabled after file selection")
                    result_entry["correctness"] = False

                # 3. Click Run audit and wait for upload response
                with page.expect_response(lambda res: "/api/upload" in res.url, timeout=20000) as response_info:
                    go_btn.click()

                upload_res = response_info.value
                if upload_res.status != 200:
                    result_entry["defects"].append(f"Upload returned HTTP {upload_res.status}")
                    result_entry["correctness"] = False
                    test_results[filename] = result_entry
                    continue

                upload_json = upload_res.json()
                job_id = upload_json.get("job_id")
                result_entry["job_id"] = job_id
                result_entry["upload_success"] = True

                # Wait for results view to render
                page.wait_for_selector("#view-results", state="visible", timeout=10000)
                page.wait_for_timeout(500)

                # 4. Check Inventory View DOM
                inv_rows = page.locator("#inv-rows tr")
                row_count = inv_rows.count()
                if row_count == 0:
                    result_entry["defects"].append("No inventory rows rendered in table")
                    result_entry["correctness"] = False
                    test_results[filename] = result_entry
                    continue

                first_row = inv_rows.first
                cells = first_row.locator("td")
                
                rowlink = first_row.locator(".rowlink")
                if rowlink.count() > 0:
                    ui_dev_name = rowlink.inner_text().strip()
                else:
                    ui_dev_name = cells.nth(0).inner_text().strip()

                ui_vendor_cell = cells.nth(1).inner_text().strip() if cells.count() > 1 else ""
                ui_version_cell = cells.nth(2).inner_text().strip() if cells.count() > 2 else ""
                ui_status_cell = cells.nth(3).inner_text().strip() if cells.count() > 3 else ""

                result_entry["ui_hostname"] = ui_dev_name
                result_entry["ui_vendor"] = ui_vendor_cell
                result_entry["ui_version"] = ui_version_cell
                result_entry["ui_status"] = ui_status_cell

                # 5. Click to open Device Detail View if available
                if rowlink.count() > 0:
                    rowlink.click()
                    page.wait_for_selector("#view-device", state="visible", timeout=10000)
                    page.wait_for_timeout(500)

                    dev_name = page.locator("#dev-name").inner_text().strip()
                    dev_cards = page.locator("#dev-cards .card")
                    
                    card_data = {}
                    for i in range(dev_cards.count()):
                        c = dev_cards.nth(i)
                        num = c.locator(".n").inner_text().strip()
                        lbl = c.locator(".k").inner_text().strip()
                        card_data[lbl] = num
                    result_entry["ui_counts"] = card_data

                    findings = page.locator("#dev-findings .finding")
                    result_entry["ui_findings_count"] = findings.count()

                    sample_findings = []
                    has_ev = False
                    has_rem = False
                    for i in range(min(5, findings.count())):
                        f = findings.nth(i)
                        ftitle = f.locator(".ftitle").inner_text().strip() if f.locator(".ftitle").count() > 0 else ""
                        v_badge = f.locator(".v").inner_text().strip() if f.locator(".v").count() > 0 else ""
                        sev_badge = f.locator(".sev").inner_text().strip() if f.locator(".sev").count() > 0 else ""
                        p_badge = f.locator(".p").inner_text().strip() if f.locator(".p").count() > 0 else ""
                        
                        ev_loc = f.locator(".ev")
                        ev_text = ev_loc.inner_text().strip() if ev_loc.count() > 0 else ""
                        if ev_text:
                            has_ev = True

                        rem_loc = f.locator(".rem")
                        rem_text = rem_loc.inner_text().strip() if rem_loc.count() > 0 else ""
                        if rem_text:
                            has_rem = True

                        sample_findings.append({
                            "title": ftitle,
                            "verdict": v_badge,
                            "severity": sev_badge,
                            "provenance": p_badge,
                            "has_evidence": bool(ev_text),
                            "has_remediation": bool(rem_text)
                        })

                    result_entry["ui_findings_sample"] = sample_findings
                    result_entry["ui_evidence_present"] = has_ev
                    result_entry["ui_remediation_present"] = has_rem

                # 6. Forensic Backend Verification
                backend_res = requests.get(f"{BASE_URL}/api/device/{job_id}/0")
                if backend_res.status_code == 200:
                    b_json = backend_res.json()
                    b_device = b_json.get("device", {})
                    b_status = b_device.get("status")
                    b_vendor = b_device.get("identity", {}).get("vendor")
                    b_findings = b_device.get("findings", [])

                    result_entry["backend_comparison"] = {
                        "backend_status": b_status,
                        "backend_vendor": b_vendor,
                        "backend_findings_count": len(b_findings)
                    }

                    if b_status != result_entry["ui_status"]:
                        result_entry["defects"].append(f"Status mismatch: UI={result_entry['ui_status']} vs Backend={b_status}")
                        result_entry["correctness"] = False

                # 7. Check against independent expectations
                expected_platform = spec.get("platform")
                expected_status = spec.get("expected_status")
                if expected_platform and result_entry["ui_vendor"] != expected_platform:
                    result_entry["defects"].append(f"Vendor mismatch: expected {expected_platform}, got {result_entry['ui_vendor']}")
                    result_entry["correctness"] = False

                if expected_status and result_entry["ui_status"] != expected_status:
                    result_entry["defects"].append(f"Status mismatch: expected {expected_status}, got {result_entry['ui_status']}")
                    result_entry["correctness"] = False

                # Sophos special safety check: must have reviews, must not pass all
                if spec.get("must_have_reviews"):
                    review_count = int(result_entry["ui_counts"].get("REVIEW", 0) or result_entry["ui_counts"].get("NEEDS REVIEW", 0) or 0)
                    if review_count == 0:
                        result_entry["defects"].append("Sophos safety failed: expected NEEDS_REVIEW findings, got 0")
                        result_entry["correctness"] = False

                if spec.get("must_not_pass_all"):
                    pass_count = int(result_entry["ui_counts"].get("PASS", 0) or 0)
                    total_findings = result_entry["ui_findings_count"]
                    if total_findings > 0 and pass_count == total_findings:
                        result_entry["defects"].append("False PASS defect: negative file passed all rules")
                        result_entry["correctness"] = False

            except Exception as e:
                result_entry["defects"].append(f"Exception during test: {str(e)}")
                result_entry["correctness"] = False

            test_results[filename] = result_entry
            status_symbol = "[PASS]" if result_entry["correctness"] else "[FAIL]"
            print(f"Result for {filename}: {status_symbol} (Vendor: {result_entry['ui_vendor']}, Status: {result_entry['ui_status']}, Findings: {result_entry['ui_findings_count']})")
            if result_entry["defects"]:
                print(f"  Defects: {result_entry['defects']}")

        # 8. Check Variation Equivalence
        print("\n---> Checking Format Variation Equivalence...")
        for var_file, base_file in [
            ("unseen_cisco_variation.conf", "unseen_cisco_ios.conf"),
            ("unseen_junos_variation.conf", "unseen_juniper_junos.conf"),
            ("unseen_fortios_variation.conf", "unseen_fortios.conf")
        ]:
            var_res = test_results.get(var_file, {})
            base_res = test_results.get(base_file, {})
            var_counts = var_res.get("ui_counts", {})
            base_counts = base_res.get("ui_counts", {})
            print(f"Equivalence {var_file} vs {base_file}:")
            print(f"  Base counts: {base_counts}")
            print(f"  Var  counts: {var_counts}")
            if var_counts != base_counts:
                defect_msg = f"Variation mismatch: {var_file} got {var_counts} vs {base_file} got {base_counts}"
                var_res["defects"].append(defect_msg)
                var_res["correctness"] = False
                print(f"  [!] {defect_msg}")
            else:
                print(f"  [PASS] Exact security equivalence confirmed.")

        browser.close()

    server_thread.stop()

    out_path = Path("d:/sih/unseen_e2e_results.json")
    out_path.write_text(json.dumps(test_results, indent=2), encoding="utf-8")
    print(f"\nSaved full results JSON to {out_path}")

if __name__ == "__main__":
    run_all_tests()
