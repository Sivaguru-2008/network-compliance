import os
import sys
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE_URL = "http://127.0.0.1:8000"
ARTIFACT_DIR = Path(r"C:\Users\SIVAGURU R.M\.gemini\antigravity\brain\90ccb371-0ff1-442d-85e7-fb2d5bcf2929")
DOCS_DIR = Path(r"d:\sih\docs\screenshots")
DOCS_DIR.mkdir(parents=True, exist_ok=True)
ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

def save_screen(page, name: str):
    p1 = ARTIFACT_DIR / f"{name}.png"
    p2 = DOCS_DIR / f"{name}.png"
    page.screenshot(path=str(p1), full_page=True)
    page.screenshot(path=str(p2), full_page=True)
    print(f"  [SAVED] {name}.png ({p1.stat().st_size:,} bytes)")

def run():
    print("=" * 65)
    print("  CAPTURING COMPLETE SYSTEM WORKFLOW SCREENSHOTS")
    print("=" * 65)

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 960})
        page = context.new_page()

        # 1. Main Dashboard View (Initial)
        print("1. Capturing Dashboard Overview...")
        page.goto(BASE_URL, wait_until="networkidle")
        page.wait_for_timeout(1000)
        save_screen(page, "01_dashboard_overview")

        # 2. Single Audit: Upload & Paste Mode Initial
        print("2. Capturing Single Audit Screen...")
        page.click("button[data-view='audit']")
        page.wait_for_timeout(600)
        save_screen(page, "02_audit_file_upload_mode")

        # 3. Single Audit: Raw Paste & Presets
        print("3. Selecting Raw Config / Demo Presets Mode...")
        page.click("#tab-btn-paste")
        page.wait_for_timeout(500)
        save_screen(page, "03_audit_paste_presets_mode")

        # 4. Single Audit: Load Insecure Preset & Execute Audit
        print("4. Executing Insecure Cisco Branch Audit...")
        page.click("span:has-text('Insecure Cisco Branch')")
        page.wait_for_timeout(500)
        page.click("#btn-audit")
        page.wait_for_selector("#view-device:not(.hidden)", timeout=10000)
        page.wait_for_timeout(1500)
        save_screen(page, "04_audit_insecure_results")

        # 5. AI Security Assistant (NLM)
        print("5. Interacting with AI Security Assistant (NLM)...")
        page.click("button[data-view='qa']")
        page.wait_for_timeout(600)
        page.click("#qa-chips .query-chip:first-child")
        page.wait_for_timeout(400)
        page.click("#btn-qa-ask")
        page.wait_for_selector("#qa-results-container:not(.hidden)", timeout=10000)
        page.wait_for_timeout(1000)
        save_screen(page, "05_ai_nlm_assistant_chat")

        # 6. NLP Policy Query Engine
        print("6. Querying Natural Language Policy Engine...")
        page.click("button[data-view='nlp']")
        page.wait_for_timeout(600)
        page.click("#nlp-chips .query-chip:first-child")
        page.wait_for_timeout(400)
        page.click("#btn-nlp")
        page.wait_for_selector("#nlp-results:not(.hidden)", timeout=10000)
        page.wait_for_timeout(1000)
        save_screen(page, "06_nlp_policy_query_engine")

        # 7. ML Anomaly Detection & Risk Scoring
        print("7. Running IsolationForest ML Anomaly Detection...")
        page.click("button[data-view='anomaly']")
        page.wait_for_timeout(800)
        save_screen(page, "07_ml_anomaly_detection")

        # 8. Multi-Vendor Sample Lab (90 Verified Samples)
        print("8. Navigating to Multi-Vendor Sample Lab...")
        page.click("button[data-view='samples']")
        page.wait_for_timeout(1000)
        save_screen(page, "08_multivendor_sample_lab")

        # 9. Vendor Support Matrix (41 Platforms)
        print("9. Navigating to Vendor Support Matrix...")
        page.click("button[data-view='matrix']")
        page.wait_for_timeout(1000)
        save_screen(page, "09_vendor_support_matrix")

        # 10. Active Learning Training Center
        print("10. Navigating to Active Learning Training Center...")
        page.click("button[data-view='training']")
        page.wait_for_timeout(1000)
        save_screen(page, "10_active_learning_training_center")

        # 11. Single Audit: Hardened Configuration (Clean Compliance)
        print("11. Executing Hardened Cisco Core Audit...")
        page.click("button[data-view='audit']")
        page.wait_for_timeout(500)
        page.click("#tab-btn-paste")
        page.wait_for_timeout(300)
        page.click("span:has-text('Hardened Cisco Core')")
        page.wait_for_timeout(500)
        page.click("#btn-audit")
        page.wait_for_selector("#view-device:not(.hidden)", timeout=10000)
        page.wait_for_timeout(1500)
        save_screen(page, "11_audit_hardened_clean_results")

        # 12. Batch Fleet Auditing Upload View
        print("12. Capturing Fleet Analysis Batch View...")
        page.click("button[data-view='fleet']")
        page.wait_for_timeout(600)
        save_screen(page, "12_fleet_analysis_batch_view")

        # 13. Dashboard with Populated Posture
        print("13. Capturing Populated Dashboard Telemetry...")
        page.click("button[data-view='dashboard']")
        page.wait_for_timeout(1000)
        save_screen(page, "13_dashboard_populated_telemetry")

        browser.close()

    print("=" * 65)
    print("  ALL 13 WORKFLOW SCREENSHOTS CAPTURED AND PERSISTED SUCCESSFULLY!")
    print("=" * 65)

if __name__ == "__main__":
    run()
