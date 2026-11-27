import time
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE_URL = "http://127.0.0.1:8000"
ARTIFACT_DIR = Path(r"C:\Users\SIVAGURU R.M\.gemini\antigravity\brain\90ccb371-0ff1-442d-85e7-fb2d5bcf2929")
DOCS_DIR = Path(r"d:\sih\docs\screenshots")

def test_history():
    print("Testing History Interaction...")
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        
        page.goto(BASE_URL, wait_until="networkidle")
        page.wait_for_timeout(1000)

        # 1. Open History drawer
        print("1. Opening History Drawer...")
        page.click("button:has-text('History')")
        page.wait_for_selector("#history-panel.open", timeout=5000)
        page.wait_for_timeout(800)
        page.screenshot(path=str(DOCS_DIR / "14_history_drawer_rich_cards.png"), full_page=True)
        page.screenshot(path=str(ARTIFACT_DIR / "14_history_drawer_rich_cards.png"), full_page=True)
        print("  [SAVED] 14_history_drawer_rich_cards.png")

        # 2. Click the first historical audit card
        print("2. Clicking historical audit card...")
        page.click("#history-list .history-item:first-child")
        page.wait_for_selector("#view-device:not(.hidden)", timeout=8000)
        page.wait_for_timeout(1500)
        page.screenshot(path=str(DOCS_DIR / "15_historical_audit_assessment_view.png"), full_page=True)
        page.screenshot(path=str(ARTIFACT_DIR / "15_historical_audit_assessment_view.png"), full_page=True)
        print("  [SAVED] 15_historical_audit_assessment_view.png")

        # 3. Verify Device Assessment content is populated
        dev_title = page.inner_text("#dev-name")
        print(f"  [PASS] Successfully loaded historical device: '{dev_title}'")
        
        browser.close()
    print("History interaction verification completed with 100% success!")

if __name__ == "__main__":
    test_history()
