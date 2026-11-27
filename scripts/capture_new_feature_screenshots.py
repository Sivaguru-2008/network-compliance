from playwright.sync_api import sync_playwright
from pathlib import Path
import time

art_dir = Path(r"C:\Users\SIVAGURU R.M\.gemini\antigravity\brain\90ccb371-0ff1-442d-85e7-fb2d5bcf2929")

def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        # 1. Topology Map View
        page.goto("http://127.0.0.1:8000")
        page.wait_for_timeout(1000)
        page.click("button[data-view='topology']")
        page.wait_for_timeout(1000)
        page.screenshot(path=str(art_dir / "16_topology_attack_surface_map.png"))
        print("Captured 16_topology_attack_surface_map.png")

        # 2. Single Audit with Remediation Simulator
        page.click("button[data-view='audit']")
        page.wait_for_timeout(500)
        page.click("#tab-btn-paste")
        page.wait_for_timeout(500)
        page.click("span.query-chip:has-text('Insecure Cisco Branch')")
        page.wait_for_timeout(500)
        page.click("#btn-audit")
        # Wait for device view after audit
        page.wait_for_selector("#view-device:not(.hidden)", timeout=10000)
        page.wait_for_timeout(1000)
        # Run remediation simulation in device view
        page.evaluate("runSimulatedRemediation('device')")
        page.wait_for_timeout(2000)
        page.screenshot(path=str(art_dir / "17_remediation_diff_simulator.png"))
        print("Captured 17_remediation_diff_simulator.png")

        # 3. Fleet Analysis with Dossier Download
        page.click("button[data-view='fleet']")
        page.wait_for_timeout(1000)
        page.screenshot(path=str(art_dir / "18_fleet_executive_dossier_download.png"))
        print("Captured 18_fleet_executive_dossier_download.png")

        # 4. Swagger UI Documentation
        page.goto("http://127.0.0.1:8000/docs")
        page.wait_for_timeout(2000)
        page.screenshot(path=str(art_dir / "19_swagger_api_documentation.png"))
        print("Captured 19_swagger_api_documentation.png")

        browser.close()

if __name__ == "__main__":
    main()
