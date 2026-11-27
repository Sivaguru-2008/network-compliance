import sys
import os
import time
import threading
from pathlib import Path

# Add repo to pythonpath
repo_dir = Path(r"d:\sih\temp_repos\SharathSachin29_network-compliance")
sys.path.insert(0, str(repo_dir))

import uvicorn
import requests
from playwright.sync_api import sync_playwright

from auditor.web.app import create_app

PORT = 8899
BASE_URL = f"http://127.0.0.1:{PORT}"
OUTPUT_DIR = Path(r"C:\Users\SIVAGURU R.M\.gemini\antigravity\brain\d44b0499-9a85-4195-934b-374f791729ee")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_SCREENSHOTS = Path(r"d:\sih\reports")
LOCAL_SCREENSHOTS.mkdir(parents=True, exist_ok=True)

class ServerThread(threading.Thread):
    def __init__(self, port: int):
        super().__init__(daemon=True)
        self.port = port
        self.app = create_app(store_root=Path(r"d:\sih\audit_temp_jobs"))
        self.server = None

    def run(self):
        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.server.run()

    def stop(self):
        if self.server:
            self.server.should_exit = True

def wait_for_server(url: str, timeout: float = 15.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            r = requests.get(f"{url}/", timeout=1.0)
            if r.status_code == 200:
                return True
        except Exception:
            time.sleep(0.3)
    return False

def save_both(page, filename):
    p1 = OUTPUT_DIR / filename
    p2 = LOCAL_SCREENSHOTS / filename
    page.screenshot(path=str(p1), full_page=True)
    page.screenshot(path=str(p2), full_page=True)
    print(f"Captured screenshot: {filename} ({p1.stat().st_size} bytes)")

def main():
    print("Starting FastAPI Server...")
    server = ServerThread(PORT)
    server.start()

    if not wait_for_server(BASE_URL):
        print("Server failed to start!")
        return

    print("FastAPI server running at", BASE_URL)

    hardened_file = repo_dir / "samples" / "hardened_ios.conf"
    print(f"Uploading hardened file: {hardened_file}")

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 960})
        page = context.new_page()

        print("1. Opening Web Dashboard...")
        page.goto(BASE_URL, wait_until="networkidle")
        page.wait_for_timeout(500)

        print("2. Navigating to Ingestion & Upload...")
        page.click("#nav-upload")
        page.wait_for_selector("#view-upload", state="visible")
        page.wait_for_timeout(300)

        print("3. Staging hardened configuration file...")
        file_input = page.locator("#picker")
        file_input.set_input_files(str(hardened_file))
        page.wait_for_timeout(500)

        print("4. Executing Fleet Security Audit...")
        go_btn = page.locator("#go")
        with page.expect_response(lambda res: "/api/upload" in res.url, timeout=30000) as response_info:
            go_btn.click()

        upload_res = response_info.value
        print(f"API upload finished with HTTP {upload_res.status}")
        
        # Wait for inventory view to render
        page.wait_for_timeout(1500)
        save_both(page, "green_audit_inventory.png")

        print("5. Viewing Green Device Detail Compliance findings...")
        rowlink = page.locator("#inv-rows tr .rowlink").first
        if rowlink.count() > 0:
            rowlink.click()
            page.wait_for_selector("#view-device", state="visible", timeout=10000)
            page.wait_for_timeout(1500)
            save_both(page, "green_device_detail.png")

        print("6. Viewing Green Posture Dashboard Overview (100% Compliant)...")
        page.click("#nav-overview")
        page.wait_for_selector("#view-overview", state="visible")
        page.wait_for_timeout(1500)
        save_both(page, "green_posture_dashboard.png")

        browser.close()

    print("ALL GREEN PNG SCREENSHOTS GENERATED SUCCESSFULLY!")

if __name__ == "__main__":
    main()
