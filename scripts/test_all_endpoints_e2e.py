import io
import json
import sys
import urllib.request
import urllib.parse
import urllib.error
from pathlib import Path

BASE_URL = "http://127.0.0.1:8000"
SAMPLES = Path("samples")

def make_request(method, path, data=None, headers=None, is_json=True, is_multipart=False, multipart_fields=None, files=None):
    url = f"{BASE_URL}{path}"
    req_headers = headers or {}
    
    if is_multipart:
        boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
        req_headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        body = bytearray()
        
        if multipart_fields:
            for k, v in multipart_fields.items():
                if isinstance(v, list):
                    for item in v:
                        body.extend(f"--{boundary}\r\n".encode())
                        body.extend(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
                        body.extend(f"{item}\r\n".encode())
                else:
                    body.extend(f"--{boundary}\r\n".encode())
                    body.extend(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
                    body.extend(f"{v}\r\n".encode())
                    
        if files:
            for field_name, (filename, file_bytes, content_type) in files:
                body.extend(f"--{boundary}\r\n".encode())
                body.extend(f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode())
                body.extend(f"Content-Type: {content_type}\r\n\r\n".encode())
                body.extend(file_bytes)
                body.extend(b"\r\n")
                
        body.extend(f"--{boundary}--\r\n".encode())
        req_data = bytes(body)
    elif data is not None:
        if is_json:
            req_headers["Content-Type"] = "application/json"
            req_data = json.dumps(data).encode("utf-8")
        elif isinstance(data, dict):
            req_headers["Content-Type"] = "application/x-www-form-urlencoded"
            req_data = urllib.parse.urlencode(data).encode("utf-8")
        elif isinstance(data, (bytes, bytearray)):
            req_data = data
        else:
            req_data = str(data).encode("utf-8")
    else:
        req_data = None

    req = urllib.request.Request(url, data=req_data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read()
            ct = resp.headers.get("Content-Type", "")
            if "application/json" in ct:
                try:
                    parsed = json.loads(resp_body.decode("utf-8"))
                except Exception:
                    parsed = resp_body.decode("utf-8", errors="replace")
            else:
                parsed = resp_body
            return resp.status, parsed, resp.headers
    except urllib.error.HTTPError as e:
        resp_body = e.read()
        try:
            parsed = json.loads(resp_body.decode("utf-8"))
        except Exception:
            parsed = resp_body.decode("utf-8", errors="replace")
        return e.code, parsed, e.headers
    except Exception as e:
        return 0, str(e), {}

def run_suite():
    tests = []
    
    print("=" * 70)
    print("STARTING E2E BACKEND CONNECTIVITY & FUNCTIONALITY AUDIT")
    print("=" * 70)
    
    # 1. Health checks
    for path in ["/health", "/api/health"]:
        status, body, _ = make_request("GET", path)
        ok = status == 200 and isinstance(body, dict) and body.get("status") == "ok"
        tests.append((f"GET {path}", status, ok, body if not ok else f"version={body.get('version')}"))

    # 2. Stats
    status, body, _ = make_request("GET", "/api/stats")
    ok = status == 200 and isinstance(body, dict) and "supported_vendors" in body
    tests.append(("GET /api/stats", status, ok, f"vendors={body.get('supported_vendors')}, controls={body.get('security_controls')}" if ok else body))

    # 3. Static & Dashboard
    for path in ["/", "/training"]:
        status, body, _ = make_request("GET", path)
        ok = status == 200 and (b"<!DOCTYPE html>" in body or b"<html" in body or b"NetAudit" in body)
        tests.append((f"GET {path}", status, ok, f"HTML size={len(body)} bytes" if ok else str(body)[:100]))

    # 4. Analyze endpoint (raw text)
    sample_cfg = (SAMPLES / "hardened_ios.conf").read_text(encoding="utf-8") if (SAMPLES / "hardened_ios.conf").exists() else "hostname RTR1\nservice password-encryption\n"
    for path in ["/analyze", "/api/analyze"]:
        status, body, _ = make_request("POST", path, data={"config_text": sample_cfg, "vendor": "cisco_ios", "frameworks": ["CIS"]})
        ok = status == 200 and isinstance(body, dict) and "findings" in body and body.get("status") == "COMPLETED"
        tests.append((f"POST {path}", status, ok, f"vendor={body.get('vendor')}, findings={len(body.get('findings', []))}" if ok else body))

    # 5. Security QA
    for path in ["/qa", "/api/qa"]:
        status, body, _ = make_request("POST", path, data={"question": "Is password encryption configured?", "config_text": sample_cfg, "vendor": "cisco_ios"})
        ok = status == 200 and isinstance(body, dict) and "answer" in body
        tests.append((f"POST {path}", status, ok, f"answer={body.get('answer', '')[:40]}..., conf={body.get('confidence')}" if ok else body))

    # 6. Upload
    cisco_bytes = (SAMPLES / "hardened_ios.conf").read_bytes() if (SAMPLES / "hardened_ios.conf").exists() else b"hostname RTR1\nservice password-encryption\n"
    junos_bytes = (SAMPLES / "junos_srx.conf").read_bytes() if (SAMPLES / "junos_srx.conf").exists() else b"set system host-name SRX1\n"
    
    upload_files = [
        ("files", ("cisco_router.conf", cisco_bytes, "text/plain")),
        ("files", ("juniper_fw.conf", junos_bytes, "text/plain")),
    ]
    status, body, _ = make_request("POST", "/api/upload", is_multipart=True, files=upload_files, multipart_fields={"frameworks": ["CIS"]})
    ok = status == 200 and isinstance(body, dict) and "job_id" in body and "inventory" in body
    job_id = body.get("job_id") if ok else None
    tests.append(("POST /api/upload (bulk 2 files)", status, ok, f"job_id={job_id}, total={body.get('inventory', {}).get('counts', {}).get('total')}" if ok else body))

    if job_id:
        # 7. Inventory
        status, body, _ = make_request("GET", f"/api/inventory/{job_id}")
        ok = status == 200 and isinstance(body, dict) and "counts" in body
        tests.append((f"GET /api/inventory/{job_id}", status, ok, f"audited={body.get('counts', {}).get('audited')}" if ok else body))

        # 8. Device endpoints
        status, body, _ = make_request("GET", f"/api/device/{job_id}/0")
        ok = status == 200 and isinstance(body, dict) and "device" in body
        tests.append((f"GET /api/device/{job_id}/0", status, ok, f"vendor={body.get('device', {}).get('identity', {}).get('vendor')}, status={body.get('device', {}).get('status')}" if ok else body))

        status, body, hdrs = make_request("GET", f"/api/device/{job_id}/0/pdf")
        ok = status == 200 and isinstance(body, (bytes, bytearray)) and body.startswith(b"%PDF")
        tests.append((f"GET /api/device/{job_id}/0/pdf", status, ok, f"PDF bytes={len(body)}" if ok else str(body)[:100]))

        # 9. Re-eval
        status, body, _ = make_request("POST", f"/api/reeval/{job_id}")
        ok = status == 200 and isinstance(body, dict) and body.get("reeval") is True
        tests.append((f"POST /api/reeval/{job_id}", status, ok, "reeval completed successfully" if ok else body))

    # 10. Devices listing
    for path in ["/devices", "/api/devices"]:
        status, body, _ = make_request("GET", path)
        ok = status == 200 and isinstance(body, dict) and "devices" in body
        tests.append((f"GET {path}", status, ok, f"total_devices={body.get('total_devices', 0)}" if ok else body))

    # 11. Findings listing
    for path in ["/findings", "/api/findings"]:
        status, body, _ = make_request("GET", path)
        ok = status == 200 and isinstance(body, dict) and "findings" in body
        tests.append((f"GET {path}", status, ok, f"total_findings={body.get('total_findings', 0)}" if ok else body))

    # 12. Compliance listing
    for path in ["/compliance", "/api/compliance"]:
        status, body, _ = make_request("GET", path)
        ok = status == 200 and isinstance(body, dict) and "jobs" in body
        tests.append((f"GET {path}", status, ok, f"jobs_count={len(body.get('jobs', []))}" if ok else body))

    # 13. Fleet Analyze
    fleet_files = [
        ("files", ("cisco_r1.conf", cisco_bytes, "text/plain")),
        ("files", ("juniper_r2.conf", junos_bytes, "text/plain")),
    ]
    status, body, _ = make_request("POST", "/api/fleet/analyze", is_multipart=True, files=fleet_files, multipart_fields={"frameworks": ["CIS"]})
    ok = status == 200 and isinstance(body, dict) and "fleet_summary" in body and "devices" in body
    fleet_job_id = body.get("job_id") if ok else None
    tests.append(("POST /api/fleet/analyze", status, ok, f"job_id={fleet_job_id}, total={body.get('fleet_summary', {}).get('total_devices')}, avg_risk={body.get('fleet_summary', {}).get('avg_risk_score')}" if ok else body))

    if fleet_job_id:
        # 14. Fleet anomalies
        status, body, _ = make_request("GET", f"/api/fleet/{fleet_job_id}/anomalies")
        ok = status == 200 and isinstance(body, dict) and "anomaly_reports" in body
        tests.append((f"GET /api/fleet/{fleet_job_id}/anomalies", status, ok, f"reports={len(body.get('anomaly_reports', []))}" if ok else body))

    # 15. NLP Query
    nlp_payload = {"requirement": "Ensure password encryption is enabled and strong ciphers are configured", "job_id": job_id}
    status, body, _ = make_request("POST", "/api/nlp/query", data=nlp_payload)
    ok = status == 200 and isinstance(body, dict) and "nlp_results" in body
    tests.append(("POST /api/nlp/query", status, ok, f"nlp_results={len(body.get('nlp_results', []))}, evals={len(body.get('evaluation_results', []))}" if ok else body))

    # 16. Training Queue & Items
    status, body, _ = make_request("GET", "/training/queue")
    ok = status == 200 and isinstance(body, list)
    queue_len = len(body) if ok else 0
    first_item_id = body[0]["id"] if ok and len(body) > 0 else None
    tests.append(("GET /training/queue", status, ok, f"queue_items={queue_len}" if ok else body))

    if first_item_id:
        status, body, _ = make_request("GET", f"/training/{first_item_id}")
        ok = status == 200 and isinstance(body, dict) and body.get("id") == first_item_id
        tests.append((f"GET /training/{first_item_id}", status, ok, f"vendor={body.get('vendor')}, line={body.get('source_line')}" if ok else body))

    # 17. Training Preview
    preview_payload = {
        "vendor": "cisco_ios",
        "pattern": "service password-encryption",
        "field": "password_encryption",
        "extraction_strategy": "exact",
        "regex_pattern": None,
        "original_line": "service password-encryption"
    }
    status, body, _ = make_request("POST", "/training/preview", data=preview_payload)
    ok = status == 200 and isinstance(body, dict) and body.get("result") == "FOUND"
    tests.append(("POST /training/preview", status, ok, f"result={body.get('result')}, val={body.get('extracted_value')}" if ok else body))

    # 18. Training Mappings CRUD (create, approve, disable, reject, delete)
    mapping_payload = {
        "mapping_id": "test-e2e-mapping-001",
        "vendor": "cisco_ios",
        "pattern": "banner motd #Unauthorized Access Prohibited#",
        "field": "login_banner_present",
        "extraction_strategy": "exact",
        "regex_pattern": None,
        "approval_state": "pending",
        "status": "pending"
    }
    status, body, _ = make_request("POST", "/training", data=mapping_payload)
    ok = status == 200 and isinstance(body, dict) and body.get("mapping_id") == "test-e2e-mapping-001"
    tests.append(("POST /training (create mapping)", status, ok, f"mapping_id={body.get('mapping_id')}" if ok else body))

    status, body, _ = make_request("GET", "/training/history")
    ok = status == 200 and isinstance(body, list)
    tests.append(("GET /training/history", status, ok, f"total_mappings={len(body)}" if ok else body))

    status, body, _ = make_request("POST", "/training/test-e2e-mapping-001/approve")
    ok = status == 200 and isinstance(body, dict) and body.get("approval_state") == "approved"
    tests.append(("POST /training/{id}/approve", status, ok, f"state={body.get('approval_state')}" if ok else body))

    status, body, _ = make_request("POST", "/training/test-e2e-mapping-001/disable")
    ok = status == 200 and isinstance(body, dict) and body.get("status") == "disabled"
    tests.append(("POST /training/{id}/disable", status, ok, f"status={body.get('status')}" if ok else body))

    status, body, _ = make_request("POST", "/training/test-e2e-mapping-001/reject")
    ok = status == 200 and isinstance(body, dict) and body.get("approval_state") == "rejected"
    tests.append(("POST /training/{id}/reject", status, ok, f"state={body.get('approval_state')}" if ok else body))

    status, body, _ = make_request("DELETE", "/training/test-e2e-mapping-001")
    ok = status == 200 and isinstance(body, dict) and body.get("status") == "deleted"
    tests.append(("DELETE /training/{id}", status, ok, f"status={body.get('status')}" if ok else body))

    # 19. Training Suggest & AI Suggest
    status, body, _ = make_request("POST", "/training/suggest", data={"line": "banner motd #Unauthorized#", "context": "", "vendor": "cisco_ios"})
    ok = status == 200 and isinstance(body, dict) and "field" in body
    tests.append(("POST /training/suggest", status, ok, f"field={body.get('field')}, confidence={body.get('confidence')}" if ok else body))

    status, body, _ = make_request("POST", "/training/ai_suggest", data={"source_line": "banner motd #Unauthorized#", "vendor": "cisco_ios"})
    ok = status == 200 and isinstance(body, dict) and "field" in body
    tests.append(("POST /training/ai_suggest", status, ok, f"field={body.get('field')}, confidence={body.get('confidence')}" if ok else body))

    print("\nRESULTS SUMMARY:")
    print("-" * 75)
    passed_count = 0
    for name, code, ok, detail in tests:
        mark = "PASS" if ok else "FAIL"
        if ok:
            passed_count += 1
        print(f"[{mark}] ({code}) {name:<42} -> {detail}")
    print("-" * 75)
    print(f"TOTAL: {passed_count}/{len(tests)} endpoints passing.")
    return passed_count == len(tests)

if __name__ == "__main__":
    success = run_suite()
    sys.exit(0 if success else 1)
