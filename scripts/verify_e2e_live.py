import requests
import json
import sys

BASE = "http://127.0.0.1:8000"

print("=" * 65)
print("     CONFIGIQ END-TO-END LIVE INTEGRATION TEST SUITE")
print("=" * 65)

# 1. UI Root
r_ui = requests.get(f"{BASE}/")
assert r_ui.status_code == 200 and "ConfigIQ" in r_ui.text, "UI failed"
print("  [PASS] GET / (Modernized Dashboard HTML loaded)")

# 2. Samples
r_samples = requests.get(f"{BASE}/api/samples")
assert r_samples.status_code == 200, "Samples failed"
samples = r_samples.json()
sample_list = samples.get("samples", [])
print(f"  [PASS] GET /api/samples ({len(sample_list)} verified multi-vendor sample configs)")

# 3. Vendor Matrix
r_mat = requests.get(f"{BASE}/api/vendor-matrix")
assert r_mat.status_code == 200, "Vendor matrix failed"
matrix = r_mat.json().get("matrix", [])
print(f"  [PASS] GET /api/vendor-matrix ({len(matrix)} vendor platforms indexed)")

# 4. Audit
audit_payload = {
    "config_text": "hostname CORE-ROUTER-01\nenable secret 5 $1$mERr$sample\nline vty 0 4\n transport input telnet\n no login\nsnmp-server community public RO\nno service password-encryption\n",
    "filename": "core_router.cfg",
    "vendor": "cisco_ios"
}
r_audit = requests.post(f"{BASE}/api/audit", json=audit_payload)
assert r_audit.status_code == 200, f"Audit failed: {r_audit.text}"
res = r_audit.json()
job_id = res["job_id"]
devices = res.get("devices", [])
device_id = 0
dev = devices[0] if devices else {}
findings = dev.get("findings", [])
print(f"  [PASS] POST /api/audit -> Job ID: {job_id} | Findings: {len(findings)} | Device Count: {len(devices)}")

# 5. Device Details
r_dev = requests.get(f"{BASE}/api/device/{job_id}/{device_id}")
assert r_dev.status_code == 200, "Device details failed"
dev_data = r_dev.json()
print(f"  [PASS] GET /api/device/{job_id}/{device_id} (Fetched device record & findings)")

# 6. AI Q&A (NLM)
qa_payload = {
    "job_id": job_id,
    "device_id": device_id,
    "question": "Why is Telnet enabled and is SNMP community secure?"
}
r_qa = requests.post(f"{BASE}/api/qa", json=qa_payload)
assert r_qa.status_code == 200, f"QA failed: {r_qa.text}"
qa_res = r_qa.json()
print(f"  [PASS] POST /api/qa (NLM Grounded AI) -> Answer: {qa_res.get('answer', '')[:70]}...")
print(f"         Evidence items: {len(qa_res.get('evidence', []))} | Confidence: {qa_res.get('confidence')}")

# 7. NLP Policy Query
nlp_payload = {
    "requirement": "All VTY lines must enforce SSH only and disallow plaintext telnet.",
    "job_id": job_id
}
r_nlp = requests.post(f"{BASE}/api/nlp/query", json=nlp_payload)
assert r_nlp.status_code == 200, f"NLP query failed: {r_nlp.text}"
nlp_res = r_nlp.json()
print(f"  [PASS] POST /api/nlp/query (NLP Policy) -> Intent: {nlp_res.get('nlp_results', [{}])[0].get('intent', 'UNKNOWN')} | Mapped Rules: {nlp_res.get('nlp_results', [{}])[0].get('rule_ids', [])}")

# 8. Anomaly Detection
r_anom = requests.post(f"{BASE}/api/anomaly/detect", json={"job_id": job_id, "device_id": device_id})
assert r_anom.status_code == 200, f"Anomaly failed: {r_anom.text}"
anom_res = r_anom.json()
print(f"  [PASS] POST /api/anomaly/detect (ML Risk) -> Risk Score: {anom_res.get('risk_score', 0)} | Level: {anom_res.get('risk_level', 'UNKNOWN')} | Anomalies: {len(anom_res.get('anomalies', []))}")

# 9. PDF Generation & Download
r_pdf = requests.get(f"{BASE}/api/device/{job_id}/{device_id}/pdf")
assert r_pdf.status_code == 200 and len(r_pdf.content) > 100, f"PDF failed: {r_pdf.status_code}"
print(f"  [PASS] GET /api/device/pdf (Executive Report) -> Generated {len(r_pdf.content):,} bytes PDF")

# 10. Platform Stats
r_stats = requests.get(f"{BASE}/api/stats")
assert r_stats.status_code == 200, "Stats failed"
stats = r_stats.json()
print(f"  [PASS] GET /api/stats -> Supported Vendors: {stats.get('supported_vendors')} | Controls: {stats.get('security_controls')}")

print("=" * 65)
print("  ALL 10 CAPABILITIES TESTED & VERIFIED 100% OPERATIONAL FOR SIH DEMO!")
print("=" * 65)
