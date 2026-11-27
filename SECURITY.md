# Security Policy

## 🛡 Security Guarantees & Threat Model

**ConfigIQ** and **zkNetAudit** are designed specifically for mission-critical, air-gapped, and privacy-sensitive infrastructure.

### Core Security Tenets
1. **Air-Gapped & Zero Cloud Dependency:** The auditor operates 100% offline. It makes zero external HTTP/socket requests, requires no cloud telemetry, and sends no data off-premise.
2. **Zero False-Pass Guarantee:** Compliance evaluation enforces strict failure-conservative defaults. Ambiguous syntax, implicit vendor defaults, and missing configurations evaluate to `FAIL` or `NEEDS_REVIEW` — never `PASS`.
3. **Cryptographic Zero-Knowledge Attestation:** zkNetAudit enables network operators to prove mathematical compliance to external auditors without disclosing proprietary topology, internal IP allocations, access-lists, or cryptographic credentials. Min-entropy leakage is mathematically bounded to $\le 1.0$ bit.
4. **Credential Redaction:** The pipeline automatically detects and redacts passwords, pre-shared keys (PSKs), private keys, and SNMP community strings during normalization.

---

## 🚨 Reporting a Vulnerability

If you discover a security vulnerability, parser bypass, or verification flaw:

1. **Do not open a public issue.**
2. Send an email describing the issue, reproduction steps, and configuration sample to:
   **sivaguru.rm.research@gmail.com** (or via private GitHub Security Advisory).
3. We acknowledge reports within 48 hours and provide a remediation patch timeline.
