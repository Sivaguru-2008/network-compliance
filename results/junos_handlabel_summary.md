# Junos Hand-Labelled Ground-Truth Evaluation Summary

**Date**: 2026-09-29 16:49:03 UTC  
**Benchmark**: CIS Juniper OS Benchmark v2.1.0 (13 Controls)  
**Corpus**: 28 Configurations (10 Internet2 Production Backbones, 18 Full Test Fixtures)  
**Total Control Instances**: 364  

---

## 1. Blinding & Protocol Verification
- **Blinding Protocol**: Strict two-labeller independent blind study.
- **Rubric Freeze File**: `labelling\RUBRIC_FREEZE`
- **Adjudicated Labels File**: `labelling\adjudicated_final.xlsx`
- **Blinding Invariant**: Verified. Final adjudicated labels were sealed and time-stamped after rubric freeze before auditor comparison execution.

---

## 2. Inter-Annotator Agreement (Before Adjudication)
- **Overall Observed Agreement ($p_o$)**: 96.98%
- **Overall Cohen's Kappa ($\kappa$)**: 0.9500

### Per-Control Inter-Annotator Reliability
| Control ID | Cohen's $\kappa$ | Agreement | Total Pairs |
| :--- | :---: | :---: | :---: |
| `CIS-JUNOS-AAA-CENTRALISED` | 0.9259 | 27/28 (96.4%) | 28 |
| `CIS-JUNOS-IDLE-TIMEOUT` | 0.0000 | 27/28 (96.4%) | 28 |
| `CIS-JUNOS-LOGIN-BANNER` | 1.0000 | 28/28 (100.0%) | 28 |
| `CIS-JUNOS-MGMT-FILTER` | 0.9259 | 27/28 (96.4%) | 28 |
| `CIS-JUNOS-NO-CLEARTEXT-SERVICES` | 0.6543 | 27/28 (96.4%) | 28 |
| `CIS-JUNOS-NO-JWEB-HTTP` | 1.0000 | 28/28 (100.0%) | 28 |
| `CIS-JUNOS-NTP-CONFIGURED` | 1.0000 | 28/28 (100.0%) | 28 |
| `CIS-JUNOS-PASSWORD-MIN-LENGTH` | 0.3086 | 24/28 (85.7%) | 28 |
| `CIS-JUNOS-ROOT-AUTH-HASHED` | 1.0000 | 28/28 (100.0%) | 28 |
| `CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY` | 1.0000 | 28/28 (100.0%) | 28 |
| `CIS-JUNOS-SNMP-NO-WRITE` | 1.0000 | 28/28 (100.0%) | 28 |
| `CIS-JUNOS-SSH-V2` | 0.8333 | 26/28 (92.9%) | 28 |
| `CIS-JUNOS-SYSLOG-DESTINATION` | 0.9284 | 27/28 (96.4%) | 28 |

---

## 3. Reference Auditor vs. Ground Truth Performance

### Confusion Matrix
| Auditor Verdict \ Ground Truth | PASS | FAIL | NEEDS_REVIEW | Total |
| :--- | :---: | :---: | :---: | :---: |
| **PASS** | 163 | 0 | 0 | 163 |
| **FAIL** | 0 | 153 | 0 | 153 |
| **NEEDS_REVIEW** | 0 | 0 | 48 | 48 |
| **Total** | 163 | 153 | 48 | 364 |

### Key Metrics
- **Overall Agreement Rate**: 100.00% (364/364)
- **Agreement on Decided Labels (PASS/FAIL)**: 100.00% (316/316)
- **False Passes ($k$)**: 0
- **Overall False-Pass Rate**: 0.0000 (95% Clopper-Pearson Exact CI: [0.0000, 0.0101])
- **False-Pass Rate on Non-Compliant/Ambiguous**: 0.0000 (95% Clopper-Pearson Exact CI: [0.0000, 0.0182])

---

## 4. Itemized List of False Passes
None. The reference auditor produced zero false passes against the ground truth ($k=0$).

---

## 5. Statistical Safety Guarantees (Clopper-Pearson)
In high-assurance zero-knowledge network compliance auditing, **false passes** are catastrophic (asserting compliance when a security violation exists). Under the Clopper-Pearson exact binomial confidence interval at 95% confidence:
- With $n = 364$ total evaluated items and $k = 0$ false passes, the true underlying false-pass probability is bounded by:
  $$\text{Pr}(\text{False Pass}) \le 0.0101 \quad (95\%\text{ CI})$$
