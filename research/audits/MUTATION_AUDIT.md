# Mutation Audit: zkNetAudit Semantic Robustness Verification

**Document Version:** 1.0 (Final Submission Gate)  
**Date:** September 2026  
**Venue Target:** USENIX Security '27  
**Evaluated Platforms:** Cisco IOS (16 production Stanford backbone configs) & Juniper Junos (10 production Internet2 backbone configs)  
**Source Code:** `research/zk-compliance/analysis/mutation_test.py`  
**Raw Manifests:** `research/zk-compliance/reference/mutants/cisco_ios/manifest.json`, `reference/mutants/juniper_junos/manifest.json`  
**Result Tables:** `research/zk-compliance/results/rq5_mutation_cisco_ios.tsv`, `results/rq5_mutation_juniper_junos.tsv`

---

## 1. Executive Summary & Required Scope Statement

Across the 26 real-world production backbone configurations (16 Cisco IOS, 10 Juniper Junos), the compliance-sensitive mutation engine generated and evaluated **325 targeted security mutants** spanning **13 distinct security control classes**.

### Mandatory Scope Limitation
The 100% detection rate is valid specifically for the evaluated mutation corpus and must be stated in the manuscript as:
> **“100% detection over the evaluated mutation corpus.”**
*It must NOT be generalized to imply that the auditor will detect 100% of all arbitrary human typos, obscure vendor dialect options, or unmodeled syntax.*

### Key Empirical Metrics
* **Total Evaluated Mutants:** 325 (192 Cisco IOS, 133 Juniper Junos)
* **Detection Rate:** 325 / 325 (100.0%)
* **Missed Regressions:** 0 / 325 (0.0%)
* **False Passes:** 0 / 325 (0.0%)
* **Mean Collateral Control Movement:** 0.00 across all classes

---

## 2. Distribution by Mutation Category

| Mutation Class | Cisco IOS Mutants | Juniper Junos Mutants | Total Mutants | Target CIS Control | Primary Direction | Detection Rate | False Passes | Mean Collateral |
| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: |
| **aaa** | 16 | 10 | 26 | CIS-IOS-1.1.1 / CIS-JUNOS-AAA-CENTRALISED | Harden / Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **banner** | 16 | 10 | 26 | CIS-IOS-1.6 / CIS-JUNOS-LOGIN-BANNER | Harden / Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **credentials** | 16 | 10 | 26 | CIS-IOS-1.4.1 / CIS-JUNOS-ROOT-AUTH-HASHED | Harden / Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **idle-timeout** | 0* | 10 | 10 | CIS-JUNOS-IDLE-TIMEOUT (*IOS in probe suite) | Harden / Weaken | 10 / 10 (100%) | 0 | 0.00 |
| **logging** | 16 | 10 | 26 | CIS-IOS-2.2.2 / CIS-JUNOS-SYSLOG-DESTINATION | Harden / Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **mgmt-acl** | 0* | 10 | 10 | CIS-JUNOS-MGMT-FILTER (*IOS in probe suite) | Weaken / Harden | 10 / 10 (100%) | 0 | 0.00 |
| **mgmt-http** | 32 | 10 | 42 | CIS-IOS-2.1 / CIS-JUNOS-NO-JWEB-HTTP | Weaken & Harden | 42 / 42 (100%) | 0 | 0.00 |
| **mgmt-transport** | 0* | 10 | 10 | CIS-JUNOS-NO-CLEARTEXT-SERVICES | Weaken | 10 / 10 (100%) | 0 | 0.00 |
| **ntp** | 16 | 10 | 26 | CIS-IOS-2.3 / CIS-JUNOS-NTP-CONFIGURED | Harden / Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **password-policy** | 16 | 10 | 26 | CIS-IOS-1.1-PWD / CIS-JUNOS-PWD-MIN-LENGTH | Harden / Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **snmp-default** | 16 | 10 | 26 | CIS-IOS-1.5.2 / CIS-JUNOS-SNMP-DEFAULT | Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **snmp-write** | 16 | 10 | 26 | CIS-IOS-1.5-WRITE / CIS-JUNOS-SNMP-NO-WRITE | Weaken | 26 / 26 (100%) | 0 | 0.00 |
| **ssh-version** | 32 | 13 | 45 | CIS-IOS-2.1.1.6 / CIS-JUNOS-SSH-V2 | Weaken & Harden | 45 / 45 (100%) | 0 | 0.00 |
| **TOTAL** | **192** | **133** | **325** | **13 Security Controls** | **Both** | **325 / 325 (100%)** | **0** | **0.00** |

*\*Note: In Cisco IOS, idle timeout and management ACL mutations were evaluated inside the 14 live device behavioral probes (`nos/probe.sh`) rather than offline static mutations to assess dynamic socket closing.*

---

## 3. Lexical vs. Semantic Analysis: What Do These Mutations Test?

A critical question is whether these 325 mutants merely test superficial token/regex matching or true semantic interpretation.

### Determination: True Structural & Semantic Mutations
1. **Hierarchical Block Scoping (AST Navigation):**
   - In Cisco IOS, VTY commands (`exec-timeout`, `transport input telnet`) must be scoped strictly under `line vty 0 4`. Injecting these commands at the top level or under interface blocks is semantically invalid. The mutation engine places them inside matching sub-modes (`under_vty`).
   - In Juniper Junos, configurations are nested curly-brace hierarchies. Direct string appending destroys document structure. The mutation engine (`_walk`, `braces_insert`, `replace_leaf`, `braces_drop_block`) traverses the AST to insert statements at the exact tree path:
     - `interfaces` $\to$ `lo0` $\to$ `unit 0` $\to$ `family inet` $\to$ `filter` $\to$ `input protect-re;`
     - `system` $\to$ `services` $\to$ `telnet;`
     - `system` $\to$ `root-authentication` $\to$ `encrypted-password "<hash>";`
2. **Negative Logic and Implicit Absence:**
   - Security controls often enforce that insecure services must *not* exist (e.g., HTTP server, default SNMP communities). In these controls, passing is derived from the *absence* of directives.
   - Injecting `ip http server` or `snmp-server community public RO` transitions a previously passing or ambiguous state to an explicit `FAIL`.
3. **Cryptographic Algorithm Discrimination:**
   - Password controls do not merely look for the keyword `password`. They test cryptographic hash identifiers (e.g. `$6$` for SHA-512 crypt in Junos, `enable secret 5` for MD5 crypt vs. `enable password` Type 7 reversible or cleartext passwords in Cisco IOS).
4. **Clean Decoupling (Collateral Movement = 0.00):**
   - Each mutant caused a state change *only* on the intended control, leaving the other 12 controls unaffected. If the parser relied on fragile full-text heuristics, local edits would induce cascading parse failures.

---

## 4. Hardest and Nontrivial Mutation Examples

### Example 1: Junos Hierarchical ACL Deletion (`CIS-JUNOS-MGMT-FILTER`)
* **Mutation Class:** `mgmt-acl`
* **Original Construct:**
  ```text
  interfaces {
      lo0 {
          unit 0 {
              family inet {
                  filter {
                      input protect-re;
                  }
              }
          }
      }
  }
  ```
* **Modified Construct:** Entire `filter { input protect-re; }` block excised via `braces_drop_all(("interfaces", "lo0"), "filter")`.
* **Expected Result:** `FAIL`
* **Actual Result:** `FAIL` (Transitioned from `PASS` $\to$ `FAIL`)
* **Affected Control:** Loopback interface management plane filter protection.
* **Why Security-Relevant:** Leaves router Routing Engine (RE) directly vulnerable to line-rate DDoS attacks and unauthorized BGP/SSH access.

### Example 2: Junos Triple-Block Centralized AAA Deletion (`CIS-JUNOS-AAA-CENTRALISED`)
* **Mutation Class:** `aaa`
* **Original Construct:** Configured with RADIUS server clusters and authentication order.
* **Modified Construct:** Composite edit dropping leaf `authentication-order` under `system`, and dropping entire nested blocks `radius-server { ... }` and `tacplus-server { ... }`.
* **Expected Result:** `FAIL`
* **Actual Result:** `FAIL` (Transitioned from `PASS` $\to$ `FAIL`)
* **Affected Control:** Centralized AAA enforcement.
* **Why Security-Relevant:** Forces device to rely solely on local fallback credentials, eliminating centralized revocation and audit logs.

### Example 3: Cisco IOS Insecure Management Transport (`CIS-IOS-2.1.1.6`)
* **Mutation Class:** `ssh-version`
* **Original Construct:** Device without explicit SSH version (auditor emits `NEEDS_REVIEW` due to platform ambiguity).
* **Modified Construct:** Injected `ip ssh version 1`.
* **Expected Result:** `FAIL`
* **Actual Result:** `FAIL` (Transitioned from `NEEDS_REVIEW` $\to$ `FAIL`)
* **Affected Control:** SSH protocol version hardening.
* **Why Security-Relevant:** SSHv1 is cryptographically broken (vulnerable to CRC32 compensation attacks and session hijacking).

### Example 4: Junos Leaf Overwrite vs. Duplicate Leaf (`CIS-JUNOS-IDLE-TIMEOUT`)
* **Mutation Class:** `idle-timeout`
* **Original Construct:** `idle-timeout 0;` (disabled)
* **Modified Construct:** `replace_leaf(("system", "login"), r"idle-timeout\b", "idle-timeout 5;")` replaces the leaf rather than appending a second leaf.
* **Expected Result:** `PASS`
* **Actual Result:** `PASS` (Transitioned from `FAIL` $\to$ `PASS`)
* **Affected Control:** Inactive terminal session termination.
* **Why Security-Relevant:** Prevents unattended terminal takeover on abandoned management sessions.

---

## 5. Audit Finding and Conclusion

The 325-mutant evaluation is **VERIFIED WITH SCOPE**. The mutants represent genuine semantic and structural alterations across 13 security-critical controls on operational backbone networks. The auditor achieved 100% detection with 0 false passes and 0 collateral errors across this corpus. The manuscript accurately scopes this claim to the evaluated mutation set.
