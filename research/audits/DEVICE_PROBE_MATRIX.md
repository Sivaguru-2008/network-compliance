# Device Behavioral Probe Matrix: zkNetAudit Validation

**Document Version:** 1.0 (Final Submission Gate)  
**Date:** September 2026  
**Venue Target:** USENIX Security '27  
**Testbed System:** FRRouting (FRR) 10.5.1 running under Linux kernel 6.6 / WSL2  
**Source Code:** `research/zk-compliance/nos/probe.sh`, `research/zk-compliance/analysis/device_probe.py`  
**Raw Artifacts:** `research/zk-compliance/results/rq9_device_probe.tsv`, `results/rq9_behaviour.tsv`, `nos/captures/*.conf`

---

## 1. What “14/14” Actually Means

In the evaluation of zkNetAudit:
- **14 does NOT mean 14 separate physical routers.**
- **14 does NOT mean 14 independent network operating system vendors.**
- **14 does NOT mean 14 compliance rule packs.**

Specifically, **14 means 14 behavioral test probe evaluations** executed across **7 distinct emulated NOS boot configurations (scenarios)**, assessing **8 specific CIS Benchmark security controls** plus **1 export-completeness infrastructure check (evaluating Assumption A5)**.

### Clarification of “0 False Assurance”
The claim “0 false assurance” must not be presented as an unprovable universal negative about all possible networking states. The exact, measurable empirical statement is:
> *“Across the 14 behavioral probes evaluated on running FRRouting instances, the in-proof auditor produced zero instances where a non-compliant runtime behavior was certified with a PASS verdict (0 false passes). Disagreements between the auditor and runtime state were strictly conservative (issuing FAIL or NEEDS_REVIEW on compliant or ambiguous states).”*

---

## 2. Complete Device Probe Matrix

| Probe # | Scenario | Device / NOS | Input / State | Expected Runtime Behavior | Actual Runtime Behavior | Exported Config | zk Verdict | Outcome | What It Establishes | What It Does NOT Establish |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **1** | `idle_timeout_5s` | FRRouting 10.5.1 | `line vty` with `exec-timeout 0 5` | Terminate idle VTY session in $\le 20$ s | Session terminated at 4.5 s | `exec-timeout 0 5` present | PASS (CIS-IOS-1.2.9) | **Agree** | Auditor extracts timeout and issues PASS; NOS enforces idle session teardown. | Does not test non-standard VTY groupings, console lines, or ASIC timer offload. |
| **2** | `idle_timeout_never` | FRRouting 10.5.1 | `line vty` with `exec-timeout 0 0` | Session remains open indefinitely (cap 20 s) | Session stayed open through 20.0 s cap | `exec-timeout 0 0` present | FAIL (CIS-IOS-1.2.9) | **Agree** | Inactive timeout disabled; auditor emits FAIL; device leaves session open. | Behavior under network keepalive failure or TCP RST injection. |
| **3** | `mgmt_acl_on` | FRRouting 10.5.1 | Sequence ACL permit 127.0.0.1; connection from 127.0.0.1 | Connection admitted to login prompt | Admitted ("User Access Verification") | `access-class vtyacl` present | FAIL (CIS-IOS-1.2-VTY-ACCESS-CLASS) | **Harness Check** | Infrastructure sanity check: harness successfully connects to local NOS socket. | Not a compliance test; verifies probe harness socket reachability. |
| **4** | `mgmt_acl_on` | FRRouting 10.5.1 | Sequence ACL permit 127.0.0.1; connection from 127.0.0.2 | Connection refused by management plane | Connection refused immediately | `access-class vtyacl` present | FAIL (CIS-IOS-1.2-VTY-ACCESS-CLASS) | **Conservative** | Device enforces ACL restriction; auditor conservatively emits FAIL due to named vs numeric ACL dialect mismatch. Safe direction. | Line-rate hardware TCAM filtering on physical switch fabric. |
| **5** | `mgmt_acl_off` | FRRouting 10.5.1 | `line vty` without `access-class`; connection from 127.0.0.2 | Connection admitted (unauthorized access) | Connection admitted to login prompt | `access-class` absent | FAIL (CIS-IOS-1.2-VTY-ACCESS-CLASS) | **Agree** | Unrestricted management plane allows unauthorized session; auditor catches missing ACL and emits FAIL. | External firewall or Control Plane Policing (CoPP) upstream. |
| **6** | `mgmt_acl_on` | FRRouting 10.5.1 | `service password-encryption`, `enable password` | Plaintext secret absent from exported config | Plaintext secret string absent | Password hash present | FAIL (CIS-IOS-1.4.1-1.4.2) | **Conservative** | NOS protects secret; auditor conservatively flags legacy `enable password` syntax (requires modern `enable secret`). | Resistance of credential hash to offline GPU cracking. |
| **7** | `credentials_plain` | FRRouting 10.5.1 | `enable password lab-enable-secret` without encryption | Plaintext secret exposed in config | String `lab-enable-secret` present in cleartext | Plaintext secret present | FAIL (CIS-IOS-1.4.1-1.4.2) | **Agree** | Auditor detects cleartext credential in configuration text and emits FAIL; verified on device export. | Memory/buffer exposure in running process core dumps. |
| **8** | `banner_on` | FRRouting 10.5.1 | `banner motd line AUTHORIZED-USE-ONLY...` | Legal warning displayed before login prompt | Banner string displayed on connection | `banner motd` present | PASS (CIS-IOS-1.6-LOGIN-BANNER) | **Agree** | Configured warning banner parsed as PASS and actually displayed to incoming network users. | Legal sufficiency of banner wording under specific jurisdictions. |
| **9** | `banner_on` | FRRouting 10.5.1 | Raw TCP socket on port 2605 | Session carries cleartext payload on the wire | Cleartext greeting and prompt readable off wire | No `transport input ssh` | NEEDS_REVIEW (CIS-IOS-1.2.2) | **Conservative** | Wire protocol is unencrypted; auditor conservatively flags absence of explicit SSH as NEEDS_REVIEW (never false PASS). | Presence of external IPsec or WireGuard encapsulation. |
| **10** | `banner_off` | FRRouting 10.5.1 | No banner configured in NOS | No legal notice shown on connection | Standard prompt with no warning banner | Banner absent | FAIL (CIS-IOS-1.6-LOGIN-BANNER) | **Agree** | Missing login banner detected by auditor as FAIL; confirmed absent on socket connection. | Out-of-band serial console / terminal server banner display. |
| **11** | `banner_off` | FRRouting 10.5.1 | CLI configured with `log file <path> informational` | Active logging destination receives events | Log file size grew after executing commands | `log file` line OMITTED by FRR export | FAIL (CIS-IOS-2.2.2-2.2.4) | **Conservative** | Device actively logs events; auditor reports FAIL because exported text lacks the directive. | Upstream SIEM log ingestion or syslog delivery. |
| **12** | `banner_off` | FRRouting 10.5.1 | Dynamic comparison of active daemon vs `show running-config` | Export reflects active configuration state | Log directive missing from `show running-config` | `log` directive absent | n/a (Assumption A5 test) | **A5 Finding** | **Empirical proof of C1 $\neq$ C2:** Proves that NOS export mechanisms can omit active configuration directives. | Auditor correctness (the auditor parsed what was signed; the NOS export dropped it). |
| **13** | `banner_off` | FRRouting 10.5.1 | Inspection of open OS listening sockets | No SNMP service listening on UDP 161 | Process listens only on TCP 2605; UDP 161 absent | SNMP absent | PASS by absence (CIS-IOS-1.5.2-1.5.3) | **Agree** | Passing "by absence" in auditor is confirmed: NOS daemon holds no open SNMP listening sockets. | Ephemeral or demand-activated SNMP agents. |
| **14** | `banner_off` | FRRouting 10.5.1 | Inspection of open OS listening sockets | No HTTP daemon listening on TCP 80/443 | Process holds no HTTP/HTTPS sockets | HTTP absent | NEEDS_REVIEW (CIS-IOS-2.1-HTTP-SERVER) | **Conservative** | Device is secure (no HTTP service), but auditor flags absence as NEEDS_REVIEW due to IOS default-enable ambiguity. | Independent web services running on separate host namespaces. |

---

## 3. Summary of Behavioral Outcomes

* **Exact Agreements (7):** Probes 1, 2, 5, 7, 8, 10, 13. In every case, the compliance verdict (PASS or FAIL) matched the physical behavior of the device.
* **Conservative Disagreements (5):** Probes 4, 6, 9, 11, 14. In each case, the device exhibited secure or ambiguous behavior, and the auditor conservatively emitted FAIL or NEEDS_REVIEW. The verifier was told less than the full truth, but was never misled into false confidence.
* **Infrastructure Harness Check (1):** Probe 3. Confirmed socket reachability.
* **Assumption A5 Export Failure (1):** Probe 12. Demonstrated that FRRouting 10.5.1 omits an active `log file` directive from its exported `show running-config`. This provides concrete empirical evidence that verifying configuration text (C1) is not equivalent to verifying runtime forwarding state (C2).
* **False Assurance (0):** 0 instances where the auditor emitted PASS on a non-compliant device state.
