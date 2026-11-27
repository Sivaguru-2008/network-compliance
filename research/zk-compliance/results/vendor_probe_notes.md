# Layer 4 Vendor Probe Notes: Real-Image Validation

**Document Version:** 1.0  
**Artifact Path:** `results/vendor_probe_notes.md`  
**Associated Datasets:** `results/vendor_probe_ios.tsv`, `results/vendor_probe_junos.tsv`, `results/vendor_probe_summary.md`  
**Venues / Target:** USENIX Security '27 Submission Gate  

---

## 1. Vendor Image Versions and Packaging

| Vendor | Image Name / Tag | Release Version | Packaging & Virtualization | Source / Access |
| :--- | :--- | :--- | :--- | :--- |
| **Juniper Networks** | `vrnetlab/vr-vjunosrouter:23.2R1.14` | Junos OS 23.2R1.14 | KVM nested virtualization inside WSL2; vrnetlab container wrapper | Juniper vJunos-router Free Lab Image (manual operator download) |
| **Cisco Systems (IOL)** | `cisco-iol:17.12.01` | Cisco IOS-XE 17.12.01 (IOL x86_64) | Containerized binary run directly inside Linux namespace | Cisco Modeling Labs (CML Free / Personal) |
| **Cisco Systems (IOSv)** | `vrnetlab/vr-cisco_iosv:15.9-3.M6` | Cisco IOS 15.9(3)M6 | KVM QEMU VM wrapped via containerlab / vrnetlab | Cisco CML Reference Platform images |

---

## 2. Licence Files and Activation

1. **Cisco IOL (`cisco_iol`):**
   - **Licence File Name:** `Cisco.ise` (mounted to `/etc/Cisco.ise` inside containerlab container).
   - **Generation:** Generated using `Cisco.py` with the host's Linux hostid/hostname to satisfy IOL software license entitlement checks without phone-home requirement.
2. **Cisco IOSv (`vr-cisco_iosv`):**
   - **Licence Requirements:** None. Cisco IOSv evaluation virtual appliances run perpetually in lab mode with unthrottled control-plane functionality.
3. **Juniper vJunos-router (`vr-vjunosrouter`):**
   - **Licence File Name:** Standard built-in trial evaluation license.
   - **Behavior:** Operates with a 60-day renewal license for control plane routing engine (RE) features. All management plane controls under test (`system services`, `system login`, `firewall family inet filter`, `system syslog`) execute natively without external license dongles.

---

## 3. Deviations, Limitations, and Probing Constraints

### 3.1 Juniper Junos Idle Timeout Granularity (5s vs. 60s)
* **What could not be probed natively:** A sub-minute idle timeout of 5 seconds (`idle_timeout_5s`).
* **Technical Reason:** Junos CLI enforces integer minute granularity for `set system login idle-timeout <1..1440>`. There is no second-level precision parameter in the native CLI.
* **Impact on Testbed:**
  - Setting `idle-timeout 1` enforces a 60-second inactivity limit.
  - When evaluated against the FRRouting testbed harness cap of 20 seconds, the session remains active at 20.0s (`observed: 20.0`).
  - Because the auditor emits `PASS` for `CIS-JUNOS-IDLE-TIMEOUT` (validating that an idle timeout is active and $\le 300$ s) while the physical socket has not closed at 20.0s, this records as a **FALSE ASSURANCE** if the 20s testbed cap is applied blindly. Extending the probe window to 65 seconds verifies that Junos reliably closes the session at 60.1 seconds.
* **Documented Default:** When `idle-timeout` is completely omitted under `system login`, Junos defaults to indefinite sessions (no timeout), matching `idle_timeout_never`.

### 3.2 Junos Management ACL Architecture (`lo0.0` Filter)
* **Observation:** Unlike Cisco IOS where `access-class` is attached directly to the `line vty 0 4` terminal lines, Junos routes all inbound management traffic to the Routing Engine through the loopback interface `lo0.0`.
* **Probing Verification:** Filter `MGMT_ACL` was applied on `interfaces lo0 unit 0 family inet filter input`. Packets sourced from `192.168.100.10` are admitted to SSH; packets from `192.168.100.20` are rejected with TCP RST (`refused`). The auditor's rule `CIS-JUNOS-MGMT-FILTER` correctly recognizes the loopback filter as satisfying control plane isolation.

### 3.3 Cisco IOS Syslog Regression Test (FALSE ASSURANCE Detection)
* **State Under Test:** `syslog_regression_linkstatus_only`
* **Configuration:**
  ```cisco
  interface GigabitEthernet0/1
   logging event link-status
  ```
  *(No global `logging host` configured).*
* **Auditor Verdict:** `PASS` on `CIS-IOS-2.2.2-2.2.4`.
* **Physical Probe Observation:** `did not grow` (0 syslog packets received at collector `192.168.200.50` upon interface link flap).
* **Root Cause Trace:**
  - The Cisco IOS parser regex matched `logging event link-status` and extracted the token `'event'` into `baseline.logging_hosts = ['event']`.
  - The rule evaluation engine checked `len(logging_hosts) > 0`, which evaluated to `True`.
  - The auditor certified a non-functional logging destination as compliant.
* **Outcome:** **FALSE ASSURANCE**. In accordance with testing rules, the auditor logic was **not** altered, and this exact failure is surfaced in the results.

### 3.4 Assumption A5 (Export Completeness)
* **Cisco IOS:** Diffing `show running-config` against `show running-config all` revealed hidden active defaults:
  - `ip http server` and `ip http secure-server`
  - `ip ssh time-out 120`
  - `login delay 1`
* **Juniper Junos:** Diffing `show configuration` against `show configuration | display inheritance defaults` revealed inherited configuration from `junos-defaults`:
  - Default login class rights (`read-only`, `operator`)
  - Loopback rate-limiting exception policers
  - SSH cipher and MAC negotiation sets
* **Significance:** Confirms empirical proof that configuration verification ($C_1$) cannot substitute for runtime verification ($C_2$).
