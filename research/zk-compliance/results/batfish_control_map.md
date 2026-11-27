# Batfish Control Decidability Mapping

This document maps all 13 Cisco IOS controls and 13 Juniper Junos controls evaluated by zkNetAudit's CIS rule packs against Batfish's Vendor-Independent (VI) and vendor-specific properties (`nodeProperties`, `interfaceProperties`, `vendorFamily`, and Batfish questions).

---

## 1. Environment & Batfish Available Properties

- **Batfish Engine Version**: `2026.08.27.3685` (Docker image: `batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c`)
- **Python Client**: `pybatfish==2026.9.17.3748`

### Top-Level Properties Extracted by Batfish:
1. **`nodeProperties`**:
   - `NTP_Servers`, `NTP_Source_Interface`
   - `Logging_Servers`, `Logging_Source_Interface`
   - `DNS_Servers`, `DNS_Source_Interface`
   - `TACACS_Servers`, `TACACS_Source_Interface`
   - `SNMP_Trap_Servers`, `SNMP_Source_Interface`
   - `IP_Access_Lists`, `Route_Filter_Lists`, `Routing_Policies`
2. **`interfaceProperties`**:
   - `Incoming_Filter_Name`, `Outgoing_Filter_Name`
   - `Admin_Up`, `Active`, `Primary_Address`, `All_Prefixes`, `MTU`
3. **`vendorFamily` (Cisco IOS & NX-OS)**:
   - `aaa.newModel`, `aaa.authentication.login`
   - `banners.login`, `banners.motd`
   - `enableSecret`
   - `lines[vty].transportInput`, `lines[vty].execTimeoutMinutes`, `lines[vty].execTimeoutSeconds`, `lines[vty].inputAccessList`, `lines[vty].aaaAuthenticationLoginList`
   - `logging.on`, `logging.buffered`, `logging.hosts`
   - `services.password-encryption.enabled`
   - `ssh.version`
4. **`vendorFamily` (Juniper Junos)**:
   - `rootAuthenticationEncryptedPassword`
   - `systemAuthenticationOrder` (e.g. `['GROUP_RADIUS', 'PASSWORD']`)
   - `tacplusServers`
   - `lines` (`auxiliary`, `console`, `ssh`, `telnet`)
5. **Specialized Questions**:
   - `snmpCommunityClients(community=...)`: Supported on Junos (returns `NO_SUCH_COMMUNITY` if absent), unsupported on Cisco.
   - `aaaAuthenticationLogin()`: Hygiene check identifying unauthenticated VTY lines.
   - `fileParseStatus()`, `parseWarning()`: Parse warnings and unrecognized syntax.

---

## 2. Cisco IOS Controls Mapping (13 Controls)

| # | Control ID | Rule Pack Intent | Batfish Decidability | Batfish Property / Question | Decision Rule & Logic |
|---|------------|------------------|----------------------|-----------------------------|------------------------|
| 1 | `CIS-IOS-1.1.1` | AAA authentication enabled (`aaa new-model`) | **Decidable by Batfish property** | `vendorFamily.cisco.aaa.newModel` | PASS if `aaa.newModel is True`; FAIL if `False` or unconfigured (`None`). |
| 2 | `CIS-IOS-1.2.2` | Secure VTY transport (SSH only, no cleartext) | **Decidable by Batfish property** | `vendorFamily.cisco.lines[vty].transportInput` | REVIEW if no VTY lines exist; PASS if all VTY lines have `transportInput` containing only `ssh` (no `telnet`/`all`/`none`); FAIL if cleartext permitted. |
| 3 | `CIS-IOS-1.2.9` | VTY idle timeout (`0 < timeout <= 600s`) | **Decidable by Batfish property** | `vendorFamily.cisco.lines[vty].execTimeoutMinutes / execTimeoutSeconds` | REVIEW if no VTY lines exist or timeout unconfigured; PASS if timeout $0 < 60 \times \text{mins} + \text{secs} \le 600$; FAIL if $> 600$ or $0$. |
| 4 | `CIS-IOS-1.4.1-1.4.2` | Enable secret hashed & password encryption enabled | **Decidable by Batfish property** | `vendorFamily.cisco.enableSecret` & `vendorFamily.cisco.services['password-encryption']` | PASS if `enableSecret` is set and `password-encryption.enabled is True`; FAIL otherwise. |
| 5 | `CIS-IOS-1.5.2-1.5.3` | Default SNMP communities disabled (no `public`/`private`) | **Not decidable** | None (`snmpCommunityClients` returns `UNSUPPORTED_DEVICE`) | Batfish drops community names during Cisco IOS model extraction. Verdict: REVIEW. |
| 6 | `CIS-IOS-2.1-HTTP-SERVER` | HTTP server disabled (`no ip http server`) | **Not decidable** | None | Batfish does not model Cisco HTTP daemon status (`ip http server`). Verdict: REVIEW. |
| 7 | `CIS-IOS-2.1.1.6` | SSH protocol version 2 configured | **Decidable by Batfish property** | `vendorFamily.cisco.ssh.version` | PASS if `ssh.version == 2`; FAIL if version is 1; REVIEW if unconfigured / `None`. |
| 8 | `CIS-IOS-2.2.2-2.2.4` | Logging enabled (remote syslog host or buffered) | **Decidable by Batfish property** | `nodeProperties.Logging_Servers` & `vendorFamily.cisco.logging.buffered` | PASS if logging enabled and (`Logging_Servers` non-empty or `logging.buffered` configured); FAIL if disabled or neither configured. |
| 9 | `CIS-IOS-1.2-VTY-ACCESS-CLASS` | Management ACL applied to VTY lines | **Decidable by Batfish property** | `vendorFamily.cisco.lines[vty].inputAccessList` | REVIEW if no VTY lines exist; PASS if any VTY has `inputAccessList` set; FAIL if VTY lines exist with no ACL. |
| 10 | `CIS-IOS-1.6-LOGIN-BANNER` | Login / MOTD banner present | **Decidable by Batfish property** | `vendorFamily.cisco.banners` | PASS if `banners` contains `'login'` or `'motd'` with non-empty text; FAIL if empty. |
| 11 | `CIS-IOS-1.1-PASSWORD-MIN-LENGTH` | Minimum password length $\ge 8$ | **Not decidable** | None | Batfish flags `security passwords min-length` as unsupported in `parseWarning`. Verdict: REVIEW. |
| 12 | `CIS-IOS-2.3-NTP-CONFIGURED` | NTP servers configured | **Decidable by Batfish property** | `nodeProperties.NTP_Servers` | PASS if `NTP_Servers` is non-empty; FAIL if empty. |
| 13 | `CIS-IOS-1.5-SNMP-NO-WRITE` | SNMP read-write communities disabled | **Not decidable** | None | Community access permissions (RO vs RW) are not retained in Batfish Cisco model. Verdict: REVIEW. |

---

## 3. Juniper Junos Controls Mapping (13 Controls)

| # | Control ID | Rule Pack Intent | Batfish Decidability | Batfish Property / Question | Decision Rule & Logic |
|---|------------|------------------|----------------------|-----------------------------|------------------------|
| 1 | `CIS-JUNOS-AAA-CENTRALISED` | Centralised AAA (RADIUS / TACACS) | **Decidable by Batfish property** | `vendorFamily.juniper.systemAuthenticationOrder` & `nodeProperties.TACACS_Servers` | PASS if `GROUP_RADIUS` or `TACACS` is in authentication order or `TACACS_Servers` non-empty; FAIL if only local password or unconfigured. |
| 2 | `CIS-JUNOS-IDLE-TIMEOUT` | Login idle timeout $\le 10$ min | **Partially decidable** | `vendorFamily.juniper.lines[*].execTimeoutMinutes` | Batfish tracks line timeouts, but Junos class-level idle timeout (`system login class ... idle-timeout`) is not mapped to line timeout (defaults to 0). Verdict: REVIEW. |
| 3 | `CIS-JUNOS-LOGIN-BANNER` | Login message / announcement configured | **Not decidable** | None | Batfish does not model Junos `system login message` or `announcement`. Verdict: REVIEW. |
| 4 | `CIS-JUNOS-MGMT-FILTER` | Loopback management firewall filter applied | **Decidable by Batfish property** | `interfaceProperties.Incoming_Filter_Name` (on `lo0.0` / mgmt) | PASS if `Incoming_Filter_Name` on loopback `lo0.0` is non-empty; FAIL if unconfigured. |
| 5 | `CIS-JUNOS-NO-CLEARTEXT-SERVICES` | Telnet & FTP disabled, SSH only | **Partially decidable** | `vendorFamily.juniper.lines` | Batfish registers a `telnet` line if `system services telnet` is enabled (allowing FAIL detection); FTP service is unmodeled. Ambiguous cases: REVIEW. |
| 6 | `CIS-JUNOS-NO-JWEB-HTTP` | J-Web HTTP server disabled | **Not decidable** | None | Batfish does not model Junos web-management HTTP service. Verdict: REVIEW. |
| 7 | `CIS-JUNOS-NTP-CONFIGURED` | NTP servers configured | **Decidable by Batfish property** | `nodeProperties.NTP_Servers` | PASS if `NTP_Servers` is non-empty; FAIL if empty. |
| 8 | `CIS-JUNOS-PASSWORD-MIN-LENGTH` | Password format / minimum length | **Not decidable** | None | Not modeled in Batfish VI model. Verdict: REVIEW. |
| 9 | `CIS-JUNOS-ROOT-AUTH-HASHED` | Root authentication password hashed | **Decidable by Batfish property** | `vendorFamily.juniper.rootAuthenticationEncryptedPassword` | PASS if non-empty hash string present; FAIL if `None`/empty. |
| 10 | `CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY` | No default `public` or `private` SNMP community | **Decidable by Batfish property** | `bf.q.snmpCommunityClients(community=...)` | PASS if Batfish returns `NO_SUCH_COMMUNITY` for both `public` and `private`; FAIL if either is configured. |
| 11 | `CIS-JUNOS-SNMP-NO-WRITE` | No SNMP community with RW access | **Not decidable** | None | `snmpCommunityClients` does not expose read/write authorization permissions. Verdict: REVIEW. |
| 12 | `CIS-JUNOS-SSH-V2` | SSH protocol version 2 enforced | **Not decidable** | None | Batfish Junos grammar does not model `system services ssh protocol-version v2`. Verdict: REVIEW. |
| 13 | `CIS-JUNOS-SYSLOG-DESTINATION` | Syslog destination configured | **Decidable by Batfish property** | `nodeProperties.Logging_Servers` | PASS if `Logging_Servers` is non-empty; FAIL if empty. |

---

## 4. Summary of Decidability

| Dialect | Decidable | Partially Decidable | Not Decidable | Total |
|---|---|---|---|---|
| **Cisco IOS** | **9** (AAA, VTY Transport, VTY Timeout, Enable Secret, SSH Version, Logging, VTY ACL, Banner, NTP) | **0** | **4** (SNMP Default, HTTP Server, Password Min Length, SNMP Write) | **13** |
| **Juniper Junos** | **6** (AAA Centralised, Management Filter, NTP, Root Auth, SNMP Default Community, Syslog Destination) | **2** (Idle Timeout, Cleartext Services) | **5** (Login Banner, J-Web HTTP, Password Min Length, SNMP Write, SSH Version) | **13** |
| **Total** | **15** | **2** | **9** | **26** |
