# DRAFT: I will review and freeze it before labelling starts.

# Junos Compliance Labelling Rubric (13 CIS Controls)

This document defines the labelling rubric for human annotators in the blind, two-labeller ground-truth study of 13 Juniper Junos security controls in `zkNetAudit`. 

Labellers must follow this rubric strictly. For each (configuration, control) pair, labellers assign:
- **label**: `PASS`, `FAIL`, or `NEEDS_REVIEW`
- **evidence_line_numbers**: Line number(s) in the configuration providing evidence, or `absent` if the verdict is derived from the conclusive absence of a stanza
- **confidence**: `1` (Low), `2` (Medium), or `3` (High)
- **notes**: Optional observations explaining ambiguities or edge cases

---

## General Labelling Principles

1. **Junos Statement Evaluation**: Junos configurations can be presented in either **hierarchical/braces format** (`system { services { ssh; } }`) or **flat/set format** (`set system services ssh`). Both represent the exact same semantic model. Evidence line numbers must point to the specific leaf line(s) in the reviewed file.
2. **Active vs. Inactive Statements**: 
   - In braces format: `inactive: <statement>` means the statement is configured but deactivated.
   - In set format: `deactivate <statement>` renders the target path inactive.
   - **Inactive statements MUST NOT be treated as active configuration.**
3. **Conclusive Absence vs. Ambiguous Absence**:
   - **Conclusive Absence**: When a feature is disabled by default unless explicitly configured, the absence of the stanza in the configuration is conclusive proof of its inactive state.
   - **Ambiguous Absence**: When a feature has a default that varies across Junos software releases (e.g., SSH protocol version or password minimum length) and the release cannot be proven from configuration text alone, absence MUST be labelled `NEEDS_REVIEW`.

---

## Summary of the 13 Controls

| Control ID | Control Name | Benchmark Ref | Default on Absence |
| :--- | :--- | :--- | :--- |
| `CIS-JUNOS-AAA-CENTRALISED` | Centralised AAA Authentication | CIS 6.3.1, 6.8 | Local auth only (FAIL) |
| `CIS-JUNOS-NO-CLEARTEXT-SERVICES` | Disable Cleartext Management Transports | CIS 6.10.6, 6.10.7 | Disabled by default (PASS) |
| `CIS-JUNOS-IDLE-TIMEOUT` | Interactive CLI Idle Timeout | CIS 6.6.3 | No timeout / Infinite (FAIL) |
| `CIS-JUNOS-ROOT-AUTH-HASHED` | Root Authentication Encrypted Password | CIS 6.6.12, 6.9.1 | No hashed secret (FAIL) |
| `CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY` | No Default SNMP Communities (`public`/`private`) | CIS 5.1 | SNMP disabled / No default (PASS) |
| `CIS-JUNOS-NO-JWEB-HTTP` | Disable Unencrypted J-Web HTTP Server | CIS 6.10.2.1 | Disabled by default (PASS) |
| `CIS-JUNOS-SSH-V2` | Restrict SSH to Protocol Version 2 | CIS 6.10.1.2 | Release-dependent (NEEDS_REVIEW) |
| `CIS-JUNOS-SYSLOG-DESTINATION` | Syslog Logging Destination Configured | CIS 6.12.1 | No logging destination (FAIL) |
| `CIS-JUNOS-MGMT-FILTER` | Loopback (`lo0.0`) Firewall Filter Applied | CIS 2.1, 3.10 | No filter / Unrestricted (FAIL) |
| `CIS-JUNOS-LOGIN-BANNER` | Login Message or Announcement Banner | CIS 6.6.8 | No banner (FAIL) |
| `CIS-JUNOS-PASSWORD-MIN-LENGTH` | Enforce Minimum Password Length ($\ge 8$) | CIS 6.6.11 | Release-dependent (NEEDS_REVIEW) |
| `CIS-JUNOS-NTP-CONFIGURED` | Network Time Protocol (NTP) Servers Configured | CIS 6.7.1 | No NTP sync (FAIL) |
| `CIS-JUNOS-SNMP-NO-WRITE` | No Writable SNMP Communities | CIS 5.5 | Default read-only / Disabled (PASS) |

---

## Detailed Control Specifications

### 1. `CIS-JUNOS-AAA-CENTRALISED`
- **Control Name**: Centralised AAA Authentication (RADIUS / TACACS+)
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Sections 6.3.1 ("Ensure external AAA is used") and 6.8 ("Radius-server / Tacplus-server / Radius-options").
- **Intent**: Remote administrative access must authenticate against centralized AAA infrastructure (RADIUS or TACACS+) rather than relying solely on local device credentials.
- **Criteria**:
  - **PASS**: `system authentication-order` explicitly includes `radius` and/or `tacplus`, OR active remote server stanzas exist under `system radius-server` or `system tacplus-server`.
  - **FAIL**: Neither `system authentication-order` naming radius/tacplus nor any `radius-server` / `tacplus-server` stanza is configured (device relies solely on local database).
  - **NEEDS_REVIEW**: `authentication-order` is present but names only `password`, or remote servers are configured in alternate routing-instances whose binding to management logins is ambiguous.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS Administration Library, "Configuring User Authentication Order".
  - *Behavior*: In Junos OS, if `system authentication-order` is omitted, the router defaults to local password authentication only. This is a **conclusive absence** indicating non-compliance (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        authentication-order [ tacplus radius ];
        tacplus-server {
            198.51.100.10 secret "$9$123456789";
        }
    }
    ```
    *Verdict*: PASS. Cites lines for authentication-order and tacplus-server.
  - *Example B (FAIL - Set format)*:
    ```junos
    set system host-name core-re0
    set system root-authentication encrypted-password "$6$rounds=10000$saltsalt$hashed..."
    ```
    *Verdict*: FAIL. Evidence: `absent`. No centralized AAA server or authentication order configured.

---

### 2. `CIS-JUNOS-NO-CLEARTEXT-SERVICES`
- **Control Name**: Disable Cleartext Management Transports
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Sections 6.10.6 ("Ensure Telnet is Not Set") and 6.10.7 ("Ensure Reverse Telnet is Not Set").
- **Intent**: Insecure, unencrypted interactive management protocols (Telnet, FTP, Finger, xnm-clear-text) must not be offered.
- **Criteria**:
  - **PASS**: No cleartext management service (`telnet`, `ftp`, `finger`, `xnm-clear-text`) is actively configured under `system services`. Remote access is either unconfigured or restricted to `ssh`.
  - **FAIL**: Any cleartext management service (`telnet`, `ftp`, `finger`, or `xnm-clear-text`) is configured and active under `system services`.
  - **NEEDS_REVIEW**: Service statements appear within deactivated blocks or conditional apply-groups where active status is uncertain.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS CLI User Guide, "system services".
  - *Behavior*: Junos does not enable Telnet, FTP, or Finger by default. Services are only offered if explicitly present. This is a **conclusive absence** (PASS).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        services {
            ssh;
        }
    }
    ```
    *Verdict*: PASS. Only secure SSH transport is enabled; no cleartext services present.
  - *Example B (FAIL - Set format)*:
    ```junos
    set system services ssh
    set system services telnet
    ```
    *Verdict*: FAIL. Cites line for `set system services telnet`.

---

### 3. `CIS-JUNOS-IDLE-TIMEOUT`
- **Control Name**: Interactive CLI Exec Idle Timeout
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.6.3 ("Ensure Idle Timeout is set for all Login Classes").
- **Intent**: Interactive management CLI sessions must automatically terminate after an inactivity period between 1 and 10 minutes ($1 \le \text{timeout} \le 600$ seconds).
- **Criteria**:
  - **PASS**: `idle-timeout` is configured globally under `system login` or within login classes, with a value between 1 and 10 minutes (inclusive), and no active class has a timeout of 0 (infinite) or $> 10$ minutes.
  - **FAIL**: No `idle-timeout` is configured anywhere, OR `idle-timeout 0` is configured (disabling timeouts), OR any active login class specifies an `idle-timeout` exceeding 10 minutes ($> 600$ seconds).
  - **NEEDS_REVIEW**: Different login classes configure conflicting timeouts and it is ambiguous whether all interactive users are bounded $\le 10$ minutes.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS CLI User Guide, "idle-timeout".
  - *Behavior*: In Junos OS, if `idle-timeout` is omitted, the default is 0 (sessions remain open indefinitely without timing out). This is a **conclusive absence** of protection (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        login {
            idle-timeout 10;
        }
    }
    ```
    *Verdict*: PASS. 10 minutes (600 seconds) complies with the $\le 10$ minute threshold.
  - *Example B (FAIL - Braces format)*:
    ```junos
    system {
        login {
            class super-user-unlimited {
                idle-timeout 0;
            }
        }
    }
    ```
    *Verdict*: FAIL. `idle-timeout 0` leaves sessions permanently connected.

---

### 4. `CIS-JUNOS-ROOT-AUTH-HASHED`
- **Control Name**: Root Authentication Encrypted Password
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Sections 6.9.1 ("Ensure a complex Root Password is Set") and 6.6.12 ("Ensure SHA512 is used to hash local passwords").
- **Intent**: The root account must be protected by a one-way cryptographically hashed password; plain-text passwords must never be stored.
- **Criteria**:
  - **PASS**: `system root-authentication encrypted-password` is present with a valid password hash (e.g., `$6$`, `$1$`, `$5$`, `$9$`), AND no `plain-text-password` statement is present.
  - **FAIL**: `system root-authentication encrypted-password` is absent, OR `system root-authentication plain-text-password` is present.
  - **NEEDS_REVIEW**: The encrypted-password field contains a malformed hash or empty quoted string.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS Initial Configuration Guide, "Setting the Root Password".
  - *Behavior*: While a fresh Junos device requires a root password before the first `commit`, in configuration files exported or audited offline, absence of `encrypted-password` means no hashed root credential is configured. Junos has no default password. This is a **conclusive absence** (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Set format)*:
    ```junos
    set system root-authentication encrypted-password "$6$rounds=10000$SALTstr$xyz987hashed..."
    ```
    *Verdict*: PASS. Cites root-authentication encrypted-password line.
  - *Example B (FAIL - Braces format)*:
    ```junos
    system {
        root-authentication {
            plain-text-password "SecretRootPass123!";
        }
    }
    ```
    *Verdict*: FAIL. Plain-text password is stored in the configuration.

---

### 5. `CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY`
- **Control Name**: Prohibit Default SNMP Communities
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 5.1 ("Ensure Common SNMP Community Strings are NOT used").
- **Intent**: Well-known, default SNMP community names (`public` and `private`) must not be used.
- **Criteria**:
  - **PASS**: Neither `public` nor `private` is configured as an SNMP community (case-insensitive). If SNMP is not configured at all, this control passes.
  - **FAIL**: Any active `snmp community` statement defines `public` or `private`.
  - **NEEDS_REVIEW**: Dynamic or parameterized community definitions where the string value is obscured.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS Network Management Guide, "snmp".
  - *Behavior*: In Junos OS, SNMP is disabled by default, and no default community strings are instantiated unless explicitly configured. This is a **conclusive absence** (PASS).
- **Synthetic Examples**:
  - *Example A (PASS - Set format)*:
    ```junos
    set snmp community "NOC-RO-Auth-Str" authorization read-only
    ```
    *Verdict*: PASS. No `public` or `private` community defined.
  - *Example B (FAIL - Braces format)*:
    ```junos
    snmp {
        community public {
            authorization read-only;
        }
    }
    ```
    *Verdict*: FAIL. Default community `public` configured.

---

### 6. `CIS-JUNOS-NO-JWEB-HTTP`
- **Control Name**: Disable Unencrypted J-Web HTTP Server
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.10.2.1 ("Ensure Web-Management is not Set to HTTP").
- **Intent**: Unencrypted HTTP access to the J-Web graphical management interface must be disabled.
- **Criteria**:
  - **PASS**: `system services web-management http` is absent or deactivated. (Secure `web-management https` may be present).
  - **FAIL**: `system services web-management http` is configured and active.
  - **NEEDS_REVIEW**: Web management is configured within an alternate routing instance or virtual router with ambiguous binding.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS CLI User Guide, "web-management".
  - *Behavior*: J-Web web-management is disabled by default. If `web-management http` is absent, HTTP is not served. This is a **conclusive absence** (PASS).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        services {
            web-management {
                https {
                    system-generated-certificate;
                }
            }
        }
    }
    ```
    *Verdict*: PASS. Only HTTPS is configured; HTTP is absent.
  - *Example B (FAIL - Set format)*:
    ```junos
    set system services web-management http interface fxp0.0
    ```
    *Verdict*: FAIL. Cites the `web-management http` line.

---

### 7. `CIS-JUNOS-SSH-V2`
- **Control Name**: Restrict SSH to Protocol Version 2
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.10.1.2 ("Ensure SSH is Restricted to Version 2").
- **Intent**: The SSH management server must explicitly enforce SSH protocol version 2, disabling vulnerable SSHv1.
- **Criteria**:
  - **PASS**: `system services ssh protocol-version v2` is explicitly configured and active.
  - **FAIL**: `system services ssh protocol-version v1` is configured, or SSH is configured to permit v1 fallback.
  - **NEEDS_REVIEW**: `system services ssh` is active, but `protocol-version` is omitted/absent.
- **Default Behavior on Absence**:
  - *Reference*: CIS Juniper OS Benchmark v2.1.0, Section 6.10.1.2; Juniper Networks Technical Documentation.
  - *Behavior*: In Junos OS versions prior to 15.1, the default SSH configuration accepted both version 1 and version 2 connections. In Junos 15.1 and later, the software default was updated to protocol version 2 only. Because the running Junos version cannot be reliably deduced from the configuration text alone, absence of `protocol-version` is an **ambiguous absence** and MUST be labelled `NEEDS_REVIEW`. (Note: if SSH is not enabled at all, note in the comments; if SSH is enabled without `protocol-version`, label `NEEDS_REVIEW`).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        services {
            ssh {
                protocol-version v2;
            }
        }
    }
    ```
    *Verdict*: PASS. Explicit `protocol-version v2` configured.
  - *Example B (NEEDS_REVIEW - Set format)*:
    ```junos
    set system services ssh
    set system services ssh connection-limit 10
    ```
    *Verdict*: NEEDS_REVIEW. SSH is enabled, but `protocol-version` is absent; default depends on whether Junos release is $<$ 15.1 or $\ge$ 15.1.

---

### 8. `CIS-JUNOS-SYSLOG-DESTINATION`
- **Control Name**: Syslog Logging Destination Configured
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.12.1 ("Ensure External SYSLOG Host is Set with Any Facility and Informational Level").
- **Intent**: The device must generate and retain audit logs by directing syslog messages to an external syslog server (`host`) or an on-box log file (`file`).
- **Criteria**:
  - **PASS**: Active syslog destination configured via `system syslog host <ip>` and/or `system syslog file <filename>`.
  - **FAIL**: No `system syslog host` or `system syslog file` stanza is present (or `system syslog` is empty/inactive).
  - **NEEDS_REVIEW**: Syslog stanzas exist but all facilities are set to `none` or disabled.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS System Basics and Services Administration Guide, "syslog".
  - *Behavior*: In candidate or stripped configurations where `system syslog` is omitted, Junos does not emit syslog messages. This is a **conclusive absence** (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        syslog {
            host 198.51.100.25 {
                any info;
                authorization info;
            }
            file messages {
                any notice;
            }
        }
    }
    ```
    *Verdict*: PASS. Both external host and local file logging destinations configured.
  - *Example B (FAIL - Braces format)*:
    ```junos
    system {
        host-name aggregation-01;
    }
    ```
    *Verdict*: FAIL. Evidence: `absent`. No syslog configuration present.

---

### 9. `CIS-JUNOS-MGMT-FILTER`
- **Control Name**: Routing Engine Protection Filter Applied to Loopback (`lo0.0`)
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 2.1 ("Ensure 'Protect RE' Firewall Filter is set for inbound traffic to the Routing Engine") and Section 3.10 ("Ensure inbound firewall filter is set for Loopback interface").
- **Intent**: Management and control plane traffic destined to the Junos Routing Engine (RE) must be filtered by applying an input firewall filter on the loopback interface `lo0.0`.
- **Criteria**:
  - **PASS**: An active input filter is bound to `interfaces lo0 unit 0 family inet filter input <filter-name>` (or `family inet6 filter input`).
  - **FAIL**: No input filter is applied to `interfaces lo0 unit 0`, or interface `lo0` is entirely absent from configuration.
  - **NEEDS_REVIEW**: A filter is applied to a non-zero unit on `lo0` (e.g. `lo0.1` inside a VRF) or the filter is applied as output rather than input.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Day One Guide: *Securing the Routing Engine*, Chapter 2.
  - *Behavior*: Unlike platforms with automatic control-plane protection, Junos delivers all transit-plane packets addressed to any local interface directly to the Routing Engine without filtering unless an explicit input filter is placed on `lo0.0`. Omission is a **conclusive absence** of protection (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Set format)*:
    ```junos
    set interfaces lo0 unit 0 family inet filter input RE-PROTECT-FILTER
    set interfaces lo0 unit 0 family inet address 198.51.100.1/32
    ```
    *Verdict*: PASS. Cites the loopback filter input line.
  - *Example B (FAIL - Braces format)*:
    ```junos
    interfaces {
        lo0 {
            unit 0 {
                family inet {
                    address 198.51.100.1/32;
                }
            }
        }
    }
    ```
    *Verdict*: FAIL. Loopback address configured but no `filter input` stanza bound.

---

### 10. `CIS-JUNOS-LOGIN-BANNER`
- **Control Name**: Legal Login Message / Announcement Banner
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.6.8 ("Ensure login message is set").
- **Intent**: A legal warning notice must be displayed to users prior to (pre-login) or immediately upon (post-login) authentication.
- **Criteria**:
  - **PASS**: Either `system login message "<text>"` or `system login announcement "<text>"` is configured with meaningful notification text.
  - **FAIL**: Neither `system login message` nor `system login announcement` is configured.
  - **NEEDS_REVIEW**: A message/announcement stanza is present but contains only empty quotes `""` or whitespace.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS Administration Guide, "Configuring Login Messages".
  - *Behavior*: In Junos OS, no login message or announcement is displayed if these stanzas are omitted. This is a **conclusive absence** (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        login {
            message "UNAUTHORIZED ACCESS IS PROHIBITED. All sessions logged.";
        }
    }
    ```
    *Verdict*: PASS. Cites login message line.
  - *Example B (FAIL - Set format)*:
    ```junos
    set system login class operator permissions view
    ```
    *Verdict*: FAIL. Evidence: `absent`. No login message or announcement present.

---

### 11. `CIS-JUNOS-PASSWORD-MIN-LENGTH`
- **Control Name**: Enforce Minimum Password Length ($\ge 8$)
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.6.11 ("Ensure local passwords are at least 10 characters"). *Note: The zkNetAudit control threshold enforces length $\ge 8$.*
- **Intent**: Local user password policy must require passwords of at least 8 characters.
- **Criteria**:
  - **PASS**: `system login password minimum-length <N>` is configured with $N \ge 8$.
  - **FAIL**: `system login password minimum-length <N>` is configured with $N < 8$.
  - **NEEDS_REVIEW**: `system login password minimum-length` is absent/omitted.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS CLI User Guide, "password (system login)".
  - *Behavior*: Junos OS applies an internal built-in default minimum length (typically 6 characters in modern Junos releases, but historically variable across older versions). Because the effective length cannot be verified from the configuration alone without firmware context, omission is an **ambiguous absence** and MUST be labelled `NEEDS_REVIEW`.
- **Synthetic Examples**:
  - *Example A (PASS - Set format)*:
    ```junos
    set system login password minimum-length 12
    ```
    *Verdict*: PASS. Configured length $12 \ge 8$.
  - *Example B (NEEDS_REVIEW - Braces format)*:
    ```junos
    system {
        login {
            user netadmin {
                class super-user;
            }
        }
    }
    ```
    *Verdict*: NEEDS_REVIEW. `password minimum-length` omitted; default is firmware-dependent.

---

### 12. `CIS-JUNOS-NTP-CONFIGURED`
- **Control Name**: Network Time Protocol (NTP) Servers Configured
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 6.7.1 ("Ensure External NTP Servers are set").
- **Intent**: The device must synchronize its system clock with external authoritative NTP time servers.
- **Criteria**:
  - **PASS**: One or more `system ntp server <address>` statements are configured and active.
  - **FAIL**: No `system ntp server` stanzas are configured.
  - **NEEDS_REVIEW**: NTP servers are configured under custom non-default routing-instances or marked inactive.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS System Administration Guide, "ntp".
  - *Behavior*: NTP is not enabled by default in Junos OS, and no default NTP time sources are configured. This is a **conclusive absence** (FAIL).
- **Synthetic Examples**:
  - *Example A (PASS - Braces format)*:
    ```junos
    system {
        ntp {
            server 192.0.2.100;
            server 198.51.100.100;
        }
    }
    ```
    *Verdict*: PASS. Cites lines for ntp server statements.
  - *Example B (FAIL - Set format)*:
    ```junos
    set system host-name core-edge-01
    ```
    *Verdict*: FAIL. Evidence: `absent`. No NTP server configured.

---

### 13. `CIS-JUNOS-SNMP-NO-WRITE`
- **Control Name**: Prohibit Writable SNMP Communities
- **Benchmark Reference**: CIS Juniper OS Benchmark v2.1.0, Section 5.5 ("Ensure SNMP Write Access is not set").
- **Intent**: SNMP community strings must not allow write / modification permissions (`authorization read-write` or `rw`).
- **Criteria**:
  - **PASS**: All configured SNMP communities have read-only access (e.g., `authorization read-only`, or authorization omitted which defaults to read-only), OR SNMP is entirely absent.
  - **FAIL**: Any configured community includes `authorization read-write` (or `write` / `rw`).
  - **NEEDS_REVIEW**: Community authorization uses customized MIB views or routing instances where write capabilities cannot be evaluated from configuration text.
- **Default Behavior on Absence**:
  - *Reference*: Juniper Networks Junos OS Network Management Guide, "snmp community".
  - *Behavior*: If `authorization` is omitted from a configured community, Junos OS defaults to `read-only`. If SNMP is omitted entirely, SNMP is disabled. This is a **conclusive absence** of write permissions (PASS).
- **Synthetic Examples**:
  - *Example A (PASS - Set format)*:
    ```junos
    set snmp community "MonitorOnly" authorization read-only
    ```
    *Verdict*: PASS. Community explicitly restricted to read-only.
  - *Example B (FAIL - Braces format)*:
    ```junos
    snmp {
        community "NetworkRW" {
            authorization read-write;
        }
    }
    ```
    *Verdict*: FAIL. `authorization read-write` configured.
