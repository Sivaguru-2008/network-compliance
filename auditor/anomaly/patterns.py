"""Rule-based suspicious pattern detection.

Each check inspects one or more Observation fields on the
SecurityBaselineModel and, when a suspicious pattern is detected,
produces a ConfigAnomaly with severity, CWE mapping, MITRE ATT&CK
reference, confidence score, and remediation guidance.
"""

from __future__ import annotations

import re
from typing import List

from auditor.models.baseline import SecurityBaselineModel, SnmpCommunity
from auditor.models.observation import CapabilityStatus, Observation

from .models import ConfigAnomaly, anomaly_id as _anomaly_id

# Well-known factory-default SNMP community strings.
_DEFAULT_COMMUNITIES = frozenset({
    "public", "private", "community", "default", "admin", "snmp",
    "monitor", "manager", "cisco", "secret",
})


class PatternDetector:
    """Detect suspicious configuration patterns in a SecurityBaselineModel."""

    def detect(
        self,
        baseline: SecurityBaselineModel,
        config_text: str = "",
        device_id: str = "unknown",
    ) -> List[ConfigAnomaly]:
        anomalies: List[ConfigAnomaly] = []

        # Run every check; each appends zero or more anomalies.
        for checker in (
            self._check_default_snmp_communities,
            self._check_enable_password_without_secret,
            self._check_no_password_min_length,
            self._check_password_encryption_disabled,
            self._check_telnet_enabled,
            self._check_http_management_enabled,
            self._check_snmp_agent_no_acl,
            self._check_ssh_version_1,
            self._check_no_management_acl,
            self._check_all_vty_telnet,
            self._check_no_login_banner,
            self._check_no_ntp,
            self._check_no_logging,
            self._check_no_aaa,
            self._check_vty_timeout_excessive,
            self._check_usb_auto_install,
            self._check_http_alongside_https,
            self._check_weak_snmp_version,
            self._check_excessive_snmp_communities,
            self._check_mixed_password_encryption,
            self._check_no_snmpv3_users,
            self._check_no_logging_hosts,
        ):
            anomalies.extend(checker(baseline, device_id))

        # Raw config text patterns (supplement, not replace).
        if config_text:
            anomalies.extend(self._check_config_text_patterns(config_text, device_id))

        return anomalies

    # =================================================================
    # Weak Credentials  (CWE-798, CWE-521)
    # =================================================================

    @staticmethod
    def _check_default_snmp_communities(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs: Observation = bl.snmp_communities
        if not obs.detected or not obs.value:
            return []
        hits: List[ConfigAnomaly] = []
        for comm in obs.value:
            if not isinstance(comm, SnmpCommunity):
                continue
            if comm.name.lower() in _DEFAULT_COMMUNITIES:
                hits.append(ConfigAnomaly(
                    anomaly_id=_anomaly_id(f"default_snmp_{comm.name}", dev),
                    severity="CRITICAL",
                    category="weak_credentials",
                    title=f"Default SNMP community '{comm.name}'",
                    description=(
                        f"The SNMP community string '{comm.name}' is a well-known "
                        "default. Attackers scan for these to enumerate network devices."
                    ),
                    evidence=[comm.source_line or f"snmp-server community {comm.name}"],
                    confidence=1.0,
                    remediation="Replace with a unique, high-entropy community string or migrate to SNMPv3.",
                    cwe_id="CWE-798",
                    mitre_attack_id="T1078",
                ))
        return hits

    @staticmethod
    def _check_enable_password_without_secret(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        pwd = bl.enable_password_present
        secret = bl.enable_secret_set
        if pwd.detected and pwd.value and (not secret.detected or not secret.value):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("enable_password_no_secret", dev),
                severity="HIGH",
                category="weak_credentials",
                title="Enable password without enable secret",
                description=(
                    "A reversible Type-7 enable password is configured but no "
                    "cryptographically hashed enable secret is set. The password "
                    "can be trivially decoded."
                ),
                evidence=[pwd.source_line or "enable password ***"],
                confidence=0.95,
                remediation="Remove 'enable password' and configure 'enable secret' using Type 5/8/9 hash.",
                cwe_id="CWE-521",
                mitre_attack_id="T1110",
            )]
        return []

    @staticmethod
    def _check_no_password_min_length(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.password_min_length
        if obs.detected and (obs.value is None or obs.value == 0):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_password_min_length", dev),
                severity="MEDIUM",
                category="weak_credentials",
                title="No password minimum length enforced",
                description=(
                    "The device does not enforce a minimum password length, "
                    "allowing trivially short passwords."
                ),
                evidence=[obs.source_line or "No security passwords min-length configured"],
                confidence=0.9,
                remediation="Configure 'security passwords min-length 12' (or higher).",
                cwe_id="CWE-521",
                mitre_attack_id="T1110",
            )]
        return []

    @staticmethod
    def _check_password_encryption_disabled(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.password_encryption
        if obs.detected and obs.value is False:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("password_encryption_disabled", dev),
                severity="HIGH",
                category="weak_credentials",
                title="Password encryption disabled",
                description=(
                    "Stored passwords are in clear text. Anyone with read access "
                    "to the configuration file can extract all local credentials."
                ),
                evidence=[obs.source_line or "no service password-encryption"],
                confidence=0.95,
                remediation="Enable 'service password-encryption' and rotate all passwords.",
                cwe_id="CWE-798",
                mitre_attack_id="T1552.001",
            )]
        return []

    # =================================================================
    # Excessive Exposure  (CWE-284)
    # =================================================================

    @staticmethod
    def _check_telnet_enabled(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.telnet_enabled
        acl = bl.management_acl_applied
        if obs.detected and obs.value is True:
            sev = "CRITICAL" if (not acl.detected or not acl.value) else "HIGH"
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("telnet_enabled", dev),
                severity=sev,
                category="excessive_exposure",
                title="Telnet enabled on management interface",
                description=(
                    "Telnet transmits credentials in plain text. "
                    "Passive eavesdropping can capture all administrator sessions."
                ),
                evidence=[obs.source_line or "transport input telnet"],
                confidence=1.0,
                remediation="Disable telnet; restrict VTY lines to 'transport input ssh'.",
                cwe_id="CWE-284",
                mitre_attack_id="T1557",
            )]
        return []

    @staticmethod
    def _check_http_management_enabled(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.http_server_enabled
        if obs.detected and obs.value is True:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("http_mgmt_enabled", dev),
                severity="HIGH",
                category="excessive_exposure",
                title="HTTP management enabled (plain-text web UI)",
                description=(
                    "The HTTP management server is active, exposing the web UI "
                    "over an unencrypted channel."
                ),
                evidence=[obs.source_line or "ip http server"],
                confidence=1.0,
                remediation="Disable HTTP server; use HTTPS only: 'no ip http server'.",
                cwe_id="CWE-284",
                mitre_attack_id="T1557",
            )]
        return []

    @staticmethod
    def _check_snmp_agent_no_acl(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        agent = bl.snmp_agent_enabled
        communities = bl.snmp_communities
        if not (agent.detected and agent.value is True):
            return []
        # Check whether any community has an ACL
        if communities.detected and communities.value:
            all_have_acl = all(
                isinstance(c, SnmpCommunity) and c.acl
                for c in communities.value
            )
            if all_have_acl:
                return []
        return [ConfigAnomaly(
            anomaly_id=_anomaly_id("snmp_no_acl", dev),
            severity="HIGH",
            category="excessive_exposure",
            title="SNMP agent enabled with no ACL restriction",
            description=(
                "The SNMP agent is active but one or more community strings lack "
                "an access-list restriction, allowing queries from any IP."
            ),
            evidence=[agent.source_line or "snmp-server enable"],
            confidence=0.9,
            remediation="Apply an ACL to every SNMP community: 'snmp-server community <name> <access> <ACL>'.",
            cwe_id="CWE-284",
            mitre_attack_id="T1018",
        )]

    @staticmethod
    def _check_ssh_version_1(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.ssh_version
        if obs.detected and obs.value is not None and obs.value < 2:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("ssh_v1_permitted", dev),
                severity="CRITICAL",
                category="protocol_downgrade",
                title="SSH version 1 permitted",
                description=(
                    "SSH protocol version 1 has known cryptographic weaknesses "
                    "and allows man-in-the-middle attacks."
                ),
                evidence=[obs.source_line or "ip ssh version 1"],
                confidence=1.0,
                remediation="Enforce SSH version 2 only: 'ip ssh version 2'.",
                cwe_id="CWE-327",
                mitre_attack_id="T1557",
            )]
        return []

    @staticmethod
    def _check_no_management_acl(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.management_acl_applied
        if obs.detected and obs.value is False:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_management_acl", dev),
                severity="HIGH",
                category="excessive_exposure",
                title="No management ACL applied",
                description=(
                    "Administrative access is not restricted to specific source "
                    "addresses. Any IP on the management network can attempt login."
                ),
                evidence=[obs.source_line or "No access-class applied to VTY lines"],
                confidence=0.9,
                remediation="Apply an access-class on VTY lines restricting management to trusted subnets.",
                cwe_id="CWE-284",
                mitre_attack_id="T1078",
            )]
        return []

    @staticmethod
    def _check_all_vty_telnet(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.vty_transport_input
        if obs.detected and obs.value:
            transports = [t.lower() for t in obs.value]
            if "telnet" in transports and "ssh" not in transports:
                return [ConfigAnomaly(
                    anomaly_id=_anomaly_id("vty_telnet_only", dev),
                    severity="CRITICAL",
                    category="excessive_exposure",
                    title="All VTY lines configured for telnet only",
                    description="VTY lines accept only telnet -- no secure shell is available.",
                    evidence=[obs.source_line or "transport input telnet"],
                    confidence=1.0,
                    remediation="Change to 'transport input ssh' on all VTY lines.",
                    cwe_id="CWE-284",
                    mitre_attack_id="T1557",
                )]
        return []

    # =================================================================
    # Missing Hardening  (CWE-1188)
    # =================================================================

    @staticmethod
    def _check_no_login_banner(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.login_banner_present
        if obs.detected and obs.value is False:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_login_banner", dev),
                severity="LOW",
                category="missing_hardening",
                title="No login banner configured",
                description=(
                    "A legal warning banner is required before login to support "
                    "prosecution of unauthorized access (often a regulatory "
                    "requirement)."
                ),
                evidence=[obs.source_line or "No banner motd / banner login configured"],
                confidence=0.85,
                remediation="Configure 'banner login' and 'banner motd' with legal notice.",
                cwe_id="CWE-1188",
                mitre_attack_id=None,
            )]
        return []

    @staticmethod
    def _check_no_ntp(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.ntp_servers
        if obs.detected and (not obs.value or len(obs.value) == 0):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_ntp_configured", dev),
                severity="MEDIUM",
                category="missing_hardening",
                title="No NTP servers configured",
                description=(
                    "Without NTP, log timestamps are unreliable. Forensic "
                    "investigations depend on accurate, correlated timestamps."
                ),
                evidence=["No ntp server / ntp peer lines found"],
                confidence=0.9,
                remediation="Configure at least two NTP servers from a trusted time source.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1070.006",
            )]
        return []

    @staticmethod
    def _check_no_logging(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.logging_enabled
        if obs.detected and obs.value is False:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_logging_configured", dev),
                severity="HIGH",
                category="missing_hardening",
                title="No logging / syslog configured",
                description=(
                    "Logging is disabled or not configured. Security events will "
                    "not be recorded, eliminating audit trail and breach detection."
                ),
                evidence=[obs.source_line or "No logging host or logging buffered configured"],
                confidence=0.9,
                remediation="Enable logging buffer and configure a remote syslog host.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1562.002",
            )]
        return []

    @staticmethod
    def _check_no_aaa(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.aaa_enabled
        if obs.detected and obs.value is False:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_aaa_authentication", dev),
                severity="HIGH",
                category="missing_hardening",
                title="No AAA authentication configured",
                description=(
                    "Without AAA, the device uses legacy line-based authentication "
                    "which lacks accountability and central policy enforcement."
                ),
                evidence=[obs.source_line or "No 'aaa new-model' present"],
                confidence=0.9,
                remediation="Enable 'aaa new-model' and configure TACACS+/RADIUS authentication.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1078",
            )]
        return []

    @staticmethod
    def _check_vty_timeout_excessive(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.vty_exec_timeout_seconds
        if not obs.detected or obs.value is None:
            return []
        timeout = obs.value
        if timeout == 0:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("vty_timeout_disabled", dev),
                severity="HIGH",
                category="missing_hardening",
                title="VTY idle timeout disabled (no timeout)",
                description=(
                    "exec-timeout is set to 0 (never). Unattended sessions "
                    "remain open indefinitely, creating a hijack risk."
                ),
                evidence=[obs.source_line or "exec-timeout 0 0"],
                confidence=1.0,
                remediation="Set exec-timeout to 10 minutes or less on all VTY lines.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1078",
            )]
        if timeout > 600:
            sev = "HIGH" if timeout > 3600 else "MEDIUM"
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("vty_timeout_excessive", dev),
                severity=sev,
                category="missing_hardening",
                title=f"VTY idle timeout excessively long ({timeout}s)",
                description=(
                    f"The VTY exec-timeout is {timeout} seconds "
                    f"({timeout // 60} min). CIS recommends 10 minutes or less."
                ),
                evidence=[obs.source_line or f"exec-timeout {timeout // 60} {timeout % 60}"],
                confidence=0.85,
                remediation="Reduce exec-timeout to 600 seconds (10 min) or less.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1078",
            )]
        return []

    @staticmethod
    def _check_usb_auto_install(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.usb_auto_install_disabled
        if obs.detected and obs.value is False:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("usb_auto_install_enabled", dev),
                severity="MEDIUM",
                category="missing_hardening",
                title="USB auto-install not disabled",
                description=(
                    "USB auto-install is enabled, allowing firmware and config "
                    "replacement via physical access."
                ),
                evidence=[obs.source_line or "USB auto-install enabled by default"],
                confidence=0.85,
                remediation="Disable with 'no usb-auto-install' or equivalent.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1200",
            )]
        return []

    # =================================================================
    # Protocol Downgrade
    # =================================================================

    @staticmethod
    def _check_http_alongside_https(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        http = bl.http_server_enabled
        https = bl.https_server_enabled
        if (http.detected and http.value is True
                and https.detected and https.value is True):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("http_alongside_https", dev),
                severity="MEDIUM",
                category="protocol_downgrade",
                title="HTTP enabled alongside HTTPS",
                description=(
                    "Both HTTP and HTTPS are active. An attacker can force a "
                    "downgrade to the unencrypted channel."
                ),
                evidence=[
                    http.source_line or "ip http server",
                    https.source_line or "ip http secure-server",
                ],
                confidence=0.9,
                remediation="Disable HTTP server; keep only HTTPS.",
                cwe_id="CWE-757",
                mitre_attack_id="T1557",
            )]
        return []

    @staticmethod
    def _check_weak_snmp_version(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        communities = bl.snmp_communities
        v3 = bl.snmp_v3_users_present
        if not communities.detected or not communities.value:
            return []
        has_default = any(
            isinstance(c, SnmpCommunity) and c.name.lower() in _DEFAULT_COMMUNITIES
            for c in communities.value
        )
        if has_default and (not v3.detected or not v3.value):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("weak_snmp_v1v2c", dev),
                severity="HIGH",
                category="protocol_downgrade",
                title="Weak SNMP (v1/v2c with default community, no v3)",
                description=(
                    "SNMP v1/v2c sends community strings in clear text and "
                    "offers no authentication. Combined with default community "
                    "strings this is easily exploitable."
                ),
                evidence=[c.source_line or f"snmp-server community {c.name}"
                          for c in communities.value
                          if isinstance(c, SnmpCommunity) and c.name.lower() in _DEFAULT_COMMUNITIES],
                confidence=0.95,
                remediation="Migrate to SNMPv3 with authPriv security level.",
                cwe_id="CWE-327",
                mitre_attack_id="T1040",
            )]
        return []

    # =================================================================
    # Configuration Hygiene
    # =================================================================

    @staticmethod
    def _check_excessive_snmp_communities(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        obs = bl.snmp_communities
        if not obs.detected or not obs.value:
            return []
        count = len(obs.value)
        if count > 3:
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("excessive_snmp_communities", dev),
                severity="LOW",
                category="configuration_hygiene",
                title=f"Excessive SNMP communities configured ({count})",
                description=(
                    f"{count} SNMP community strings are configured. "
                    "More than 3 often indicates stale, unmanaged credentials."
                ),
                evidence=[c.source_line or f"snmp-server community {c.name}"
                          for c in obs.value if isinstance(c, SnmpCommunity)],
                confidence=0.7,
                remediation="Audit all SNMP communities; remove stale entries.",
                cwe_id="CWE-1188",
                mitre_attack_id=None,
            )]
        return []

    @staticmethod
    def _check_mixed_password_encryption(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        enc = bl.password_encryption
        pwd = bl.enable_password_present
        secret = bl.enable_secret_set
        if (enc.detected and enc.value is True
                and pwd.detected and pwd.value is True
                and secret.detected and secret.value is True):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("mixed_password_encryption", dev),
                severity="MEDIUM",
                category="configuration_hygiene",
                title="Mix of encrypted and unencrypted password types",
                description=(
                    "Both enable password (Type 7, reversible) and enable secret "
                    "(hashed) are present. The Type 7 password is trivially "
                    "decodable and the coexistence is unnecessary."
                ),
                evidence=[
                    pwd.source_line or "enable password ***",
                    secret.source_line or "enable secret ***",
                ],
                confidence=0.85,
                remediation="Remove 'enable password'; rely solely on 'enable secret'.",
                cwe_id="CWE-521",
                mitre_attack_id="T1552.001",
            )]
        return []

    @staticmethod
    def _check_no_snmpv3_users(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        agent = bl.snmp_agent_enabled
        v3 = bl.snmp_v3_users_present
        if (agent.detected and agent.value is True
                and v3.detected and v3.value is False):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_snmpv3_users", dev),
                severity="MEDIUM",
                category="protocol_downgrade",
                title="SNMP agent active with no SNMPv3 users",
                description=(
                    "The SNMP agent is running but no SNMPv3 users are configured. "
                    "All SNMP traffic uses the weaker v1/v2c authentication."
                ),
                evidence=[agent.source_line or "snmp-server enable"],
                confidence=0.85,
                remediation="Configure SNMPv3 users with authPriv and disable v1/v2c communities.",
                cwe_id="CWE-327",
                mitre_attack_id="T1040",
            )]
        return []

    @staticmethod
    def _check_no_logging_hosts(
        bl: SecurityBaselineModel, dev: str,
    ) -> List[ConfigAnomaly]:
        enabled = bl.logging_enabled
        hosts = bl.logging_hosts
        if (enabled.detected and enabled.value is True
                and hosts.detected and (not hosts.value or len(hosts.value) == 0)):
            return [ConfigAnomaly(
                anomaly_id=_anomaly_id("no_remote_logging_hosts", dev),
                severity="MEDIUM",
                category="missing_hardening",
                title="Logging enabled but no remote syslog hosts",
                description=(
                    "Logging is enabled locally but no remote syslog host is "
                    "configured. An attacker who compromises the device can "
                    "erase local logs."
                ),
                evidence=["No logging host <ip> lines found"],
                confidence=0.8,
                remediation="Configure at least one remote syslog host for tamper-resistant audit trail.",
                cwe_id="CWE-1188",
                mitre_attack_id="T1562.002",
            )]
        return []

    # =================================================================
    # Raw config text patterns (supplement)
    # =================================================================

    @staticmethod
    def _check_config_text_patterns(
        config_text: str, dev: str,
    ) -> List[ConfigAnomaly]:
        """Scan raw config text for patterns not captured by the baseline model."""
        results: List[ConfigAnomaly] = []

        # Plaintext password in config line
        plain_pw = re.findall(
            r"^.*password\s+0\s+\S+.*$", config_text, re.MULTILINE | re.IGNORECASE,
        )
        if plain_pw:
            results.append(ConfigAnomaly(
                anomaly_id=_anomaly_id("plaintext_password_in_config", dev),
                severity="CRITICAL",
                category="weak_credentials",
                title="Plaintext password found in configuration",
                description="One or more passwords are stored in clear text (Type 0).",
                evidence=plain_pw[:5],  # limit evidence lines
                confidence=0.95,
                remediation="Enable password encryption and rotate all affected credentials.",
                cwe_id="CWE-798",
                mitre_attack_id="T1552.001",
            ))

        return results
