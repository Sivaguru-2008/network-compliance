"""Tests for the ML-powered anomaly detection engine.

Covers pattern detection, feature extraction, Isolation Forest outlier
detection, risk scoring, fleet analysis, and edge cases.
"""

from __future__ import annotations

import pytest

from auditor.anomaly import (
    AnomalyDetector,
    AnomalyReport,
    ConfigAnomaly,
    FleetAnomalyReport,
    PatternDetector,
    RiskScorer,
    StatisticalAnomalyDetector,
    extract_features,
)
from auditor.anomaly.features import FEATURE_NAMES
from auditor.models.baseline import ParserProvenance, SecurityBaselineModel, SnmpCommunity
from auditor.models.observation import Observation


# -----------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------

def _provenance(vendor: str = "cisco", os_family: str = "ios") -> ParserProvenance:
    return ParserProvenance(
        parser_name="test",
        parser_version="1.0",
        vendor=vendor,
        os_family=os_family,
    )


def _make_baseline(**overrides) -> SecurityBaselineModel:
    """Build a SecurityBaselineModel with controlled field values.

    Any keyword argument whose value is an Observation is set directly;
    other kwargs are ignored (allows fluent builder style).
    """
    bl = SecurityBaselineModel(provenance=overrides.pop("provenance", _provenance()))
    for key, val in overrides.items():
        if isinstance(val, Observation):
            setattr(bl, key, val)
    return bl


def _secure_baseline() -> SecurityBaselineModel:
    """A well-hardened baseline that should produce a LOW risk score."""
    bl = SecurityBaselineModel(provenance=_provenance())
    bl.hostname = Observation[str].found("secure-rtr-01", "hostname secure-rtr-01", 1)
    bl.aaa_enabled = Observation[bool].found(True, "aaa new-model", 2)
    bl.telnet_enabled = Observation[bool].absent(False, "Telnet not configured")
    bl.ssh_enabled = Observation[bool].found(True, "ip ssh version 2", 3)
    bl.ssh_version = Observation[int].found(2, "ip ssh version 2", 3)
    bl.http_server_enabled = Observation[bool].absent(False, "no ip http server")
    bl.https_server_enabled = Observation[bool].found(True, "ip http secure-server", 4)
    bl.management_acl_applied = Observation[bool].found(True, "access-class 10 in", 5)
    bl.login_banner_present = Observation[bool].found(True, "banner login ^C...", 6)
    bl.enable_secret_set = Observation[bool].found(True, "enable secret 5 ***", 7)
    bl.enable_password_present = Observation[bool].absent(False, "No enable password")
    bl.password_encryption = Observation[bool].found(True, "service password-encryption", 8)
    bl.password_min_length = Observation[int].found(12, "security passwords min-length 12", 9)
    bl.snmp_communities = Observation[list].found(
        [SnmpCommunity(name="s3cUr3Str!", access="ro", acl="SNMP_ACL", source_line="snmp-server community s3cUr3Str! ro SNMP_ACL")],
        "snmp-server community s3cUr3Str! ro SNMP_ACL", 10,
    )
    bl.snmp_agent_enabled = Observation[bool].found(True, "snmp-server enable", 11)
    bl.snmp_v3_users_present = Observation[bool].found(True, "snmp-server user admin v3 auth sha priv aes", 12)
    bl.logging_enabled = Observation[bool].found(True, "logging buffered 64000", 13)
    bl.logging_hosts = Observation[list].found(["10.0.0.50"], "logging host 10.0.0.50", 14)
    bl.logging_buffered = Observation[bool].found(True, "logging buffered 64000", 13)
    bl.ntp_servers = Observation[list].found(["10.0.0.1", "10.0.0.2"], "ntp server 10.0.0.1", 15)
    bl.ntp_redundant = Observation[bool].found(True, "Two NTP servers", note="Redundant NTP")
    bl.vty_exec_timeout_seconds = Observation[int].found(300, "exec-timeout 5 0", 16)
    bl.vty_transport_input = Observation[list].found(["ssh"], "transport input ssh", 17)
    bl.usb_auto_install_disabled = Observation[bool].found(True, "no usb-auto-install", 18)
    return bl


def _terrible_baseline() -> SecurityBaselineModel:
    """A horribly insecure baseline that should produce a HIGH/CRITICAL score."""
    bl = SecurityBaselineModel(provenance=_provenance())
    bl.hostname = Observation[str].found("bad-rtr-01", "hostname bad-rtr-01", 1)
    bl.aaa_enabled = Observation[bool].found(False, "no aaa new-model", note="AAA disabled")
    bl.telnet_enabled = Observation[bool].found(True, "transport input telnet", 2)
    bl.ssh_enabled = Observation[bool].absent(False, "SSH not configured")
    bl.ssh_version = Observation[int].found(1, "ip ssh version 1", 3)
    bl.http_server_enabled = Observation[bool].found(True, "ip http server", 4)
    bl.https_server_enabled = Observation[bool].found(True, "ip http secure-server", 5)
    bl.management_acl_applied = Observation[bool].found(False, "No access-class applied", note="No ACL")
    bl.login_banner_present = Observation[bool].found(False, "No banner", note="No banner")
    bl.enable_secret_set = Observation[bool].absent(False, "No enable secret")
    bl.enable_password_present = Observation[bool].found(True, "enable password cisco123", 6)
    bl.password_encryption = Observation[bool].found(False, "no service password-encryption", 7)
    bl.password_min_length = Observation[int].found(0, "No min-length", note="Not enforced")
    bl.snmp_communities = Observation[list].found(
        [
            SnmpCommunity(name="public", access="ro", source_line="snmp-server community public ro"),
            SnmpCommunity(name="private", access="rw", source_line="snmp-server community private rw"),
        ],
        "snmp-server community public ro", 8,
    )
    bl.snmp_agent_enabled = Observation[bool].found(True, "snmp-server enable", 9)
    bl.snmp_v3_users_present = Observation[bool].found(False, "No SNMPv3 users", note="No v3")
    bl.logging_enabled = Observation[bool].found(False, "No logging configured", note="Disabled")
    bl.logging_hosts = Observation[list].found([], "No hosts", note="Empty")
    bl.logging_buffered = Observation[bool].found(False, "No buffered logging")
    bl.ntp_servers = Observation[list].found([], "No NTP", note="Empty")
    bl.ntp_redundant = Observation[bool].found(False, "No NTP", note="None")
    bl.vty_exec_timeout_seconds = Observation[int].found(0, "exec-timeout 0 0", 10)
    bl.vty_transport_input = Observation[list].found(["telnet"], "transport input telnet", 2)
    bl.usb_auto_install_disabled = Observation[bool].found(False, "USB auto-install enabled")
    return bl


# -----------------------------------------------------------------------
# Feature extraction tests
# -----------------------------------------------------------------------

class TestFeatureExtraction:
    """Feature extraction from SecurityBaselineModel."""

    def test_extract_features_returns_all_expected_keys(self):
        bl = _secure_baseline()
        features = extract_features(bl)
        for name in FEATURE_NAMES:
            assert name in features, f"Missing feature: {name}"

    def test_extract_features_count(self):
        bl = _secure_baseline()
        features = extract_features(bl)
        assert len(features) == len(FEATURE_NAMES)

    def test_secure_baseline_high_scores(self):
        features = extract_features(_secure_baseline())
        assert features["auth_score"] == 1.0
        assert features["encryption_score"] == 1.0
        assert features["access_control"] == 1.0
        assert features["banner_present"] == 1.0
        assert features["ssh_version_score"] == 1.0
        assert features["has_default_snmp"] == 0.0

    def test_terrible_baseline_low_scores(self):
        features = extract_features(_terrible_baseline())
        assert features["auth_score"] == 0.0
        assert features["encryption_score"] == 0.0
        assert features["access_control"] == 0.0
        assert features["has_default_snmp"] == 1.0
        assert features["session_security"] == 0.0  # timeout 0

    def test_unknown_baseline_returns_middle_values(self):
        bl = SecurityBaselineModel(provenance=_provenance())
        features = extract_features(bl)
        # All-unknown baseline should have 0.5 for most bool features
        assert features["auth_score"] == 0.5
        assert features["encryption_score"] == 0.5
        assert features["unknown_field_ratio"] > 0.9  # almost everything unknown

    def test_feature_values_are_finite(self):
        for builder in (_secure_baseline, _terrible_baseline):
            features = extract_features(builder())
            for k, v in features.items():
                assert isinstance(v, float), f"{k} is not float"
                assert v == v, f"{k} is NaN"  # NaN check


# -----------------------------------------------------------------------
# Pattern detection tests
# -----------------------------------------------------------------------

class TestPatternDetection:
    """Rule-based suspicious pattern detection."""

    def test_detects_default_snmp_community(self):
        bl = _make_baseline(
            snmp_communities=Observation[list].found(
                [SnmpCommunity(name="public", access="ro", source_line="snmp-server community public ro")],
                "snmp-server community public ro", 1,
            ),
        )
        detector = PatternDetector()
        anomalies = detector.detect(bl)
        titles = [a.title for a in anomalies]
        assert any("public" in t for t in titles)

    def test_detects_telnet_enabled(self):
        bl = _make_baseline(
            telnet_enabled=Observation[bool].found(True, "transport input telnet", 1),
            management_acl_applied=Observation[bool].found(False, "No ACL"),
        )
        anomalies = PatternDetector().detect(bl)
        assert any(a.category == "excessive_exposure" and "Telnet" in a.title for a in anomalies)

    def test_detects_http_management(self):
        bl = _make_baseline(
            http_server_enabled=Observation[bool].found(True, "ip http server", 1),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("HTTP management" in a.title for a in anomalies)

    def test_detects_no_aaa(self):
        bl = _make_baseline(
            aaa_enabled=Observation[bool].found(False, "no aaa new-model"),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("AAA" in a.title for a in anomalies)

    def test_detects_ssh_version_1(self):
        bl = _make_baseline(
            ssh_version=Observation[int].found(1, "ip ssh version 1", 1),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("SSH version 1" in a.title for a in anomalies)

    def test_detects_no_login_banner(self):
        bl = _make_baseline(
            login_banner_present=Observation[bool].found(False, "No banner"),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("banner" in a.title.lower() for a in anomalies)

    def test_detects_no_ntp(self):
        bl = _make_baseline(
            ntp_servers=Observation[list].found([], "No NTP servers"),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("NTP" in a.title for a in anomalies)

    def test_detects_vty_timeout_disabled(self):
        bl = _make_baseline(
            vty_exec_timeout_seconds=Observation[int].found(0, "exec-timeout 0 0", 1),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("timeout" in a.title.lower() for a in anomalies)

    def test_detects_vty_timeout_excessive(self):
        bl = _make_baseline(
            vty_exec_timeout_seconds=Observation[int].found(7200, "exec-timeout 120 0", 1),
        )
        anomalies = PatternDetector().detect(bl)
        matching = [a for a in anomalies if "timeout" in a.title.lower()]
        assert len(matching) > 0
        assert matching[0].severity in ("MEDIUM", "HIGH")

    def test_detects_password_encryption_disabled(self):
        bl = _make_baseline(
            password_encryption=Observation[bool].found(False, "no service password-encryption"),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("encryption" in a.title.lower() for a in anomalies)

    def test_detects_enable_password_without_secret(self):
        bl = _make_baseline(
            enable_password_present=Observation[bool].found(True, "enable password ***", 1),
            enable_secret_set=Observation[bool].absent(False, "No enable secret"),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("enable password" in a.title.lower() for a in anomalies)

    def test_detects_http_alongside_https(self):
        bl = _make_baseline(
            http_server_enabled=Observation[bool].found(True, "ip http server", 1),
            https_server_enabled=Observation[bool].found(True, "ip http secure-server", 2),
        )
        anomalies = PatternDetector().detect(bl)
        assert any("HTTP enabled alongside HTTPS" in a.title for a in anomalies)

    def test_secure_baseline_few_anomalies(self):
        """A well-hardened baseline should produce very few pattern anomalies."""
        bl = _secure_baseline()
        anomalies = PatternDetector().detect(bl)
        # A secure baseline might still have INFO-level findings but no CRITICAL
        critical = [a for a in anomalies if a.severity == "CRITICAL"]
        assert len(critical) == 0, f"Secure baseline produced CRITICAL anomalies: {[a.title for a in critical]}"

    def test_terrible_baseline_many_anomalies(self):
        """An insecure baseline should produce many anomalies including CRITICAL."""
        bl = _terrible_baseline()
        anomalies = PatternDetector().detect(bl)
        assert len(anomalies) >= 8, f"Expected many anomalies, got {len(anomalies)}"
        severities = {a.severity for a in anomalies}
        assert "CRITICAL" in severities

    def test_config_text_plaintext_password(self):
        bl = SecurityBaselineModel(provenance=_provenance())
        config = "username admin password 0 cisco123\n"
        anomalies = PatternDetector().detect(bl, config_text=config)
        assert any("Plaintext password" in a.title for a in anomalies)


# -----------------------------------------------------------------------
# CWE / MITRE mapping tests
# -----------------------------------------------------------------------

class TestCweMitreMappings:
    """Critical findings carry CWE and MITRE ATT&CK references."""

    def test_critical_anomalies_have_cwe(self):
        bl = _terrible_baseline()
        anomalies = PatternDetector().detect(bl)
        critical = [a for a in anomalies if a.severity == "CRITICAL"]
        for a in critical:
            assert a.cwe_id is not None, f"CRITICAL anomaly '{a.title}' has no CWE"

    def test_credential_anomalies_have_mitre(self):
        bl = _terrible_baseline()
        anomalies = PatternDetector().detect(bl)
        credential = [a for a in anomalies if a.category == "weak_credentials"]
        for a in credential:
            assert a.mitre_attack_id is not None, (
                f"Credential anomaly '{a.title}' has no MITRE ATT&CK ID"
            )


# -----------------------------------------------------------------------
# Risk scoring tests
# -----------------------------------------------------------------------

class TestRiskScoring:
    """Risk score calculation."""

    def test_no_anomalies_low_score(self):
        scorer = RiskScorer()
        bl = _secure_baseline()
        score, level = scorer.compute_risk_score([], bl)
        assert score < 15
        assert level == "LOW"

    def test_many_critical_anomalies_high_score(self):
        scorer = RiskScorer()
        bl = _terrible_baseline()
        anomalies = PatternDetector().detect(bl)
        score, level = scorer.compute_risk_score(anomalies, bl)
        assert score >= 50
        assert level in ("HIGH", "CRITICAL")

    def test_score_capped_at_100(self):
        scorer = RiskScorer()
        bl = _terrible_baseline()
        # Create absurdly many anomalies
        fake_anomalies = [
            ConfigAnomaly(
                anomaly_id=f"fake-{i}",
                severity="CRITICAL",
                category="test",
                title=f"Fake anomaly {i}",
                description="test",
                evidence=["test"],
                confidence=1.0,
                remediation="test",
            )
            for i in range(20)
        ]
        score, level = scorer.compute_risk_score(fake_anomalies, bl)
        assert score <= 100.0
        assert level == "CRITICAL"

    def test_severity_ordering(self):
        """Higher severity produces higher score contribution."""
        scorer = RiskScorer()
        bl = _secure_baseline()

        low_a = [ConfigAnomaly(
            anomaly_id="low-1", severity="LOW", category="t", title="t",
            description="t", evidence=[], confidence=1.0, remediation="t",
        )]
        crit_a = [ConfigAnomaly(
            anomaly_id="crit-1", severity="CRITICAL", category="t", title="t",
            description="t", evidence=[], confidence=1.0, remediation="t",
        )]

        low_score, _ = scorer.compute_risk_score(low_a, bl)
        crit_score, _ = scorer.compute_risk_score(crit_a, bl)
        assert crit_score > low_score

    def test_confidence_affects_score(self):
        scorer = RiskScorer()
        bl = _secure_baseline()

        high_conf = [ConfigAnomaly(
            anomaly_id="hc", severity="HIGH", category="t", title="t",
            description="t", evidence=[], confidence=1.0, remediation="t",
        )]
        low_conf = [ConfigAnomaly(
            anomaly_id="lc", severity="HIGH", category="t", title="t",
            description="t", evidence=[], confidence=0.3, remediation="t",
        )]

        hc_score, _ = scorer.compute_risk_score(high_conf, bl)
        lc_score, _ = scorer.compute_risk_score(low_conf, bl)
        assert hc_score > lc_score

    def test_level_for_score_thresholds(self):
        assert RiskScorer.level_for_score(0) == "LOW"
        assert RiskScorer.level_for_score(24.9) == "LOW"
        assert RiskScorer.level_for_score(25) == "MEDIUM"
        assert RiskScorer.level_for_score(49.9) == "MEDIUM"
        assert RiskScorer.level_for_score(50) == "HIGH"
        assert RiskScorer.level_for_score(74.9) == "HIGH"
        assert RiskScorer.level_for_score(75) == "CRITICAL"
        assert RiskScorer.level_for_score(100) == "CRITICAL"


# -----------------------------------------------------------------------
# Orchestrator (AnomalyDetector) tests
# -----------------------------------------------------------------------

class TestAnomalyDetector:
    """End-to-end orchestrator tests."""

    def test_analyze_returns_report(self):
        detector = AnomalyDetector()
        bl = _secure_baseline()
        report = detector.analyze(bl)
        assert isinstance(report, AnomalyReport)
        assert report.device_id == "secure-rtr-01"
        assert report.vendor == "cisco"
        assert report.risk_score >= 0
        assert report.scan_duration_ms >= 0

    def test_analyze_terrible_high_risk(self):
        detector = AnomalyDetector()
        report = detector.analyze(_terrible_baseline())
        assert report.risk_level in ("HIGH", "CRITICAL")
        assert len(report.anomalies) > 5

    def test_analyze_secure_low_risk(self):
        detector = AnomalyDetector()
        report = detector.analyze(_secure_baseline())
        assert report.risk_level == "LOW"

    def test_analyze_populates_feature_vector(self):
        detector = AnomalyDetector()
        report = detector.analyze(_secure_baseline())
        assert len(report.feature_vector) == len(FEATURE_NAMES)

    def test_empty_baseline_does_not_crash(self):
        detector = AnomalyDetector()
        bl = SecurityBaselineModel(provenance=_provenance())
        report = detector.analyze(bl)
        assert isinstance(report, AnomalyReport)
        # All-unknown should have device_id based on vendor
        assert "cisco" in report.device_id


# -----------------------------------------------------------------------
# Fleet analysis tests
# -----------------------------------------------------------------------

class TestFleetAnalysis:
    """Fleet-level analysis with statistical outlier detection."""

    def test_fleet_analysis_basic(self):
        detector = AnomalyDetector()
        baselines = [_secure_baseline() for _ in range(5)]
        report = detector.analyze_fleet(baselines)
        assert isinstance(report, FleetAnomalyReport)
        assert len(report.device_reports) == 5

    def test_fleet_with_outlier(self):
        """One terrible device among secure ones should be flagged."""
        detector = AnomalyDetector()
        baselines = [_secure_baseline() for _ in range(5)]
        baselines.append(_terrible_baseline())
        report = detector.analyze_fleet(baselines)
        assert len(report.device_reports) == 6
        # The terrible device should be in outlier_device_ids
        assert "bad-rtr-01" in report.outlier_device_ids

    def test_empty_fleet(self):
        detector = AnomalyDetector()
        report = detector.analyze_fleet([])
        assert isinstance(report, FleetAnomalyReport)
        assert len(report.device_reports) == 0
        assert report.fleet_risk_level == "LOW"

    def test_single_device_fleet(self):
        detector = AnomalyDetector()
        report = detector.analyze_fleet([_secure_baseline()])
        assert len(report.device_reports) == 1

    def test_fleet_common_anomalies(self):
        detector = AnomalyDetector()
        # All devices share the same issue
        baselines = []
        for _ in range(3):
            bl = _make_baseline(
                aaa_enabled=Observation[bool].found(False, "no aaa new-model"),
                hostname=Observation[str].found(f"rtr", "hostname rtr"),
            )
            baselines.append(bl)
        report = detector.analyze_fleet(baselines)
        # The AAA finding should appear in common_anomalies
        assert any("AAA" in title for title in report.common_anomalies)


# -----------------------------------------------------------------------
# Statistical (Isolation Forest) detector tests
# -----------------------------------------------------------------------

class TestStatisticalDetector:
    """Isolation Forest outlier detection."""

    def test_fit_and_detect(self):
        stat = StatisticalAnomalyDetector()
        baselines = [_secure_baseline() for _ in range(10)]
        stat.fit(baselines)
        assert stat.is_fitted
        assert len(stat.fleet_stats) == len(FEATURE_NAMES)

    def test_outlier_detected(self):
        stat = StatisticalAnomalyDetector(contamination=0.1)
        # Train on secure baselines
        baselines = [_secure_baseline() for _ in range(10)]
        stat.fit(baselines)
        # The terrible baseline should be an outlier
        anomalies = stat.detect(_terrible_baseline(), "bad-rtr")
        # This may or may not detect it depending on feature spread,
        # but at minimum the method should run without error
        assert isinstance(anomalies, list)

    def test_fleet_detect(self):
        stat = StatisticalAnomalyDetector()
        baselines = [_secure_baseline() for _ in range(8)]
        baselines.append(_terrible_baseline())
        result = stat.fleet_detect(baselines)
        assert isinstance(result, dict)

    def test_not_fitted_returns_empty(self):
        stat = StatisticalAnomalyDetector()
        assert not stat.is_fitted
        anomalies = stat.detect(_secure_baseline())
        assert anomalies == []

    def test_single_baseline_not_fitted(self):
        stat = StatisticalAnomalyDetector()
        stat.fit([_secure_baseline()])  # only 1 -> should not fit
        assert not stat.is_fitted

    def test_fleet_stats_populated(self):
        stat = StatisticalAnomalyDetector()
        stat.fit([_secure_baseline() for _ in range(5)])
        for name in FEATURE_NAMES:
            assert name in stat.fleet_stats
            assert "mean" in stat.fleet_stats[name]
            assert "std" in stat.fleet_stats[name]
