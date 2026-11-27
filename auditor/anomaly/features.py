"""ML feature extraction and Isolation-Forest statistical anomaly detection.

Extracts a numerical feature vector from a SecurityBaselineModel and uses
scikit-learn's IsolationForest to flag statistical outliers across a fleet.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import numpy as np

from auditor.models.baseline import SecurityBaselineModel, SnmpCommunity
from auditor.models.observation import CapabilityStatus, Observation

from .models import ConfigAnomaly, anomaly_id as _anomaly_id

logger = logging.getLogger(__name__)

# Feature names in canonical order.
FEATURE_NAMES: List[str] = [
    "auth_score",
    "encryption_score",
    "transport_security",
    "management_exposure",
    "monitoring_coverage",
    "credential_strength",
    "access_control",
    "session_security",
    "banner_present",
    "snmp_community_count",
    "has_default_snmp",
    "ssh_version_score",
    "total_security_controls",
    "unknown_field_ratio",
    "hardening_depth",
    "logging_depth",
    "ntp_coverage",
    "password_complexity",
    "snmpv3_present",
    "http_exposure",
]

_DEFAULT_COMMUNITIES = frozenset({
    "public", "private", "community", "default", "admin", "snmp",
    "monitor", "manager", "cisco", "secret",
})


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def _obs_bool(obs: Observation, on_true: float = 1.0, on_false: float = 0.0) -> float:
    """Return a float score from a bool observation (0.5 for unknown)."""
    if not obs.detected:
        return 0.5
    return on_true if obs.value else on_false


def extract_features(baseline: SecurityBaselineModel) -> Dict[str, float]:
    """Extract ~20 numerical features from a SecurityBaselineModel.

    Returns a dict of feature_name -> float, suitable for sklearn input.
    """
    bl = baseline

    # -- auth_score: AAA enabled --
    auth_score = _obs_bool(bl.aaa_enabled)

    # -- encryption_score: password encryption --
    encryption_score = _obs_bool(bl.password_encryption)

    # -- transport_security: ratio of secure transports --
    ssh_on = _obs_bool(bl.ssh_enabled)
    telnet_off = _obs_bool(bl.telnet_enabled, on_true=0.0, on_false=1.0)
    transport_security = (ssh_on + telnet_off) / 2.0

    # -- management_exposure: count of exposed management interfaces --
    http = 1.0 if (bl.http_server_enabled.detected and bl.http_server_enabled.value) else 0.0
    telnet = 1.0 if (bl.telnet_enabled.detected and bl.telnet_enabled.value) else 0.0
    snmp_agent = 1.0 if (bl.snmp_agent_enabled.detected and bl.snmp_agent_enabled.value) else 0.0
    management_exposure = http + telnet + snmp_agent

    # -- monitoring_coverage: 0-1  (logging + ntp + snmpv3) --
    log_on = _obs_bool(bl.logging_enabled)
    ntp_on = 1.0 if (bl.ntp_servers.detected and bl.ntp_servers.value and len(bl.ntp_servers.value) > 0) else 0.0
    v3 = _obs_bool(bl.snmp_v3_users_present)
    monitoring_coverage = (log_on + ntp_on + v3) / 3.0

    # -- credential_strength: composite --
    secret = _obs_bool(bl.enable_secret_set)
    min_len_val = 0.0
    if bl.password_min_length.detected and bl.password_min_length.value:
        min_len_val = min(bl.password_min_length.value / 16.0, 1.0)
    credential_strength = (secret + encryption_score + min_len_val) / 3.0

    # -- access_control: management ACL --
    access_control = _obs_bool(bl.management_acl_applied)

    # -- session_security: normalized timeout --
    session_security = 0.5
    if bl.vty_exec_timeout_seconds.detected and bl.vty_exec_timeout_seconds.value is not None:
        timeout = bl.vty_exec_timeout_seconds.value
        if timeout == 0:
            session_security = 0.0  # never timeout -> worst
        elif timeout <= 600:
            session_security = 1.0
        elif timeout <= 3600:
            session_security = 0.5
        else:
            session_security = 0.2

    # -- banner_present --
    banner_present = _obs_bool(bl.login_banner_present)

    # -- SNMP community count --
    snmp_community_count = 0.0
    if bl.snmp_communities.detected and bl.snmp_communities.value:
        snmp_community_count = float(len(bl.snmp_communities.value))

    # -- has_default_snmp --
    has_default_snmp = 0.0
    if bl.snmp_communities.detected and bl.snmp_communities.value:
        for c in bl.snmp_communities.value:
            if isinstance(c, SnmpCommunity) and c.name.lower() in _DEFAULT_COMMUNITIES:
                has_default_snmp = 1.0
                break

    # -- ssh_version_score --
    ssh_version_score = 0.5
    if bl.ssh_version.detected and bl.ssh_version.value is not None:
        if bl.ssh_version.value >= 2:
            ssh_version_score = 1.0
        elif bl.ssh_version.value == 1:
            ssh_version_score = 0.0

    # -- total_security_controls: count of detected (configured) controls --
    total = 0
    obs_fields = bl.observable_fields()
    total_fields = len(obs_fields)
    for fname in obs_fields:
        obs = getattr(bl, fname)
        if isinstance(obs, Observation) and obs.detected:
            total += 1
    total_security_controls = float(total)

    # -- unknown_field_ratio --
    unknown_count = 0
    for fname in obs_fields:
        obs = getattr(bl, fname)
        if isinstance(obs, Observation) and obs.capability_status == CapabilityStatus.SUPPORTED_BUT_UNKNOWN:
            unknown_count += 1
    unknown_field_ratio = unknown_count / total_fields if total_fields > 0 else 1.0

    # -- hardening_depth: advanced controls configured --
    advanced_fields = [
        "usb_auto_install_disabled", "ssl_static_key_ciphers_disabled",
        "strong_crypto_enabled", "admin_tls13_only", "admin_lockout_threshold",
        "admin_default_ports_changed", "verify_update_server_identity",
        "log_encryption_enabled",
    ]
    hardening_depth = 0.0
    for fname in advanced_fields:
        obs = getattr(bl, fname, None)
        if obs and isinstance(obs, Observation) and obs.detected and obs.value:
            hardening_depth += 1.0

    # -- logging_depth --
    log_buf = _obs_bool(bl.logging_buffered)
    log_hosts_count = 0.0
    if bl.logging_hosts.detected and bl.logging_hosts.value:
        log_hosts_count = min(float(len(bl.logging_hosts.value)), 3.0) / 3.0
    logging_depth = (log_on + log_buf + log_hosts_count) / 3.0

    # -- ntp_coverage --
    ntp_count = 0.0
    if bl.ntp_servers.detected and bl.ntp_servers.value:
        ntp_count = min(float(len(bl.ntp_servers.value)), 3.0) / 3.0
    ntp_redundant = _obs_bool(bl.ntp_redundant)
    ntp_coverage = (ntp_count + ntp_redundant) / 2.0

    # -- password_complexity --
    pc_fields = [
        "password_min_uppercase", "password_min_lowercase",
        "password_min_numeric", "password_min_special",
    ]
    pc_count = 0.0
    for fname in pc_fields:
        obs = getattr(bl, fname, None)
        if obs and isinstance(obs, Observation) and obs.detected and obs.value and obs.value > 0:
            pc_count += 1.0
    password_complexity = pc_count / len(pc_fields)

    # -- snmpv3_present --
    snmpv3_present = _obs_bool(bl.snmp_v3_users_present)

    # -- http_exposure --
    https_on = _obs_bool(bl.https_server_enabled)
    http_exposure = http + (1.0 - https_on)  # higher = worse

    return dict(zip(FEATURE_NAMES, [
        auth_score,
        encryption_score,
        transport_security,
        management_exposure,
        monitoring_coverage,
        credential_strength,
        access_control,
        session_security,
        banner_present,
        snmp_community_count,
        has_default_snmp,
        ssh_version_score,
        total_security_controls,
        unknown_field_ratio,
        hardening_depth,
        logging_depth,
        ntp_coverage,
        password_complexity,
        snmpv3_present,
        http_exposure,
    ]))


# ---------------------------------------------------------------------------
# Statistical outlier detection (Isolation Forest)
# ---------------------------------------------------------------------------

class StatisticalAnomalyDetector:
    """Isolation-Forest-based outlier detection across a fleet."""

    def __init__(
        self,
        contamination: float = 0.1,
        n_estimators: int = 100,
        random_state: int = 42,
    ) -> None:
        self._contamination = contamination
        self._n_estimators = n_estimators
        self._random_state = random_state
        self._model: Optional[Any] = None
        self._fitted = False
        self._feature_names: List[str] = list(FEATURE_NAMES)
        self._fleet_stats: Dict[str, Dict[str, float]] = {}

    @property
    def is_fitted(self) -> bool:
        return self._fitted

    @property
    def fleet_stats(self) -> Dict[str, Dict[str, float]]:
        return dict(self._fleet_stats)

    def fit(self, baselines: List[SecurityBaselineModel]) -> None:
        """Fit the Isolation Forest on a fleet of baselines."""
        try:
            from sklearn.ensemble import IsolationForest
        except ImportError:
            logger.warning("scikit-learn not installed; statistical detection disabled.")
            return

        if len(baselines) < 2:
            logger.info("Need at least 2 baselines to fit Isolation Forest.")
            return

        feature_matrix = []
        for bl in baselines:
            fv = extract_features(bl)
            feature_matrix.append([fv[k] for k in self._feature_names])

        X = np.array(feature_matrix, dtype=np.float64)

        # Compute fleet statistics for z-score analysis.
        means = np.mean(X, axis=0)
        stds = np.std(X, axis=0)
        self._fleet_stats = {}
        for i, name in enumerate(self._feature_names):
            self._fleet_stats[name] = {
                "mean": float(means[i]),
                "std": float(stds[i]),
                "min": float(np.min(X[:, i])),
                "max": float(np.max(X[:, i])),
            }

        # Fit Isolation Forest.
        effective_contamination = min(self._contamination, 0.5)
        # If fleet is very small, contamination cannot exceed 1/n
        if len(baselines) <= 10:
            effective_contamination = min(effective_contamination, 1.0 / len(baselines))

        self._model = IsolationForest(
            contamination=effective_contamination,
            n_estimators=self._n_estimators,
            random_state=self._random_state,
        )
        self._model.fit(X)
        self._fitted = True

    def detect(
        self,
        baseline: SecurityBaselineModel,
        device_id: str = "unknown",
    ) -> List[ConfigAnomaly]:
        """Detect statistical anomalies for a single device against the fleet."""
        if not self._fitted or self._model is None:
            return []

        fv = extract_features(baseline)
        x = np.array([[fv[k] for k in self._feature_names]], dtype=np.float64)

        prediction = self._model.predict(x)[0]  # -1 = outlier, 1 = inlier
        score = self._model.decision_function(x)[0]

        if prediction != -1:
            return []

        # Identify which features deviate most (z-score).
        deviations: List[tuple] = []
        for i, name in enumerate(self._feature_names):
            stats = self._fleet_stats.get(name, {})
            mean = stats.get("mean", 0.0)
            std = stats.get("std", 1.0)
            if std > 1e-9:
                z = abs(fv[name] - mean) / std
            else:
                z = 0.0
            if z > 1.5:
                deviations.append((name, z, fv[name], mean))

        deviations.sort(key=lambda t: t[1], reverse=True)

        anomalies: List[ConfigAnomaly] = []

        # Overall outlier finding
        evidence_lines = [
            f"Isolation Forest score: {score:.4f} (outlier threshold < 0)",
        ]
        for name, z, val, mean in deviations[:5]:
            evidence_lines.append(
                f"  {name}: value={val:.3f}, fleet_mean={mean:.3f}, z-score={z:.2f}"
            )

        severity = "HIGH" if score < -0.2 else "MEDIUM"
        anomalies.append(ConfigAnomaly(
            anomaly_id=_anomaly_id("statistical_outlier", device_id),
            severity=severity,
            category="statistical_outlier",
            title="Device is a statistical outlier in fleet",
            description=(
                f"This device's security posture deviates significantly from "
                f"the fleet norm across {len(deviations)} features. "
                f"Isolation Forest anomaly score: {score:.4f}."
            ),
            evidence=evidence_lines,
            confidence=min(0.95, 0.6 + abs(score)),
            remediation=(
                "Investigate the deviating features listed in evidence. "
                "Align this device's configuration with fleet-wide policy."
            ),
            cwe_id=None,
            mitre_attack_id=None,
        ))

        # Individual deviating features as separate findings
        for name, z, val, mean in deviations[:3]:
            desc = _feature_deviation_description(name, val, mean, z)
            anomalies.append(ConfigAnomaly(
                anomaly_id=_anomaly_id(f"stat_{name}", device_id),
                severity="MEDIUM" if z < 2.5 else "HIGH",
                category="statistical_outlier",
                title=f"Unusual '{name}' vs fleet ({val:.2f} vs {mean:.2f})",
                description=desc,
                evidence=[f"{name}={val:.3f}, fleet_mean={mean:.3f}, z={z:.2f}"],
                confidence=min(0.9, 0.5 + z * 0.15),
                remediation=f"Review '{name}' configuration and align with fleet policy.",
                cwe_id=None,
                mitre_attack_id=None,
            ))

        return anomalies

    def fleet_detect(
        self, baselines: List[SecurityBaselineModel],
    ) -> Dict[int, List[ConfigAnomaly]]:
        """Detect outliers across the whole fleet. Returns index -> anomalies."""
        if not self._fitted:
            self.fit(baselines)
        result: Dict[int, List[ConfigAnomaly]] = {}
        for i, bl in enumerate(baselines):
            hostname = bl.hostname
            dev = str(hostname.value) if hostname.detected and hostname.value else f"device-{i}"
            anoms = self.detect(bl, dev)
            if anoms:
                result[i] = anoms
        return result


def _feature_deviation_description(name: str, val: float, mean: float, z: float) -> str:
    """Human-readable description for a deviating feature."""
    direction = "above" if val > mean else "below"
    descriptions = {
        "auth_score": f"Authentication posture is {direction} fleet average.",
        "encryption_score": f"Password encryption coverage is {direction} fleet average.",
        "transport_security": f"Transport security level is {direction} fleet average.",
        "management_exposure": f"Number of exposed management interfaces is {direction} fleet average.",
        "monitoring_coverage": f"Monitoring and observability coverage is {direction} fleet average.",
        "credential_strength": f"Overall credential strength is {direction} fleet average.",
        "access_control": f"Management access-control strength is {direction} fleet average.",
        "session_security": f"Session timeout security is {direction} fleet average.",
        "banner_present": f"Login banner presence is {direction} fleet average.",
        "snmp_community_count": f"Number of SNMP communities is {direction} fleet average.",
        "has_default_snmp": f"Default SNMP community usage is {direction} fleet average.",
        "ssh_version_score": f"SSH version security is {direction} fleet average.",
        "total_security_controls": f"Total configured security controls is {direction} fleet average.",
        "unknown_field_ratio": f"Ratio of unknown/unevaluated fields is {direction} fleet average.",
        "hardening_depth": f"Advanced hardening control count is {direction} fleet average.",
        "logging_depth": f"Logging configuration depth is {direction} fleet average.",
        "ntp_coverage": f"NTP time synchronization coverage is {direction} fleet average.",
        "password_complexity": f"Password complexity enforcement is {direction} fleet average.",
        "snmpv3_present": f"SNMPv3 user presence is {direction} fleet average.",
        "http_exposure": f"HTTP management exposure is {direction} fleet average.",
    }
    base = descriptions.get(name, f"Feature '{name}' is {direction} fleet average.")
    return f"{base} (z-score={z:.2f}, value={val:.3f}, mean={mean:.3f})"
