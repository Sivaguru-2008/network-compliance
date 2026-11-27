"""Anomaly detection data classes.

Shared by detector, patterns, features, and scoring to avoid circular imports.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ConfigAnomaly:
    """Single detected anomaly with full context."""

    anomaly_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str  # e.g. "weak_credentials", "excessive_exposure", ...
    title: str
    description: str
    evidence: List[str]  # config lines that triggered it
    confidence: float  # 0.0 -- 1.0
    remediation: str
    cwe_id: Optional[str] = None  # e.g. "CWE-798"
    mitre_attack_id: Optional[str] = None  # e.g. "T1078"


@dataclass
class AnomalyReport:
    """Full anomaly analysis for one device."""

    device_id: str
    vendor: str
    platform: str
    anomalies: List[ConfigAnomaly]
    risk_score: float  # 0 -- 100
    risk_level: str  # CRITICAL / HIGH / MEDIUM / LOW
    feature_vector: Dict[str, float]
    statistical_summary: Dict[str, Any]
    scan_duration_ms: float


@dataclass
class FleetAnomalyReport:
    """Aggregate anomaly analysis across a fleet of devices."""

    device_reports: List[AnomalyReport]
    fleet_risk_score: float
    fleet_risk_level: str
    outlier_device_ids: List[str]
    common_anomalies: Dict[str, int]  # title -> count
    fleet_feature_stats: Dict[str, Dict[str, float]]  # feature -> {mean, std}


def anomaly_id(title: str, device_id: str) -> str:
    """Deterministic anomaly id from title + device."""
    digest = hashlib.sha256(f"{device_id}:{title}".encode()).hexdigest()[:12]
    return f"ANM-{digest}"
