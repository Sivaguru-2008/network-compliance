"""Main anomaly-detection orchestrator.

Merges rule-based pattern detection, ML feature extraction, and
Isolation-Forest statistical outlier analysis into a single report.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from auditor.models.baseline import SecurityBaselineModel

from .features import StatisticalAnomalyDetector, extract_features
from .models import AnomalyReport, ConfigAnomaly, FleetAnomalyReport, anomaly_id
from .patterns import PatternDetector
from .scoring import RiskScorer


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _device_id(baseline: SecurityBaselineModel) -> str:
    hostname = baseline.hostname
    if hostname.detected and hostname.value:
        return str(hostname.value)
    return baseline.provenance.vendor + "-unknown"


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

class AnomalyDetector:
    """Orchestrates pattern + statistical + ML anomaly detection."""

    def __init__(self) -> None:
        self._pattern_detector = PatternDetector()
        self._statistical_detector = StatisticalAnomalyDetector()
        self._scorer = RiskScorer()

    # -- single-device analysis ------------------------------------------

    def analyze(
        self,
        baseline: SecurityBaselineModel,
        config_text: str = "",
    ) -> AnomalyReport:
        """Run all detection strategies and merge results."""
        t0 = time.perf_counter()

        device_id = _device_id(baseline)

        # 1. Pattern-based anomalies
        anomalies: List[ConfigAnomaly] = self._pattern_detector.detect(
            baseline, config_text, device_id,
        )

        # 2. Feature extraction
        features = extract_features(baseline)

        # 3. Statistical anomalies (only if model already fitted)
        stat_anomalies: List[ConfigAnomaly] = []
        if self._statistical_detector.is_fitted:
            stat_anomalies = self._statistical_detector.detect(baseline, device_id)
            anomalies.extend(stat_anomalies)

        # 4. Risk scoring
        risk_score, risk_level = self._scorer.compute_risk_score(anomalies, baseline)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AnomalyReport(
            device_id=device_id,
            vendor=baseline.provenance.vendor,
            platform=baseline.provenance.os_family,
            anomalies=anomalies,
            risk_score=risk_score,
            risk_level=risk_level,
            feature_vector=features,
            statistical_summary=self._statistical_detector.fleet_stats,
            scan_duration_ms=elapsed_ms,
        )

    # -- fleet analysis --------------------------------------------------

    def analyze_fleet(
        self,
        baselines: List[SecurityBaselineModel],
        config_texts: Optional[List[str]] = None,
    ) -> FleetAnomalyReport:
        """Analyze a fleet, including cross-device statistical anomalies."""
        if not baselines:
            return FleetAnomalyReport(
                device_reports=[],
                fleet_risk_score=0.0,
                fleet_risk_level="LOW",
                outlier_device_ids=[],
                common_anomalies={},
                fleet_feature_stats={},
            )

        texts = config_texts or [""] * len(baselines)

        # Fit statistical model on fleet
        if len(baselines) >= 2:
            self._statistical_detector.fit(baselines)

        # Analyze each device
        reports: List[AnomalyReport] = []
        for bl, txt in zip(baselines, texts):
            reports.append(self.analyze(bl, txt))

        # Aggregate
        outlier_ids = [r.device_id for r in reports if r.risk_level in ("CRITICAL", "HIGH")]

        anomaly_counts: Dict[str, int] = {}
        for r in reports:
            for a in r.anomalies:
                anomaly_counts[a.title] = anomaly_counts.get(a.title, 0) + 1

        scores = [r.risk_score for r in reports]
        fleet_score = sum(scores) / len(scores) if scores else 0.0
        fleet_level = RiskScorer.level_for_score(fleet_score)

        return FleetAnomalyReport(
            device_reports=reports,
            fleet_risk_score=round(fleet_score, 2),
            fleet_risk_level=fleet_level,
            outlier_device_ids=outlier_ids,
            common_anomalies=anomaly_counts,
            fleet_feature_stats=self._statistical_detector.fleet_stats,
        )
