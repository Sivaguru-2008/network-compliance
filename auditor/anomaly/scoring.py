"""Risk scoring engine.

Computes a 0--100 composite risk score from detected anomalies and the
SecurityBaselineModel's observation coverage.
"""

from __future__ import annotations

from typing import Tuple

from auditor.models.baseline import SecurityBaselineModel
from auditor.models.observation import CapabilityStatus, Observation


class RiskScorer:
    """Compute composite risk score from anomalies and baseline."""

    SEVERITY_WEIGHTS = {
        "CRITICAL": 25,
        "HIGH": 15,
        "MEDIUM": 8,
        "LOW": 3,
        "INFO": 1,
    }

    def compute_risk_score(
        self,
        anomalies: list,
        baseline: SecurityBaselineModel,
    ) -> Tuple[float, str]:
        """Return (score 0--100, level CRITICAL/HIGH/MEDIUM/LOW).

        The score is a weighted sum of anomaly severities (factored by
        confidence), plus a penalty for high unknown-field ratio, capped at 100.
        """
        weighted = 0.0
        for a in anomalies:
            weight = self.SEVERITY_WEIGHTS.get(a.severity, 1)
            weighted += weight * a.confidence

        # Penalty for incomplete parsing (many unknowns = higher risk).
        unknown_penalty = self._unknown_penalty(baseline)
        raw = weighted + unknown_penalty

        score = min(round(raw, 2), 100.0)
        level = self.level_for_score(score)
        return score, level

    @staticmethod
    def level_for_score(score: float) -> str:
        if score >= 75:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 25:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _unknown_penalty(baseline: SecurityBaselineModel) -> float:
        """Add up to 10 points for configs with many unevaluated fields."""
        obs_fields = baseline.observable_fields()
        if not obs_fields:
            return 0.0
        unknown_count = 0
        for fname in obs_fields:
            obs = getattr(baseline, fname)
            if isinstance(obs, Observation) and obs.capability_status == CapabilityStatus.SUPPORTED_BUT_UNKNOWN:
                unknown_count += 1
        ratio = unknown_count / len(obs_fields)
        # Scale: 0% unknowns = 0, 100% unknowns = 10
        return round(ratio * 10.0, 2)
