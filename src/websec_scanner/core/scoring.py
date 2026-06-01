"""Risk scoring and verdict derivation.

The aggregate risk score is on a 0-100 scale where higher means worse. To
stop a single noisy category from saturating the score, the contribution of
each severity level is capped. The verdict is then a simple band over the
final score.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..models import Finding, Severity, Verdict

# Points contributed per finding at each severity level.
_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

# Maximum total contribution allowed from each severity level.
_CAPS: dict[Severity, int] = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 70,
    Severity.MEDIUM: 40,
    Severity.LOW: 20,
    Severity.INFO: 0,
}

# Verdict bands: (inclusive lower bound, verdict).
_BANDS: tuple[tuple[int, Verdict], ...] = (
    (80, Verdict.CRITICAL),
    (55, Verdict.HIGH_RISK),
    (30, Verdict.MODERATE),
    (1, Verdict.LOW_RISK),
    (0, Verdict.CLEAN),
)


def compute_risk_score(findings: Iterable[Finding]) -> int:
    """Compute the capped 0-100 risk score for a set of findings."""
    per_severity: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for finding in findings:
        per_severity[finding.severity] += _WEIGHTS[finding.severity]
    total = 0
    for severity, raw in per_severity.items():
        total += min(raw, _CAPS[severity])
    return min(total, 100)


def verdict_for_score(score: int) -> Verdict:
    """Map a numeric risk score to a :class:`Verdict` band."""
    for lower, verdict in _BANDS:
        if score >= lower:
            return verdict
    return Verdict.CLEAN  # pragma: no cover - unreachable, score >= 0
