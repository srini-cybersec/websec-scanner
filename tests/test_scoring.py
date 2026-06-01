"""Tests for the scoring engine."""

from __future__ import annotations

from websec_scanner.core.scoring import compute_risk_score, verdict_for_score
from websec_scanner.models import Finding, Severity, Verdict


def _finding(sev: Severity, rid: str = "X") -> Finding:
    return Finding(
        rule_id=rid,
        title="t",
        severity=sev,
        description="d",
        remediation="r",
    )


def test_empty_score_zero():
    assert compute_risk_score([]) == 0


def test_score_increases_with_severity():
    low = compute_risk_score([_finding(Severity.LOW)])
    high = compute_risk_score([_finding(Severity.HIGH)])
    assert high > low


def test_score_capped_at_100():
    findings = [_finding(Severity.CRITICAL, f"R{i}") for i in range(10)]
    assert compute_risk_score(findings) == 100


def test_severity_cap_applied():
    # Many LOW findings cannot exceed the LOW cap of 20.
    findings = [_finding(Severity.LOW, f"R{i}") for i in range(50)]
    assert compute_risk_score(findings) <= 20


def test_verdict_bands():
    assert verdict_for_score(0) is Verdict.CLEAN
    assert verdict_for_score(10) is Verdict.LOW_RISK
    assert verdict_for_score(40) is Verdict.MODERATE
    assert verdict_for_score(60) is Verdict.HIGH_RISK
    assert verdict_for_score(90) is Verdict.CRITICAL
