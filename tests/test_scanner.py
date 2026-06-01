"""Tests for the scanner orchestrator and config integration."""

from __future__ import annotations

from conftest import make_response
from websec_scanner.config import Config
from websec_scanner.core.analyzers.base import Analyzer
from websec_scanner.core.scanner import Scanner
from websec_scanner.models import Finding, Severity


class _Boom(Analyzer):
    name = "boom"

    def analyze(self, response):
        raise RuntimeError("kaboom")


def test_scan_aggregates_findings():
    scanner = Scanner()
    r = make_response(url="http://insecure.test/", body="<html>")
    result = scanner.scan([r], source="t")
    assert result.responses_analyzed == 1
    assert result.findings
    assert result.risk_score > 0


def test_min_severity_filter():
    cfg = Config(min_severity=Severity.HIGH)
    scanner = Scanner(config=cfg)
    r = make_response(url="http://insecure.test/", body="<html>")
    result = scanner.scan([r])
    assert all(f.severity >= Severity.HIGH for f in result.findings)


def test_excluded_rules():
    cfg = Config(excluded_rules=frozenset({"WSS-HDR-001"}))
    scanner = Scanner(config=cfg)
    r = make_response(body="<html>")
    result = scanner.scan([r])
    assert all(f.rule_id != "WSS-HDR-001" for f in result.findings)


def test_findings_sorted_by_severity():
    scanner = Scanner()
    r = make_response(url="http://insecure.test/", body="<html>")
    result = scanner.scan([r])
    severities = [int(f.severity) for f in result.findings]
    assert severities == sorted(severities, reverse=True)


def test_analyzer_exception_is_isolated():
    scanner = Scanner(analyzers=[_Boom()])
    # Should not raise even though the analyzer throws.
    result = scanner.scan([make_response()])
    assert result.findings == []


def test_body_truncated_to_max():
    cfg = Config(max_body_bytes=10)
    scanner = Scanner(config=cfg)
    r = make_response(body="x" * 1000)
    scanner.scan_response(r)
    assert len(r.body) == 10


def test_redact_flag_propagates_to_disclosure():
    cfg = Config(redact=False)
    scanner = Scanner(config=cfg)
    r = make_response(body="ghp_0123456789abcdefghijklmnopqrstuvwxyz")
    result = scanner.scan([r])
    secret = [f for f in result.findings if f.rule_id == "WSS-INFO-004"]
    assert secret and "ghp_" in secret[0].evidence


def test_clean_response_verdict():
    scanner = Scanner()
    # JSON API response over HTTPS with hardening headers -> minimal findings.
    r = make_response(
        url="https://api.test/data",
        mime_type="application/json",
        body="{}",
        response_headers=[
            ("X-Content-Type-Options", "nosniff"),
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        ],
    )
    result = scanner.scan([r])
    assert result.risk_score == 0
    assert not result.findings


def test_finding_dataclass_to_dict():
    f = Finding(
        rule_id="X",
        title="t",
        severity=Severity.HIGH,
        description="d",
        remediation="r",
        cwe=("CWE-1",),
    )
    d = f.to_dict()
    assert d["severity"] == "High"
    assert d["cwe"] == ["CWE-1"]
