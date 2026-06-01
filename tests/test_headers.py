"""Tests for the security-header analyzer."""

from __future__ import annotations

from conftest import make_response, rule_ids
from websec_scanner.core.analyzers.headers import SecurityHeaderAnalyzer
from websec_scanner.models import Severity

A = SecurityHeaderAnalyzer()


def test_missing_xcto_flagged():
    findings = A.analyze(make_response(body="<html></html>"))
    assert "WSS-HDR-001" in rule_ids(findings)


def test_invalid_xcto_value_low():
    r = make_response(response_headers=[("X-Content-Type-Options", "sniff")])
    findings = [f for f in A.analyze(r) if f.rule_id == "WSS-HDR-001"]
    assert findings and findings[0].severity is Severity.LOW


def test_valid_xcto_not_flagged():
    r = make_response(response_headers=[("X-Content-Type-Options", "nosniff")])
    assert "WSS-HDR-001" not in rule_ids(A.analyze(r))


def test_missing_frame_options_for_html():
    r = make_response(body="<!doctype html><html></html>")
    assert "WSS-HDR-002" in rule_ids(A.analyze(r))


def test_frame_ancestors_csp_suppresses_xfo():
    r = make_response(
        body="<html></html>",
        response_headers=[("Content-Security-Policy", "frame-ancestors 'none'")],
    )
    assert "WSS-HDR-002" not in rule_ids(A.analyze(r))


def test_weak_frame_options_value():
    r = make_response(
        body="<html></html>",
        response_headers=[("X-Frame-Options", "ALLOW-FROM https://x")],
    )
    f = [x for x in A.analyze(r) if x.rule_id == "WSS-HDR-002"]
    assert f and f[0].severity is Severity.LOW


def test_missing_referrer_policy():
    assert "WSS-HDR-003" in rule_ids(A.analyze(make_response(body="<html>")))


def test_weak_referrer_policy():
    r = make_response(
        body="<html>", response_headers=[("Referrer-Policy", "unsafe-url")]
    )
    assert "WSS-HDR-003" in rule_ids(A.analyze(r))


def test_good_referrer_policy_clean():
    r = make_response(
        body="<html>",
        response_headers=[("Referrer-Policy", "strict-origin-when-cross-origin")],
    )
    assert "WSS-HDR-003" not in rule_ids(A.analyze(r))


def test_legacy_xss_protection_flagged():
    r = make_response(response_headers=[("X-XSS-Protection", "1; mode=block")])
    assert "WSS-HDR-006" in rule_ids(A.analyze(r))


def test_xss_protection_zero_ok():
    r = make_response(response_headers=[("X-XSS-Protection", "0")])
    assert "WSS-HDR-006" not in rule_ids(A.analyze(r))


def test_missing_csp_high_for_html():
    f = [
        x for x in A.analyze(make_response(body="<html>")) if x.rule_id == "WSS-HDR-007"
    ]
    assert f and f[0].severity is Severity.HIGH


def test_report_only_csp_lowers_severity():
    r = make_response(
        body="<html>",
        response_headers=[
            ("Content-Security-Policy-Report-Only", "default-src 'self'")
        ],
    )
    f = [x for x in A.analyze(r) if x.rule_id == "WSS-HDR-007"]
    assert f and f[0].severity is Severity.LOW


def test_redirect_responses_skipped():
    r = make_response(status=301, body="<html>")
    assert A.analyze(r) == []


def test_non_html_skips_html_only_checks():
    r = make_response(mime_type="application/json", body="{}")
    ids = rule_ids(A.analyze(r))
    # X-Content-Type-Options still checked, but HTML-only ones are not.
    assert "WSS-HDR-002" not in ids
    assert "WSS-HDR-007" not in ids


def test_rule_ids_listed():
    assert "WSS-HDR-001" in A.rule_ids()
