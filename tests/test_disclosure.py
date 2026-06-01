"""Tests for the information-disclosure analyzer."""

from __future__ import annotations

from conftest import make_response, rule_ids
from websec_scanner.core.analyzers.disclosure import DisclosureAnalyzer, luhn_valid

A = DisclosureAnalyzer(redact=True)


def test_luhn_valid():
    assert luhn_valid("4242424242424242")
    assert not luhn_valid("4242424242424243")
    assert not luhn_valid("123")


def test_server_version_banner():
    r = make_response(response_headers=[("Server", "nginx/1.18.0")])
    assert "WSS-INFO-001" in rule_ids(A.analyze(r))


def test_server_without_version_clean():
    r = make_response(response_headers=[("Server", "nginx")])
    assert "WSS-INFO-001" not in rule_ids(A.analyze(r))


def test_powered_by_banner():
    r = make_response(response_headers=[("X-Powered-By", "PHP/8.1.2")])
    assert "WSS-INFO-001" in rule_ids(A.analyze(r))


def test_python_traceback_detected():
    r = make_response(body="Traceback (most recent call last):\n  File ...")
    assert "WSS-INFO-002" in rule_ids(A.analyze(r))


def test_sql_error_detected():
    r = make_response(body="You have an error in your SQL syntax near 'x'")
    assert "WSS-INFO-002" in rule_ids(A.analyze(r))


def test_directory_listing():
    r = make_response(body="<title>Index of /uploads</title>")
    assert "WSS-INFO-003" in rule_ids(A.analyze(r))


def test_aws_key_detected_and_redacted():
    r = make_response(body="key=AKIAIOSFODNN7EXAMPLE more text")
    findings = [f for f in A.analyze(r) if f.rule_id == "WSS-INFO-004"]
    assert findings
    assert "AKIAIOSFODNN7EXAMPLE" not in findings[0].evidence
    assert "…" in findings[0].evidence


def test_secret_not_redacted_when_disabled():
    analyzer = DisclosureAnalyzer(redact=False)
    r = make_response(body="ghp_0123456789abcdefghijklmnopqrstuvwxyz")
    findings = [f for f in analyzer.analyze(r) if f.rule_id == "WSS-INFO-004"]
    assert findings and "ghp_" in findings[0].evidence


def test_private_key_detected():
    r = make_response(body="-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
    assert "WSS-INFO-004" in rule_ids(A.analyze(r))


def test_credit_card_luhn_valid_flagged():
    r = make_response(body="card: 4242 4242 4242 4242")
    assert "WSS-INFO-005" in rule_ids(A.analyze(r))


def test_credit_card_invalid_not_flagged():
    r = make_response(body="num: 1234 5678 9012 3456")
    assert "WSS-INFO-005" not in rule_ids(A.analyze(r))


def test_clean_body_no_findings():
    r = make_response(body="<html><body>Hello world</body></html>")
    assert A.analyze(r) == []
