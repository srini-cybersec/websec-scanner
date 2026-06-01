"""Tests for the CSP analyzer."""

from __future__ import annotations

from conftest import make_response, rule_ids
from websec_scanner.core.analyzers.csp import CSPAnalyzer, parse_csp

A = CSPAnalyzer()


def _csp(value: str):
    return make_response(response_headers=[("Content-Security-Policy", value)])


def test_parse_csp_basic():
    parsed = parse_csp("default-src 'self'; script-src 'self' https://cdn")
    assert parsed["default-src"] == ["'self'"]
    assert parsed["script-src"] == ["'self'", "https://cdn"]


def test_no_csp_no_findings():
    assert A.analyze(make_response()) == []


def test_unsafe_inline_high():
    assert "WSS-CSP-001" in rule_ids(A.analyze(_csp("script-src 'unsafe-inline'")))


def test_unsafe_inline_ignored_with_nonce():
    ids = rule_ids(A.analyze(_csp("script-src 'unsafe-inline' 'nonce-abc123'")))
    assert "WSS-CSP-001" not in ids


def test_unsafe_eval():
    assert "WSS-CSP-002" in rule_ids(A.analyze(_csp("script-src 'unsafe-eval'")))


def test_wildcard_script_src():
    assert "WSS-CSP-003" in rule_ids(A.analyze(_csp("script-src *")))


def test_wildcard_default_src():
    ids = rule_ids(A.analyze(_csp("default-src *; script-src 'self'")))
    assert "WSS-CSP-003" in ids


def test_plaintext_http_source():
    ids = rule_ids(A.analyze(_csp("script-src 'self' http://cdn.example.com")))
    assert "WSS-CSP-004" in ids


def test_object_src_none_clean():
    ids = rule_ids(
        A.analyze(_csp("default-src 'self'; object-src 'none'; base-uri 'self'"))
    )
    assert "WSS-CSP-005" not in ids


def test_missing_object_src_flagged():
    ids = rule_ids(A.analyze(_csp("default-src 'self'; base-uri 'self'")))
    # default-src is not 'none', so object-src protection is considered missing.
    assert "WSS-CSP-005" in ids


def test_missing_base_uri():
    assert "WSS-CSP-006" in rule_ids(A.analyze(_csp("default-src 'self'")))


def test_missing_default_and_script_src():
    assert "WSS-CSP-007" in rule_ids(A.analyze(_csp("img-src 'self'")))


def test_strong_policy_minimal_findings():
    strong = (
        "default-src 'none'; script-src 'nonce-r4nd0m'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    ids = rule_ids(A.analyze(_csp(strong)))
    assert "WSS-CSP-001" not in ids
    assert "WSS-CSP-005" not in ids
    assert "WSS-CSP-006" not in ids
