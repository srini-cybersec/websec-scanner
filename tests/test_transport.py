"""Tests for the transport-security analyzer."""

from __future__ import annotations

from conftest import make_response, rule_ids
from websec_scanner.core.analyzers.transport import TransportAnalyzer, _max_age

A = TransportAnalyzer()


def test_max_age_parsing():
    assert _max_age("max-age=31536000; includeSubDomains") == 31536000
    assert _max_age("includeSubDomains") is None


def test_cleartext_http_flagged():
    r = make_response(url="http://example.com/", mime_type="text/html")
    assert "WSS-TRANS-001" in rule_ids(A.analyze(r))


def test_missing_hsts_on_https():
    r = make_response(url="https://example.com/", body="<html>")
    assert "WSS-TRANS-002" in rule_ids(A.analyze(r))


def test_weak_hsts_max_age():
    r = make_response(
        url="https://example.com/",
        body="<html>",
        response_headers=[("Strict-Transport-Security", "max-age=3600")],
    )
    assert "WSS-TRANS-003" in rule_ids(A.analyze(r))


def test_strong_hsts_clean():
    r = make_response(
        url="https://example.com/",
        body="<html>",
        response_headers=[
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        ],
    )
    ids = rule_ids(A.analyze(r))
    assert "WSS-TRANS-002" not in ids and "WSS-TRANS-003" not in ids


def test_active_mixed_content():
    r = make_response(
        url="https://example.com/",
        response_headers=[("Strict-Transport-Security", "max-age=63072000")],
        body='<html><script src="http://cdn.test/a.js"></script></html>',
    )
    assert "WSS-TRANS-004" in rule_ids(A.analyze(r))


def test_insecure_form_action():
    r = make_response(
        url="https://example.com/",
        response_headers=[("Strict-Transport-Security", "max-age=63072000")],
        body='<form action="http://example.com/login"><input name="x"></form>',
    )
    assert "WSS-TRANS-005" in rule_ids(A.analyze(r))


def test_https_no_mixed_content_clean():
    r = make_response(
        url="https://example.com/",
        response_headers=[("Strict-Transport-Security", "max-age=63072000")],
        body='<html><script src="https://cdn.test/a.js"></script></html>',
    )
    assert "WSS-TRANS-004" not in rule_ids(A.analyze(r))
