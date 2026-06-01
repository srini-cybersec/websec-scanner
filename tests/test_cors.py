"""Tests for the CORS analyzer."""

from __future__ import annotations

from conftest import make_response, rule_ids
from websec_scanner.core.analyzers.cors import CorsAnalyzer

A = CorsAnalyzer()


def test_no_acao_no_findings():
    assert A.analyze(make_response()) == []


def test_wildcard_with_credentials():
    r = make_response(
        response_headers=[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
        ]
    )
    assert "WSS-CORS-001" in rule_ids(A.analyze(r))


def test_null_origin():
    r = make_response(response_headers=[("Access-Control-Allow-Origin", "null")])
    assert "WSS-CORS-002" in rule_ids(A.analyze(r))


def test_reflected_origin_with_credentials():
    r = make_response(
        request_headers=[("Origin", "https://evil.test")],
        response_headers=[
            ("Access-Control-Allow-Origin", "https://evil.test"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
    )
    assert "WSS-CORS-003" in rule_ids(A.analyze(r))


def test_reflected_without_credentials_not_flagged():
    r = make_response(
        request_headers=[("Origin", "https://evil.test")],
        response_headers=[("Access-Control-Allow-Origin", "https://evil.test")],
    )
    assert "WSS-CORS-003" not in rule_ids(A.analyze(r))


def test_allow_headers_wildcard_with_credentials():
    r = make_response(
        response_headers=[
            ("Access-Control-Allow-Origin", "https://app.test"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Headers", "*"),
        ]
    )
    ids = rule_ids(A.analyze(r))
    assert "WSS-CORS-004" in ids


def test_specific_origin_no_creds_clean():
    r = make_response(
        response_headers=[("Access-Control-Allow-Origin", "https://trusted.test")]
    )
    assert A.analyze(r) == []
