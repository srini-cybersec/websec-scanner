"""Tests for the cookie analyzer."""

from __future__ import annotations

from conftest import make_response, rule_ids
from websec_scanner.core.analyzers.cookies import CookieAnalyzer, parse_set_cookie
from websec_scanner.models import Severity

A = CookieAnalyzer()


def _cookie(value: str):
    return make_response(response_headers=[("Set-Cookie", value)])


def test_parse_set_cookie_attributes():
    c = parse_set_cookie("id=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert c.name == "id"
    assert c.secure and c.http_only
    assert c.same_site == "Lax"
    assert c.attributes["path"] == "/"


def test_sensitive_cookie_missing_secure_high():
    f = [
        x
        for x in A.analyze(_cookie("sessionid=x; HttpOnly; SameSite=Lax"))
        if x.rule_id == "WSS-CK-001"
    ]
    assert f and f[0].severity is Severity.HIGH


def test_nonsensitive_cookie_missing_secure_medium():
    f = [
        x
        for x in A.analyze(_cookie("theme=dark; HttpOnly; SameSite=Lax"))
        if x.rule_id == "WSS-CK-001"
    ]
    assert f and f[0].severity is Severity.MEDIUM


def test_sensitive_missing_httponly_high():
    f = [
        x
        for x in A.analyze(_cookie("auth=x; Secure; SameSite=Lax"))
        if x.rule_id == "WSS-CK-002"
    ]
    assert f and f[0].severity is Severity.HIGH


def test_missing_samesite():
    assert "WSS-CK-003" in rule_ids(A.analyze(_cookie("id=x; Secure; HttpOnly")))


def test_samesite_none_without_secure():
    f = [
        x
        for x in A.analyze(_cookie("id=x; HttpOnly; SameSite=None"))
        if x.rule_id == "WSS-CK-003"
    ]
    assert f and f[0].severity is Severity.MEDIUM


def test_secure_cookie_clean():
    ids = rule_ids(A.analyze(_cookie("theme=dark; Secure; HttpOnly; SameSite=Lax")))
    assert ids == set()


def test_host_prefix_violation():
    # __Host- requires Secure, Path=/, no Domain.
    ids = rule_ids(
        A.analyze(
            _cookie("__Host-id=x; Secure; HttpOnly; SameSite=Lax; Domain=example.com")
        )
    )
    assert "WSS-CK-004" in ids


def test_host_prefix_valid():
    ids = rule_ids(
        A.analyze(_cookie("__Host-id=x; Secure; HttpOnly; SameSite=Lax; Path=/"))
    )
    assert "WSS-CK-004" not in ids


def test_secure_prefix_without_secure():
    ids = rule_ids(A.analyze(_cookie("__Secure-id=x; HttpOnly; SameSite=Lax; Path=/")))
    assert "WSS-CK-005" in ids


def test_empty_cookie_name_skipped():
    assert A.analyze(_cookie("=novalue")) == []


def test_multiple_cookies():
    r = make_response(
        response_headers=[
            ("Set-Cookie", "a=1"),
            ("Set-Cookie", "b=2; Secure; HttpOnly; SameSite=Lax"),
        ]
    )
    findings = A.analyze(r)
    assert any("'a'" in f.title for f in findings)
