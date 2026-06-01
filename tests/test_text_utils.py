"""Tests for text utility helpers."""

from __future__ import annotations

from websec_scanner.utils.text import redact_secret, shannon_entropy


def test_entropy_empty():
    assert shannon_entropy("") == 0.0


def test_entropy_uniform_lower_than_random():
    assert shannon_entropy("aaaa") < shannon_entropy("ab3X9z")


def test_redact_keeps_edges():
    assert redact_secret("AKIAIOSFODNN7EXAMPLE", keep=4) == "AKIA…MPLE"


def test_redact_short_fully_masked():
    assert redact_secret("abcd", keep=4) == "****"
