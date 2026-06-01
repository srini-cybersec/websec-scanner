"""Tests for the report renderers."""

from __future__ import annotations

import json

import pytest

from conftest import make_response
from websec_scanner.core.scanner import Scanner
from websec_scanner.models import ScanResult, Verdict
from websec_scanner.reporting import FORMATS, render
from websec_scanner.reporting.console import render_console
from websec_scanner.reporting.csv_report import render_csv
from websec_scanner.reporting.html import render_html
from websec_scanner.reporting.json_report import render_json
from websec_scanner.reporting.sarif import render_sarif


@pytest.fixture
def result() -> ScanResult:
    scanner = Scanner()
    r = make_response(
        url="http://insecure.test/",
        body="<html><form action='http://x/'></form></html>",
    )
    return scanner.scan([r], source="fixture")


def test_json_report_roundtrip(result):
    data = json.loads(render_json(result))
    assert data["source"] == "fixture"
    assert data["total_findings"] == len(result.findings)


def test_csv_report_has_header(result):
    csv_text = render_csv(result)
    assert csv_text.splitlines()[0].startswith("rule_id,severity,title")
    assert len(csv_text.splitlines()) == len(result.findings) + 1


def test_sarif_is_valid(result):
    doc = json.loads(render_sarif(result))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "WebSecScanner"
    assert len(doc["runs"][0]["results"]) == len(result.findings)
    # Rules de-duplicated.
    rule_ids = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))


def test_html_report_escapes(result):
    html = render_html(result)
    assert "<!DOCTYPE html>" in html
    assert "WebSecScanner Report" in html


def test_html_escapes_evidence():
    from websec_scanner.models import Finding, Severity

    res = ScanResult(
        findings=[
            Finding(
                rule_id="X",
                title="t",
                severity=Severity.HIGH,
                description="d",
                remediation="r",
                evidence="<script>alert(1)</script>",
            )
        ],
        verdict=Verdict.HIGH_RISK,
    )
    html = render_html(res)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_dispatch_unknown():
    with pytest.raises(ValueError):
        render(ScanResult(), "xml")


def test_render_console_returns_empty(result):
    assert render(result, "console") == ""


def test_console_clean(capsys):
    render_console(ScanResult(verdict=Verdict.CLEAN))
    out = capsys.readouterr().out
    assert "clean" in out.lower()


def test_all_formats_listed():
    assert set(FORMATS) == {"console", "json", "csv", "sarif", "html"}
