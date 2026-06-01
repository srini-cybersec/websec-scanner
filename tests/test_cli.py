"""Tests for the Click command-line interface."""

from __future__ import annotations

import json

from click.testing import CliRunner

from websec_scanner import __version__
from websec_scanner.main import cli

RAW = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body>x</body></html>"


def test_version_command():
    result = CliRunner().invoke(cli, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_rules_command():
    result = CliRunner().invoke(cli, ["rules"])
    assert result.exit_code == 0
    assert "WSS-HDR-001" in result.output


def test_scan_json(tmp_path):
    capture = tmp_path / "c.http"
    capture.write_text(RAW, encoding="utf-8")
    result = CliRunner().invoke(
        cli, ["scan", str(capture), "-f", "json", "--fail-on", "critical"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["responses_analyzed"] == 1


def test_scan_fail_on_triggers_nonzero(tmp_path):
    capture = tmp_path / "c.http"
    capture.write_text(RAW, encoding="utf-8")
    result = CliRunner().invoke(
        cli, ["scan", str(capture), "-f", "json", "--fail-on", "low"]
    )
    assert result.exit_code == 1


def test_scan_output_file(tmp_path):
    capture = tmp_path / "c.http"
    capture.write_text(RAW, encoding="utf-8")
    out = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        cli,
        ["scan", str(capture), "-f", "sarif", "-o", str(out), "--fail-on", "critical"],
    )
    assert result.exit_code == 0
    assert out.is_file()
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_scan_directory(tmp_path):
    (tmp_path / "a.http").write_text(RAW, encoding="utf-8")
    (tmp_path / "b.http").write_text(RAW, encoding="utf-8")
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "-f", "json", "--fail-on", "critical"]
    )
    assert result.exit_code == 0
    assert json.loads(result.output)["responses_analyzed"] == 2


def test_scan_exclude_rule(tmp_path):
    capture = tmp_path / "c.http"
    capture.write_text(RAW, encoding="utf-8")
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            str(capture),
            "-f",
            "json",
            "--exclude-rule",
            "WSS-HDR-001",
            "--fail-on",
            "critical",
        ],
    )
    data = json.loads(result.output)
    assert all(f["rule_id"] != "WSS-HDR-001" for f in data["findings"])


def test_scan_min_severity(tmp_path):
    capture = tmp_path / "c.http"
    capture.write_text(RAW, encoding="utf-8")
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            str(capture),
            "-f",
            "json",
            "--min-severity",
            "high",
            "--fail-on",
            "critical",
        ],
    )
    data = json.loads(result.output)
    assert all(f["severity"] in ("High", "Critical") for f in data["findings"])


def test_scan_console_default(tmp_path):
    capture = tmp_path / "c.http"
    capture.write_text(RAW, encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(capture), "--fail-on", "critical"])
    assert result.exit_code == 0
    assert "WebSecScanner" in result.output


def test_scan_empty_directory(tmp_path):
    result = CliRunner().invoke(cli, ["scan", str(tmp_path)])
    assert result.exit_code == 2
