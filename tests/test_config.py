"""Tests for configuration loading and precedence."""

from __future__ import annotations

from websec_scanner.config import Config
from websec_scanner.models import Severity


def test_defaults():
    cfg = Config.load(env={})
    assert cfg.min_severity is Severity.INFO
    assert cfg.fail_on is Severity.HIGH
    assert cfg.redact is True


def test_env_overrides():
    env = {
        "WEBSEC_MIN_SEVERITY": "medium",
        "WEBSEC_FAIL_ON": "critical",
        "WEBSEC_EXCLUDED_RULES": "WSS-HDR-001, WSS-CK-003",
        "WEBSEC_REDACT": "false",
        "WEBSEC_MAX_BODY_BYTES": "500",
    }
    cfg = Config.load(env=env)
    assert cfg.min_severity is Severity.MEDIUM
    assert cfg.fail_on is Severity.CRITICAL
    assert cfg.excluded_rules == frozenset({"WSS-HDR-001", "WSS-CK-003"})
    assert cfg.redact is False
    assert cfg.max_body_bytes == 500


def test_yaml_file(tmp_path):
    cfg_file = tmp_path / ".websec-scanner.yml"
    cfg_file.write_text(
        "min_severity: low\nfail_on: medium\nexcluded_rules:\n  - WSS-CSP-005\n"
        "redact: false\n",
        encoding="utf-8",
    )
    cfg = Config.load(config_path=cfg_file, env={})
    assert cfg.min_severity is Severity.LOW
    assert cfg.fail_on is Severity.MEDIUM
    assert "WSS-CSP-005" in cfg.excluded_rules
    assert cfg.redact is False


def test_env_takes_precedence_over_file(tmp_path):
    cfg_file = tmp_path / "c.yml"
    cfg_file.write_text("fail_on: low\n", encoding="utf-8")
    cfg = Config.load(config_path=cfg_file, env={"WEBSEC_FAIL_ON": "critical"})
    assert cfg.fail_on is Severity.CRITICAL


def test_severity_from_name_invalid():
    import pytest

    with pytest.raises(ValueError):
        Severity.from_name("nope")
