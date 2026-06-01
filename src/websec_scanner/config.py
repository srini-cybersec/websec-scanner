"""Configuration management for WebSecScanner.

Configuration is resolved with the following precedence (highest first):

1. Explicit CLI flags (handled in :mod:`websec_scanner.main`).
2. Environment variables prefixed with ``WEBSEC_``.
3. A YAML config file (``.websec-scanner.yml`` by default).
4. Built-in defaults.

Everything funnels into the immutable :class:`Config` dataclass so the rest
of the codebase never reads ``os.environ`` directly.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from .models import Severity

ENV_PREFIX = "WEBSEC_"
DEFAULT_CONFIG_NAMES = (".websec-scanner.yml", ".websec-scanner.yaml")


@dataclass(frozen=True, slots=True)
class Config:
    """Resolved, immutable scanner configuration.

    Attributes:
        min_severity: Findings below this level are dropped from output.
        fail_on: CI gate threshold; the CLI exits non-zero when a finding at
            or above this severity is present.
        excluded_rules: Rule IDs to suppress entirely.
        max_body_bytes: Cap on how much response body to inspect (defends
            against pathologically large captures).
        redact: Whether to redact sensitive evidence (secrets, PII).
    """

    min_severity: Severity = Severity.INFO
    fail_on: Severity = Severity.HIGH
    excluded_rules: frozenset[str] = field(default_factory=frozenset)
    max_body_bytes: int = 2_000_000
    redact: bool = True

    @staticmethod
    def _load_file(path: Path) -> dict[str, Any]:
        if not path.is_file():
            return {}
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError(f"Config file {path} must contain a mapping")
        return data

    @staticmethod
    def _discover_config(explicit: str | Path | None) -> dict[str, Any]:
        if explicit is not None:
            return Config._load_file(Path(explicit))
        for name in DEFAULT_CONFIG_NAMES:
            candidate = Path.cwd() / name
            if candidate.is_file():
                return Config._load_file(candidate)
        return {}

    @classmethod
    def load(
        cls,
        config_path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> Config:
        """Build a :class:`Config` from file + environment overrides."""
        environ = os.environ if env is None else env
        cfg = cls()
        file_data = cls._discover_config(config_path)

        if "min_severity" in file_data:
            cfg = replace(
                cfg, min_severity=Severity.from_name(str(file_data["min_severity"]))
            )
        if "fail_on" in file_data:
            cfg = replace(cfg, fail_on=Severity.from_name(str(file_data["fail_on"])))
        if "excluded_rules" in file_data:
            rules = file_data["excluded_rules"] or []
            cfg = replace(cfg, excluded_rules=frozenset(str(r) for r in rules))
        if "max_body_bytes" in file_data:
            cfg = replace(cfg, max_body_bytes=int(file_data["max_body_bytes"]))
        if "redact" in file_data:
            cfg = replace(cfg, redact=bool(file_data["redact"]))

        cfg = cls._apply_env(cfg, environ)
        return cfg

    @classmethod
    def _apply_env(cls, cfg: Config, environ: Mapping[str, str]) -> Config:
        min_sev = environ.get(f"{ENV_PREFIX}MIN_SEVERITY")
        if min_sev:
            cfg = replace(cfg, min_severity=Severity.from_name(min_sev))
        fail_on = environ.get(f"{ENV_PREFIX}FAIL_ON")
        if fail_on:
            cfg = replace(cfg, fail_on=Severity.from_name(fail_on))
        excluded = environ.get(f"{ENV_PREFIX}EXCLUDED_RULES")
        if excluded:
            parts = frozenset(p.strip() for p in excluded.split(",") if p.strip())
            cfg = replace(cfg, excluded_rules=parts)
        max_body = environ.get(f"{ENV_PREFIX}MAX_BODY_BYTES")
        if max_body:
            cfg = replace(cfg, max_body_bytes=int(max_body))
        redact = environ.get(f"{ENV_PREFIX}REDACT")
        if redact is not None:
            cfg = replace(
                cfg, redact=redact.strip().lower() in {"1", "true", "yes", "on"}
            )
        return cfg
