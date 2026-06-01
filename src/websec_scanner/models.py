"""Core data models shared across WebSecScanner.

These dataclasses form the stable contract between the parsers, analyzers,
scoring engine, and reporters. Keeping them free of behaviour (other than a
handful of pure helpers) means every component can be tested in isolation.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    """Finding severity ordered so that comparisons are meaningful.

    Higher integer == more severe. ``IntEnum`` lets us write
    ``finding.severity >= Severity.HIGH`` and sort findings naturally.
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_name(cls, name: str) -> Severity:
        """Resolve a severity from a case-insensitive name."""
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:  # pragma: no cover - defensive
            raise ValueError(f"Unknown severity: {name!r}") from exc

    @property
    def label(self) -> str:
        """Human-friendly capitalised label (e.g. ``"Critical"``)."""
        return self.name.capitalize()


class Verdict(enum.Enum):
    """Overall verdict derived from the aggregate risk score."""

    CRITICAL = "CRITICAL"
    HIGH_RISK = "HIGH_RISK"
    MODERATE = "MODERATE"
    LOW_RISK = "LOW_RISK"
    CLEAN = "CLEAN"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single security issue discovered while analysing a response.

    Attributes:
        rule_id: Stable identifier, e.g. ``WSS-HDR-001``.
        title: Short human-readable summary.
        severity: :class:`Severity` level.
        description: What the issue is and why it matters.
        remediation: Concrete guidance on how to fix it.
        url: The URL the finding relates to.
        location: Where in the capture this came from (e.g. entry index).
        evidence: The offending value (redacted where sensitive).
        cwe: List of CWE identifiers (e.g. ``["CWE-693"]``).
        owasp: List of OWASP references.
        references: External documentation links.
    """

    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    url: str = ""
    location: str = ""
    evidence: str = ""
    cwe: tuple[str, ...] = field(default_factory=tuple)
    owasp: tuple[str, ...] = field(default_factory=tuple)
    references: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "description": self.description,
            "remediation": self.remediation,
            "url": self.url,
            "location": self.location,
            "evidence": self.evidence,
            "cwe": list(self.cwe),
            "owasp": list(self.owasp),
            "references": list(self.references),
        }


@dataclass(slots=True)
class ScanResult:
    """Aggregate result of scanning one or more HTTP responses."""

    findings: list[Finding] = field(default_factory=list)
    responses_analyzed: int = 0
    source: str = ""
    risk_score: int = 0
    verdict: Verdict = Verdict.CLEAN

    def counts_by_severity(self) -> dict[str, int]:
        """Return a ``{severity_label: count}`` mapping for every level."""
        counts = {sev.label: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def highest_severity(self) -> Severity | None:
        """Return the most severe finding level, or ``None`` if clean."""
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialise the whole result to a JSON-friendly dictionary."""
        return {
            "source": self.source,
            "responses_analyzed": self.responses_analyzed,
            "risk_score": self.risk_score,
            "verdict": self.verdict.value,
            "counts_by_severity": self.counts_by_severity(),
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
