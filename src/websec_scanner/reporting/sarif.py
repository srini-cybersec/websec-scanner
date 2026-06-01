"""SARIF 2.1.0 report renderer for GitHub Code Scanning integration.

SARIF (Static Analysis Results Interchange Format) lets WebSecScanner
findings appear natively in the GitHub "Security" tab when uploaded by the
``github/codeql-action/upload-sarif`` action.
"""

from __future__ import annotations

import json

from .. import __version__
from ..models import Finding, ScanResult, Severity

_SARIF_VERSION = "2.1.0"
_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# SARIF only defines error/warning/note/none levels.
_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _rule_descriptor(finding: Finding) -> dict[str, object]:
    return {
        "id": finding.rule_id,
        "name": finding.title,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "helpUri": finding.references[0] if finding.references else "",
        "help": {"text": finding.remediation},
        "properties": {
            "security-severity": _security_severity(finding.severity),
            "cwe": list(finding.cwe),
            "owasp": list(finding.owasp),
        },
    }


def _security_severity(severity: Severity) -> str:
    # GitHub uses a 0.0-10.0 numeric security severity.
    mapping = {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "8.0",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }
    return mapping[severity]


def render_sarif(result: ScanResult) -> str:
    """Serialise a :class:`ScanResult` to SARIF 2.1.0 JSON."""
    # De-duplicate rule descriptors by id, preserving first occurrence.
    rules: dict[str, dict[str, object]] = {}
    sarif_results: list[dict[str, object]] = []

    for finding in result.findings:
        if finding.rule_id not in rules:
            rules[finding.rule_id] = _rule_descriptor(finding)
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": _LEVEL_MAP[finding.severity],
                "message": {"text": f"{finding.title}: {finding.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.url or result.source or "capture",
                            }
                        },
                        "logicalLocations": [{"fullyQualifiedName": finding.location}],
                    }
                ],
                "properties": {"evidence": finding.evidence},
            }
        )

    document = {
        "$schema": _SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebSecScanner",
                        "version": __version__,
                        "informationUri": "https://github.com/srini-cybersec/websec-scanner",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2)
