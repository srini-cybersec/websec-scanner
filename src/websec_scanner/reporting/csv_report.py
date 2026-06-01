"""CSV report renderer (one row per finding)."""

from __future__ import annotations

import csv
import io

from ..models import ScanResult

_COLUMNS = (
    "rule_id",
    "severity",
    "title",
    "url",
    "location",
    "cwe",
    "owasp",
    "evidence",
    "remediation",
)


def render_csv(result: ScanResult) -> str:
    """Serialise findings to CSV text with a stable header row."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for finding in result.findings:
        writer.writerow(
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.label,
                "title": finding.title,
                "url": finding.url,
                "location": finding.location,
                "cwe": ";".join(finding.cwe),
                "owasp": ";".join(finding.owasp),
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            }
        )
    return buffer.getvalue()
