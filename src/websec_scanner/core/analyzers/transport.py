"""Transport-security analyzer.

Covers HTTPS/HSTS posture and mixed-content issues: missing or weak
Strict-Transport-Security, cleartext HTTP delivery, insecure form actions,
and active mixed content (HTTP sub-resources on an HTTPS page).
"""

from __future__ import annotations

import re

from ...http_message import HTTPResponse
from ...models import Finding, Severity
from .base import Analyzer

_REF_HSTS = (
    "https://owasp.org/www-project-secure-headers/#http-strict-transport-security"
)

_ONE_YEAR = 31_536_000

# Active mixed content: executable/styling sub-resources loaded over http://.
_MIXED_ACTIVE_RE = re.compile(
    r"""(?:src|href)\s*=\s*["']\s*(http://[^"'>\s]+)""", re.IGNORECASE
)
_FORM_ACTION_RE = re.compile(
    r"""<form[^>]*\baction\s*=\s*["']\s*(http://[^"'>\s]+)""", re.IGNORECASE
)


def _max_age(hsts: str) -> int | None:
    """Extract the max-age value (seconds) from an HSTS header."""
    match = re.search(r"max-age\s*=\s*\"?(\d+)\"?", hsts, re.IGNORECASE)
    return int(match.group(1)) if match else None


class TransportAnalyzer(Analyzer):
    """Detects insecure transport and mixed-content problems."""

    name = "transport"
    description = "HSTS posture, cleartext HTTP, and mixed-content detection"

    def rule_ids(self) -> list[str]:
        return [f"WSS-TRANS-{n:03d}" for n in range(1, 6)]

    def analyze(self, response: HTTPResponse) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._check_cleartext(response))
        findings.extend(self._check_hsts(response))
        findings.extend(self._check_mixed_content(response))
        findings.extend(self._check_insecure_form(response))
        return findings

    def _check_cleartext(self, r: HTTPResponse) -> list[Finding]:
        if r.scheme != "http":
            return []
        return [
            Finding(
                rule_id="WSS-TRANS-001",
                title="Resource served over cleartext HTTP",
                severity=Severity.MEDIUM,
                description=(
                    "This resource is delivered over unencrypted HTTP, exposing "
                    "it (and any credentials or cookies) to interception and "
                    "tampering on the network path."
                ),
                remediation="Serve all content over HTTPS and redirect HTTP to HTTPS.",
                url=r.url,
                location=r.location,
                cwe=("CWE-319",),
                owasp=("A02:2021 Cryptographic Failures",),
                references=(_REF_HSTS,),
            )
        ]

    def _check_hsts(self, r: HTTPResponse) -> list[Finding]:
        if not r.is_https:
            return []
        hsts = r.response_headers.get("Strict-Transport-Security")
        if hsts is None:
            return [
                Finding(
                    rule_id="WSS-TRANS-002",
                    title="Missing Strict-Transport-Security header",
                    severity=Severity.MEDIUM,
                    description=(
                        "Without HSTS the browser will still attempt plaintext "
                        "HTTP on the first visit and after manual navigation, "
                        "leaving users exposed to SSL-stripping attacks."
                    ),
                    remediation=(
                        "Send 'Strict-Transport-Security: max-age=63072000; "
                        "includeSubDomains; preload'."
                    ),
                    url=r.url,
                    location=r.location,
                    cwe=("CWE-319",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_HSTS,),
                )
            ]
        age = _max_age(hsts)
        if age is None or age < _ONE_YEAR:
            return [
                Finding(
                    rule_id="WSS-TRANS-003",
                    title="Weak Strict-Transport-Security max-age",
                    severity=Severity.LOW,
                    description=(
                        "HSTS max-age is missing or shorter than one year "
                        f"({_ONE_YEAR}s), reducing the window during which the "
                        "browser enforces HTTPS-only."
                    ),
                    remediation="Use a max-age of at least 31536000 (one year).",
                    url=r.url,
                    location=r.location,
                    evidence=hsts,
                    cwe=("CWE-319",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_HSTS,),
                )
            ]
        return []

    def _check_mixed_content(self, r: HTTPResponse) -> list[Finding]:
        if not r.is_https or not r.is_html:
            return []
        match = _MIXED_ACTIVE_RE.search(r.body)
        if match:
            return [
                Finding(
                    rule_id="WSS-TRANS-004",
                    title="Active mixed content on HTTPS page",
                    severity=Severity.MEDIUM,
                    description=(
                        "An HTTPS page references a sub-resource over plaintext "
                        "HTTP. Active mixed content can be modified in transit, "
                        "undermining the page's integrity."
                    ),
                    remediation=(
                        "Load all sub-resources over HTTPS; add an "
                        "'upgrade-insecure-requests' CSP directive."
                    ),
                    url=r.url,
                    location=r.location,
                    evidence=match.group(1)[:120],
                    cwe=("CWE-311",),
                    owasp=("A02:2021 Cryptographic Failures",),
                    references=(_REF_HSTS,),
                )
            ]
        return []

    def _check_insecure_form(self, r: HTTPResponse) -> list[Finding]:
        if not r.is_html:
            return []
        match = _FORM_ACTION_RE.search(r.body)
        if match:
            return [
                Finding(
                    rule_id="WSS-TRANS-005",
                    title="Form submits over insecure HTTP",
                    severity=Severity.HIGH,
                    description=(
                        "A form posts to an http:// action URL, so submitted "
                        "data (potentially credentials) is transmitted in "
                        "cleartext and can be captured by a network attacker."
                    ),
                    remediation="Point the form 'action' at an HTTPS endpoint.",
                    url=r.url,
                    location=r.location,
                    evidence=match.group(1)[:120],
                    cwe=("CWE-319",),
                    owasp=("A02:2021 Cryptographic Failures",),
                    references=(_REF_HSTS,),
                )
            ]
        return []
