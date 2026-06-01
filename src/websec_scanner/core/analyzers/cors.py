"""CORS misconfiguration analyzer.

Cross-Origin Resource Sharing is configured through response headers. The
classic high-impact mistakes are detectable passively: combining a wildcard
or reflected origin with credentialed access, and trusting the ``null``
origin.
"""

from __future__ import annotations

from ...http_message import HTTPResponse
from ...models import Finding, Severity
from .base import Analyzer

_REF_CORS = "https://portswigger.net/web-security/cors"


def _credentials_allowed(value: str | None) -> bool:
    return value is not None and value.strip().lower() == "true"


class CorsAnalyzer(Analyzer):
    """Detects dangerous Access-Control-Allow-* combinations."""

    name = "cors"
    description = "CORS Access-Control-Allow-* misconfigurations"

    def rule_ids(self) -> list[str]:
        return [f"WSS-CORS-{n:03d}" for n in range(1, 5)]

    def analyze(self, response: HTTPResponse) -> list[Finding]:
        h = response.response_headers
        acao = h.get("Access-Control-Allow-Origin")
        if acao is None:
            return []
        acao = acao.strip()
        creds = _credentials_allowed(h.get("Access-Control-Allow-Credentials"))
        origin = response.request_headers.get("Origin")
        findings: list[Finding] = []

        if acao == "*" and creds:
            findings.append(
                Finding(
                    rule_id="WSS-CORS-001",
                    title="CORS allows any origin with credentials",
                    severity=Severity.HIGH,
                    description=(
                        "'Access-Control-Allow-Origin: *' combined with "
                        "'Access-Control-Allow-Credentials: true' is rejected by "
                        "browsers, but signals an intent to share authenticated "
                        "responses with any origin - a critical access-control "
                        "design flaw if 'reflect origin' is used instead."
                    ),
                    remediation=(
                        "Never combine a wildcard origin with credentials; echo "
                        "only explicitly allow-listed origins."
                    ),
                    url=response.url,
                    location=response.location,
                    evidence="ACAO: *, ACAC: true",
                    cwe=("CWE-942",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_CORS,),
                )
            )

        if acao.lower() == "null":
            findings.append(
                Finding(
                    rule_id="WSS-CORS-002",
                    title="CORS trusts the 'null' origin",
                    severity=Severity.HIGH if creds else Severity.MEDIUM,
                    description=(
                        "Reflecting 'Access-Control-Allow-Origin: null' is unsafe "
                        "because sandboxed iframes and data: documents send "
                        "Origin: null, letting an attacker forge a trusted origin."
                    ),
                    remediation="Remove 'null' from the allow-list of trusted origins.",
                    url=response.url,
                    location=response.location,
                    evidence="ACAO: null",
                    cwe=("CWE-942",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_CORS,),
                )
            )

        # Reflected-origin heuristic: ACAO mirrors the request Origin and is
        # cross-host, with credentials enabled -> strong CORS bypass signal.
        if origin and acao == origin.strip() and creds and acao not in ("*", "null"):
            findings.append(
                Finding(
                    rule_id="WSS-CORS-003",
                    title="CORS reflects request Origin with credentials",
                    severity=Severity.HIGH,
                    description=(
                        "The response echoes the request's Origin header in "
                        "Access-Control-Allow-Origin while allowing credentials. "
                        "If the origin is not strictly validated, any site can "
                        "read authenticated responses."
                    ),
                    remediation=(
                        "Validate Origin against a strict allow-list before "
                        "reflecting it; do not echo arbitrary origins."
                    ),
                    url=response.url,
                    location=response.location,
                    evidence=f"ACAO reflects Origin: {origin}",
                    cwe=("CWE-942",),
                    owasp=("A01:2021 Broken Access Control",),
                    references=(_REF_CORS,),
                )
            )

        acam = h.get("Access-Control-Allow-Headers")
        if acam and acam.strip() == "*" and creds:
            findings.append(
                Finding(
                    rule_id="WSS-CORS-004",
                    title="CORS allows all request headers with credentials",
                    severity=Severity.MEDIUM,
                    description=(
                        "'Access-Control-Allow-Headers: *' with credentials "
                        "broadens the cross-origin attack surface by permitting "
                        "arbitrary custom headers on credentialed requests."
                    ),
                    remediation="Enumerate only the request headers you require.",
                    url=response.url,
                    location=response.location,
                    evidence="ACAH: *, ACAC: true",
                    cwe=("CWE-942",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_CORS,),
                )
            )
        return findings
