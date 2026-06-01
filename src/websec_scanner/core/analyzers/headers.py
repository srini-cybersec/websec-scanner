"""Security-header analyzer.

Checks for the presence and correctness of the response headers recommended
by the OWASP Secure Headers Project. Header-specific deep analysis (CSP,
cookies, CORS, HSTS-vs-transport) lives in dedicated analyzers; this one
focuses on the "is it present and sane" baseline.
"""

from __future__ import annotations

from ...http_message import HTTPResponse
from ...models import Finding, Severity
from .base import Analyzer

_OWASP_SHP = "OWASP Secure Headers Project"
_REF_SHP = "https://owasp.org/www-project-secure-headers/"

# Referrer-Policy values that leak the full URL cross-origin.
_WEAK_REFERRER = {"unsafe-url", "no-referrer-when-downgrade", ""}


class SecurityHeaderAnalyzer(Analyzer):
    """Baseline checks for recommended HTTP security response headers."""

    name = "headers"
    description = "Presence and correctness of recommended security headers"

    def rule_ids(self) -> list[str]:
        return [f"WSS-HDR-{n:03d}" for n in range(1, 8)]

    def analyze(self, response: HTTPResponse) -> list[Finding]:
        # Only analyse responses that render in a browser context.
        if response.status in (301, 302, 303, 307, 308):
            return []
        findings: list[Finding] = []
        h = response.response_headers

        findings.extend(self._check_xcto(response, h))
        findings.extend(self._check_frame_options(response, h))
        findings.extend(self._check_referrer_policy(response, h))
        findings.extend(self._check_permissions_policy(response, h))
        findings.extend(self._check_coop(response, h))
        findings.extend(self._check_legacy_xss(response, h))
        findings.extend(self._check_csp_presence(response, h))
        return findings

    def _check_xcto(self, r: HTTPResponse, h: object) -> list[Finding]:
        value = r.response_headers.get("X-Content-Type-Options")
        if value is None:
            return [
                Finding(
                    rule_id="WSS-HDR-001",
                    title="Missing X-Content-Type-Options header",
                    severity=Severity.MEDIUM,
                    description=(
                        "Responses without 'X-Content-Type-Options: nosniff' "
                        "allow browsers to MIME-sniff content, enabling "
                        "drive-by XSS where a non-script response is treated "
                        "as executable script."
                    ),
                    remediation=(
                        "Set 'X-Content-Type-Options: nosniff' on all " "responses."
                    ),
                    url=r.url,
                    location=r.location,
                    cwe=("CWE-430", "CWE-693"),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        if value.strip().lower() != "nosniff":
            return [
                Finding(
                    rule_id="WSS-HDR-001",
                    title="Invalid X-Content-Type-Options value",
                    severity=Severity.LOW,
                    description=(
                        "The only valid value is 'nosniff'; other values are "
                        "ignored, leaving MIME-sniffing protection disabled."
                    ),
                    remediation="Set the header value exactly to 'nosniff'.",
                    url=r.url,
                    location=r.location,
                    evidence=value,
                    cwe=("CWE-430",),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        return []

    def _check_frame_options(self, r: HTTPResponse, h: object) -> list[Finding]:
        # CSP frame-ancestors supersedes X-Frame-Options; if present, skip.
        csp = r.response_headers.get("Content-Security-Policy", "") or ""
        if "frame-ancestors" in csp.lower():
            return []
        if not r.is_html:
            return []
        xfo = r.response_headers.get("X-Frame-Options")
        if xfo is None:
            return [
                Finding(
                    rule_id="WSS-HDR-002",
                    title="Missing clickjacking protection (X-Frame-Options)",
                    severity=Severity.MEDIUM,
                    description=(
                        "Neither 'X-Frame-Options' nor a CSP 'frame-ancestors' "
                        "directive is present, so this HTML page can be framed "
                        "by any site and is exposed to clickjacking."
                    ),
                    remediation=(
                        "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and a CSP "
                        "'frame-ancestors' directive."
                    ),
                    url=r.url,
                    location=r.location,
                    cwe=("CWE-1021",),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        if xfo.strip().lower() not in {"deny", "sameorigin"}:
            return [
                Finding(
                    rule_id="WSS-HDR-002",
                    title="Weak X-Frame-Options value",
                    severity=Severity.LOW,
                    description=(
                        "The 'ALLOW-FROM' directive is obsolete and ignored by "
                        "modern browsers, effectively disabling framing "
                        "protection."
                    ),
                    remediation="Use 'DENY' or 'SAMEORIGIN' plus CSP frame-ancestors.",
                    url=r.url,
                    location=r.location,
                    evidence=xfo,
                    cwe=("CWE-1021",),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        return []

    def _check_referrer_policy(self, r: HTTPResponse, h: object) -> list[Finding]:
        if not r.is_html:
            return []
        value = r.response_headers.get("Referrer-Policy")
        if value is None:
            return [
                Finding(
                    rule_id="WSS-HDR-003",
                    title="Missing Referrer-Policy header",
                    severity=Severity.LOW,
                    description=(
                        "Without a Referrer-Policy the browser default may send "
                        "the full referring URL cross-origin, leaking sensitive "
                        "path/query data (tokens, IDs) to third parties."
                    ),
                    remediation=(
                        "Set 'Referrer-Policy: strict-origin-when-cross-origin' "
                        "or stricter."
                    ),
                    url=r.url,
                    location=r.location,
                    cwe=("CWE-200",),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        if value.strip().lower() in _WEAK_REFERRER:
            return [
                Finding(
                    rule_id="WSS-HDR-003",
                    title="Weak Referrer-Policy value",
                    severity=Severity.LOW,
                    description=(
                        f"Referrer-Policy '{value}' can leak the full URL to "
                        "cross-origin and downgraded (HTTP) destinations."
                    ),
                    remediation=(
                        "Prefer 'strict-origin-when-cross-origin' or " "'no-referrer'."
                    ),
                    url=r.url,
                    location=r.location,
                    evidence=value,
                    cwe=("CWE-200",),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        return []

    def _check_permissions_policy(self, r: HTTPResponse, h: object) -> list[Finding]:
        if not r.is_html:
            return []
        if "Permissions-Policy" in r.response_headers:
            return []
        return [
            Finding(
                rule_id="WSS-HDR-004",
                title="Missing Permissions-Policy header",
                severity=Severity.INFO,
                description=(
                    "No Permissions-Policy is set, so powerful browser features "
                    "(camera, microphone, geolocation, etc.) are not explicitly "
                    "restricted for this document and its iframes."
                ),
                remediation=(
                    "Define a least-privilege Permissions-Policy, e.g. "
                    "'geolocation=(), camera=(), microphone=()'."
                ),
                url=r.url,
                location=r.location,
                cwe=("CWE-693",),
                owasp=(_OWASP_SHP,),
                references=(_REF_SHP,),
            )
        ]

    def _check_coop(self, r: HTTPResponse, h: object) -> list[Finding]:
        if not r.is_html:
            return []
        if "Cross-Origin-Opener-Policy" in r.response_headers:
            return []
        return [
            Finding(
                rule_id="WSS-HDR-005",
                title="Missing Cross-Origin-Opener-Policy header",
                severity=Severity.INFO,
                description=(
                    "Without COOP, a cross-origin opener retains a reference to "
                    "this window, widening the surface for cross-window attacks "
                    "(e.g. Spectre-style isolation bypass, tabnabbing)."
                ),
                remediation="Set 'Cross-Origin-Opener-Policy: same-origin'.",
                url=r.url,
                location=r.location,
                cwe=("CWE-668",),
                owasp=(_OWASP_SHP,),
                references=(_REF_SHP,),
            )
        ]

    def _check_legacy_xss(self, r: HTTPResponse, h: object) -> list[Finding]:
        value = r.response_headers.get("X-XSS-Protection")
        if value is None:
            return []
        normalized = value.strip().lower()
        # '0' is the modern recommendation; '1; mode=block' has known bypasses
        # and can introduce vulnerabilities, so flag any enabling value.
        if normalized.startswith("1"):
            return [
                Finding(
                    rule_id="WSS-HDR-006",
                    title="Legacy X-XSS-Protection filter enabled",
                    severity=Severity.LOW,
                    description=(
                        "The legacy XSS auditor (X-XSS-Protection: 1) is removed "
                        "from modern browsers and has historically introduced "
                        "exploitable bugs. It should be disabled in favour of CSP."
                    ),
                    remediation="Set 'X-XSS-Protection: 0' and rely on CSP instead.",
                    url=r.url,
                    location=r.location,
                    evidence=value,
                    cwe=("CWE-1173",),
                    owasp=(_OWASP_SHP,),
                    references=(_REF_SHP,),
                )
            ]
        return []

    def _check_csp_presence(self, r: HTTPResponse, h: object) -> list[Finding]:
        if not r.is_html:
            return []
        has_csp = "Content-Security-Policy" in r.response_headers
        has_report_only = "Content-Security-Policy-Report-Only" in r.response_headers
        if has_csp:
            return []
        severity = Severity.LOW if has_report_only else Severity.HIGH
        extra = (
            " A report-only policy is present but is not enforced."
            if has_report_only
            else ""
        )
        return [
            Finding(
                rule_id="WSS-HDR-007",
                title="Missing Content-Security-Policy header",
                severity=severity,
                description=(
                    "This HTML document is served without an enforced "
                    "Content-Security-Policy, removing a key defence-in-depth "
                    f"control against cross-site scripting (XSS).{extra}"
                ),
                remediation=(
                    "Deploy a strict CSP (nonce/hash based) and enforce it (not "
                    "report-only)."
                ),
                url=r.url,
                location=r.location,
                cwe=("CWE-693", "CWE-79"),
                owasp=("A05:2021 Security Misconfiguration",),
                references=(_REF_SHP,),
            )
        ]
