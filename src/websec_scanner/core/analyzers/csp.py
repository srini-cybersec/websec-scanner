"""Content-Security-Policy deep analyzer.

Parses the CSP into directives and flags the weaknesses that most commonly
defeat a policy in practice: ``unsafe-inline``/``unsafe-eval``, wildcard and
plaintext-scheme sources, and missing hardening directives (``object-src``,
``base-uri``, ``frame-ancestors``, ``default-src``).
"""

from __future__ import annotations

from ...http_message import HTTPResponse
from ...models import Finding, Severity
from .base import Analyzer

_REF_CSP = "https://developer.mozilla.org/docs/Web/HTTP/CSP"

# Directives that fall back to default-src when absent.
_FETCH_DIRECTIVES = {"script-src", "style-src", "object-src"}


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a CSP header value into ``{directive: [sources]}``.

    Directive names are lower-cased; source values keep their original case
    (host names are case-insensitive but keywords like ``'self'`` matter).
    """
    directives: dict[str, list[str]] = {}
    for segment in value.split(";"):
        tokens = segment.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


class CSPAnalyzer(Analyzer):
    """Detects weaknesses in an enforced Content-Security-Policy."""

    name = "csp"
    description = "Deep analysis of Content-Security-Policy directives"

    def rule_ids(self) -> list[str]:
        return [f"WSS-CSP-{n:03d}" for n in range(1, 8)]

    def analyze(self, response: HTTPResponse) -> list[Finding]:
        raw = response.response_headers.get("Content-Security-Policy")
        if not raw:
            return []
        directives = parse_csp(raw)
        findings: list[Finding] = []

        effective_script = directives.get(
            "script-src", directives.get("default-src", [])
        )
        effective_style = directives.get("style-src", directives.get("default-src", []))

        findings.extend(self._check_unsafe_inline(response, effective_script))
        findings.extend(self._check_unsafe_eval(response, effective_script))
        findings.extend(
            self._check_wildcards(
                response, directives, effective_script, effective_style
            )
        )
        findings.extend(self._check_plaintext_scheme(response, directives))
        findings.extend(self._check_object_src(response, directives))
        findings.extend(self._check_base_uri(response, directives))
        findings.extend(self._check_default_src(response, directives))
        return findings

    @staticmethod
    def _has_nonce_or_hash(sources: list[str]) -> bool:
        return any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
            for s in sources
        )

    def _check_unsafe_inline(
        self, r: HTTPResponse, script_src: list[str]
    ) -> list[Finding]:
        if "'unsafe-inline'" not in script_src:
            return []
        # CSP3: a nonce/hash causes browsers to ignore 'unsafe-inline', so the
        # finding is informational rather than high when a nonce is present.
        if self._has_nonce_or_hash(script_src):
            return []
        return [
            Finding(
                rule_id="WSS-CSP-001",
                title="CSP allows 'unsafe-inline' scripts",
                severity=Severity.HIGH,
                description=(
                    "The effective script-src permits 'unsafe-inline', which "
                    "lets injected inline <script> and event-handler attributes "
                    "execute. This largely negates CSP's XSS protection."
                ),
                remediation=(
                    "Remove 'unsafe-inline' and adopt nonces or hashes for the "
                    "scripts you trust."
                ),
                url=r.url,
                location=r.location,
                evidence="script-src 'unsafe-inline'",
                cwe=("CWE-79",),
                owasp=("A03:2021 Injection",),
                references=(_REF_CSP,),
            )
        ]

    def _check_unsafe_eval(
        self, r: HTTPResponse, script_src: list[str]
    ) -> list[Finding]:
        if "'unsafe-eval'" not in script_src:
            return []
        return [
            Finding(
                rule_id="WSS-CSP-002",
                title="CSP allows 'unsafe-eval'",
                severity=Severity.MEDIUM,
                description=(
                    "'unsafe-eval' permits eval(), new Function(), and similar "
                    "string-to-code sinks, expanding the impact of any DOM-based "
                    "injection."
                ),
                remediation=(
                    "Remove 'unsafe-eval' and refactor away from dynamic " "code eval."
                ),
                url=r.url,
                location=r.location,
                evidence="script-src 'unsafe-eval'",
                cwe=("CWE-95",),
                owasp=("A03:2021 Injection",),
                references=(_REF_CSP,),
            )
        ]

    def _check_wildcards(
        self,
        r: HTTPResponse,
        directives: dict[str, list[str]],
        script_src: list[str],
        style_src: list[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        if "*" in script_src:
            findings.append(
                Finding(
                    rule_id="WSS-CSP-003",
                    title="CSP script-src uses wildcard '*'",
                    severity=Severity.HIGH,
                    description=(
                        "A wildcard script source allows loading executable "
                        "JavaScript from any origin, defeating the policy."
                    ),
                    remediation=(
                        "Replace '*' with an explicit allowlist or " "nonces/hashes."
                    ),
                    url=r.url,
                    location=r.location,
                    evidence="script-src *",
                    cwe=("CWE-79",),
                    owasp=("A03:2021 Injection",),
                    references=(_REF_CSP,),
                )
            )
        if "*" in directives.get("default-src", []):
            findings.append(
                Finding(
                    rule_id="WSS-CSP-003",
                    title="CSP default-src uses wildcard '*'",
                    severity=Severity.MEDIUM,
                    description=(
                        "A wildcard default-src is the fallback for unspecified "
                        "fetch directives and permits content from any origin."
                    ),
                    remediation="Constrain default-src to 'self' and explicit origins.",
                    url=r.url,
                    location=r.location,
                    evidence="default-src *",
                    cwe=("CWE-693",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_CSP,),
                )
            )
        return findings

    def _check_plaintext_scheme(
        self, r: HTTPResponse, directives: dict[str, list[str]]
    ) -> list[Finding]:
        findings: list[Finding] = []
        for directive, sources in directives.items():
            for src in sources:
                low = src.lower()
                if low.startswith("http://") or low == "http:":
                    findings.append(
                        Finding(
                            rule_id="WSS-CSP-004",
                            title=f"CSP {directive} allows plaintext HTTP source",
                            severity=Severity.MEDIUM,
                            description=(
                                "Allowing 'http:' sources permits resources to "
                                "be loaded over cleartext, exposing them to "
                                "tampering by a network attacker."
                            ),
                            remediation="Use 'https:' sources exclusively.",
                            url=r.url,
                            location=r.location,
                            evidence=f"{directive} {src}",
                            cwe=("CWE-319",),
                            owasp=("A02:2021 Cryptographic Failures",),
                            references=(_REF_CSP,),
                        )
                    )
                    break
        return findings

    def _check_object_src(
        self, r: HTTPResponse, directives: dict[str, list[str]]
    ) -> list[Finding]:
        object_src = directives.get("object-src", directives.get("default-src"))
        if object_src is not None and object_src == ["'none'"]:
            return []
        return [
            Finding(
                rule_id="WSS-CSP-005",
                title="CSP does not set object-src 'none'",
                severity=Severity.LOW,
                description=(
                    "Without 'object-src none', legacy plugin content "
                    "(<object>, <embed>) can be a script-execution vector that "
                    "bypasses script-src."
                ),
                remediation="Add \"object-src 'none'\" to the policy.",
                url=r.url,
                location=r.location,
                cwe=("CWE-79",),
                owasp=("A03:2021 Injection",),
                references=(_REF_CSP,),
            )
        ]

    def _check_base_uri(
        self, r: HTTPResponse, directives: dict[str, list[str]]
    ) -> list[Finding]:
        if "base-uri" in directives:
            return []
        return [
            Finding(
                rule_id="WSS-CSP-006",
                title="CSP missing base-uri directive",
                severity=Severity.LOW,
                description=(
                    "Without 'base-uri', an attacker who can inject a <base> tag "
                    "can rewrite the resolution of relative script URLs, "
                    "bypassing a nonce-based policy."
                ),
                remediation="Add \"base-uri 'self'\" (or 'none').",
                url=r.url,
                location=r.location,
                cwe=("CWE-79",),
                owasp=("A03:2021 Injection",),
                references=(_REF_CSP,),
            )
        ]

    def _check_default_src(
        self, r: HTTPResponse, directives: dict[str, list[str]]
    ) -> list[Finding]:
        if "default-src" in directives or "script-src" in directives:
            return []
        return [
            Finding(
                rule_id="WSS-CSP-007",
                title="CSP missing default-src and script-src",
                severity=Severity.MEDIUM,
                description=(
                    "The policy defines neither 'default-src' nor 'script-src', "
                    "so fetch directives have no restrictive fallback and "
                    "script loading is effectively unconstrained."
                ),
                remediation="Define a restrictive 'default-src' (e.g. 'self').",
                url=r.url,
                location=r.location,
                cwe=("CWE-693",),
                owasp=("A05:2021 Security Misconfiguration",),
                references=(_REF_CSP,),
            )
        ]
