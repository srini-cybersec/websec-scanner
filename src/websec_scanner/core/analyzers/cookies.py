"""Cookie security analyzer.

Parses every ``Set-Cookie`` header and validates the security attributes:
``Secure``, ``HttpOnly``, ``SameSite``, and the ``__Host-``/``__Secure-``
cookie-prefix rules. Session-like cookies are held to a stricter standard.
"""

from __future__ import annotations

from dataclasses import dataclass

from ...http_message import HTTPResponse
from ...models import Finding, Severity
from .base import Analyzer

_REF_COOKIE = "https://owasp.org/www-community/controls/SecureCookieAttribute"

# Substrings that mark a cookie as session/authentication related.
_SENSITIVE_NAMES = (
    "session",
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "csrf",
    "xsrf",
    "login",
    "remember",
)


@dataclass(slots=True)
class Cookie:
    """A parsed Set-Cookie header."""

    name: str
    value: str
    attributes: dict[str, str]
    flags: set[str]

    @property
    def secure(self) -> bool:
        return "secure" in self.flags

    @property
    def http_only(self) -> bool:
        return "httponly" in self.flags

    @property
    def same_site(self) -> str | None:
        return self.attributes.get("samesite")

    @property
    def is_sensitive(self) -> bool:
        lname = self.name.lower()
        return any(token in lname for token in _SENSITIVE_NAMES)


def parse_set_cookie(raw: str) -> Cookie:
    """Parse a single raw ``Set-Cookie`` value into a :class:`Cookie`."""
    parts = [p.strip() for p in raw.split(";")]
    name, _, value = parts[0].partition("=")
    attributes: dict[str, str] = {}
    flags: set[str] = set()
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            key, _, val = part.partition("=")
            attributes[key.strip().lower()] = val.strip()
        else:
            flags.add(part.lower())
    return Cookie(name=name.strip(), value=value, attributes=attributes, flags=flags)


class CookieAnalyzer(Analyzer):
    """Validates Set-Cookie security attributes and prefixes."""

    name = "cookies"
    description = (
        "Set-Cookie security attributes (Secure, HttpOnly, SameSite, prefixes)"
    )

    def rule_ids(self) -> list[str]:
        return [f"WSS-CK-{n:03d}" for n in range(1, 6)]

    def analyze(self, response: HTTPResponse) -> list[Finding]:
        findings: list[Finding] = []
        for raw in response.set_cookies():
            cookie = parse_set_cookie(raw)
            if not cookie.name:
                continue
            findings.extend(self._check_secure(response, cookie))
            findings.extend(self._check_httponly(response, cookie))
            findings.extend(self._check_samesite(response, cookie))
            findings.extend(self._check_prefixes(response, cookie))
        return findings

    def _check_secure(self, r: HTTPResponse, c: Cookie) -> list[Finding]:
        if c.secure:
            return []
        sev = Severity.HIGH if c.is_sensitive else Severity.MEDIUM
        return [
            Finding(
                rule_id="WSS-CK-001",
                title=f"Cookie '{c.name}' missing Secure flag",
                severity=sev,
                description=(
                    "Without the Secure attribute the cookie is transmitted "
                    "over plaintext HTTP, allowing interception by a network "
                    "attacker."
                ),
                remediation="Add the 'Secure' attribute to the Set-Cookie header.",
                url=r.url,
                location=r.location,
                evidence=f"{c.name}=…",
                cwe=("CWE-614",),
                owasp=("A05:2021 Security Misconfiguration",),
                references=(_REF_COOKIE,),
            )
        ]

    def _check_httponly(self, r: HTTPResponse, c: Cookie) -> list[Finding]:
        if c.http_only:
            return []
        # Only session/auth cookies truly need HttpOnly; flag others as low.
        sev = Severity.HIGH if c.is_sensitive else Severity.LOW
        return [
            Finding(
                rule_id="WSS-CK-002",
                title=f"Cookie '{c.name}' missing HttpOnly flag",
                severity=sev,
                description=(
                    "Cookies without HttpOnly are readable from JavaScript via "
                    "document.cookie, so any XSS can steal them. Session and "
                    "authentication cookies must set HttpOnly."
                ),
                remediation="Add the 'HttpOnly' attribute to the Set-Cookie header.",
                url=r.url,
                location=r.location,
                evidence=f"{c.name}=…",
                cwe=("CWE-1004",),
                owasp=("A05:2021 Security Misconfiguration",),
                references=(_REF_COOKIE,),
            )
        ]

    def _check_samesite(self, r: HTTPResponse, c: Cookie) -> list[Finding]:
        same_site = c.same_site
        if same_site is None:
            return [
                Finding(
                    rule_id="WSS-CK-003",
                    title=f"Cookie '{c.name}' missing SameSite attribute",
                    severity=Severity.LOW,
                    description=(
                        "Without an explicit SameSite attribute, cross-site "
                        "request behaviour relies on browser defaults and the "
                        "cookie may be sent on cross-site requests, aiding CSRF."
                    ),
                    remediation="Set 'SameSite=Lax' or 'SameSite=Strict'.",
                    url=r.url,
                    location=r.location,
                    evidence=f"{c.name}=…",
                    cwe=("CWE-352",),
                    owasp=("A01:2021 Broken Access Control",),
                    references=(_REF_COOKIE,),
                )
            ]
        if same_site.lower() == "none" and not c.secure:
            return [
                Finding(
                    rule_id="WSS-CK-003",
                    title=f"Cookie '{c.name}' uses SameSite=None without Secure",
                    severity=Severity.MEDIUM,
                    description=(
                        "SameSite=None requires the Secure attribute; modern "
                        "browsers reject such cookies, and the configuration "
                        "intends cross-site delivery without transport security."
                    ),
                    remediation="Add 'Secure' whenever using 'SameSite=None'.",
                    url=r.url,
                    location=r.location,
                    evidence=f"{c.name}; SameSite=None",
                    cwe=("CWE-614",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_COOKIE,),
                )
            ]
        return []

    def _check_prefixes(self, r: HTTPResponse, c: Cookie) -> list[Finding]:
        name = c.name
        if name.startswith("__Host-"):
            ok = (
                c.secure
                and c.attributes.get("path") == "/"
                and "domain" not in c.attributes
            )
            if not ok:
                return [
                    Finding(
                        rule_id="WSS-CK-004",
                        title=f"__Host- cookie '{name}' violates prefix rules",
                        severity=Severity.MEDIUM,
                        description=(
                            "A '__Host-' prefixed cookie must be Secure, have "
                            "Path=/, and must NOT set a Domain. Violating these "
                            "rules causes browsers to reject the cookie, breaking "
                            "the intended host-locking guarantee."
                        ),
                        remediation=(
                            "Set Secure, Path=/, and remove the Domain " "attribute."
                        ),
                        url=r.url,
                        location=r.location,
                        evidence=f"{name}=…",
                        cwe=("CWE-565",),
                        owasp=("A05:2021 Security Misconfiguration",),
                        references=(_REF_COOKIE,),
                    )
                ]
        elif name.startswith("__Secure-") and not c.secure:
            return [
                Finding(
                    rule_id="WSS-CK-005",
                    title=f"__Secure- cookie '{name}' missing Secure flag",
                    severity=Severity.MEDIUM,
                    description=(
                        "A '__Secure-' prefixed cookie must carry the Secure "
                        "attribute or browsers will reject it."
                    ),
                    remediation="Add the 'Secure' attribute.",
                    url=r.url,
                    location=r.location,
                    evidence=f"{name}=…",
                    cwe=("CWE-614",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_COOKIE,),
                )
            ]
        return []
