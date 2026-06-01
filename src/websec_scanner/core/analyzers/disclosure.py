"""Information-disclosure analyzer.

Flags data a response should not be leaking: software version banners,
verbose stack traces / framework errors, directory listings, hard-coded
secrets, and credit-card numbers (validated with the Luhn algorithm to keep
false positives low). Sensitive evidence is redacted by default.
"""

from __future__ import annotations

import re

from ...http_message import HTTPResponse
from ...models import Finding, Severity
from ...utils.text import redact_secret, shannon_entropy
from .base import Analyzer

_REF_INFO = "https://owasp.org/www-project-web-security-testing-guide/"

# Banner headers that often expose exact software versions.
_VERSION_RE = re.compile(r"\d+\.\d+")

# Patterns that indicate a server-side error / stack trace leaked to the user.
_STACKTRACE_PATTERNS = (
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"\bat [\w.$]+\([\w.]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"\bSQLSTATE\[", re.IGNORECASE), "SQL error (SQLSTATE)"),
    (re.compile(r"\bORA-\d{5}\b"), "Oracle database error"),
    (re.compile(r"You have an error in your SQL syntax", re.IGNORECASE), "MySQL error"),
    (re.compile(r"Microsoft OLE DB Provider", re.IGNORECASE), "MSSQL/OLE DB error"),
    (
        re.compile(
            r"Warning: \w+\(\) \[",
        ),
        "PHP warning",
    ),
)

# High-confidence secret signatures (regex, label).
_SECRET_PATTERNS = (
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "Google API key"),
    (re.compile(r"ghp_[0-9A-Za-z]{36}"), "GitHub personal access token"),
    (re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "Slack token"),
    (re.compile(r"sk_live_[0-9A-Za-z]{16,}"), "Stripe live secret key"),
    (
        re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
        "PEM private key",
    ),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "JSON Web Token (JWT)",
    ),
)

_CREDIT_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def luhn_valid(number: str) -> bool:
    """Return True when ``number`` (digits only) passes the Luhn checksum."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


class DisclosureAnalyzer(Analyzer):
    """Detects information disclosure in headers and response bodies."""

    name = "disclosure"
    description = "Version banners, stack traces, secrets, and PII exposure"

    def __init__(self, redact: bool = True) -> None:
        self.redact = redact

    def rule_ids(self) -> list[str]:
        return [f"WSS-INFO-{n:03d}" for n in range(1, 6)]

    def analyze(self, response: HTTPResponse) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._check_banners(response))
        findings.extend(self._check_stacktraces(response))
        findings.extend(self._check_directory_listing(response))
        findings.extend(self._check_secrets(response))
        findings.extend(self._check_credit_cards(response))
        return findings

    def _check_banners(self, r: HTTPResponse) -> list[Finding]:
        findings: list[Finding] = []
        for header in (
            "Server",
            "X-Powered-By",
            "X-AspNet-Version",
            "X-AspNetMvc-Version",
        ):
            value = r.response_headers.get(header)
            if value and _VERSION_RE.search(value):
                findings.append(
                    Finding(
                        rule_id="WSS-INFO-001",
                        title=f"Software version disclosed in '{header}' header",
                        severity=Severity.LOW,
                        description=(
                            f"The '{header}' header reveals an exact software "
                            "version, helping an attacker map known CVEs to your "
                            "stack."
                        ),
                        remediation=f"Suppress or genericise the '{header}' header.",
                        url=r.url,
                        location=r.location,
                        evidence=f"{header}: {value}",
                        cwe=("CWE-200",),
                        owasp=("A05:2021 Security Misconfiguration",),
                        references=(_REF_INFO,),
                    )
                )
        return findings

    def _check_stacktraces(self, r: HTTPResponse) -> list[Finding]:
        for pattern, label in _STACKTRACE_PATTERNS:
            match = pattern.search(r.body)
            if match:
                return [
                    Finding(
                        rule_id="WSS-INFO-002",
                        title=f"Verbose error / stack trace leaked ({label})",
                        severity=Severity.MEDIUM,
                        description=(
                            "The response body contains a server-side error or "
                            "stack trace, disclosing internal paths, library "
                            "versions, and query structure useful for attacks."
                        ),
                        remediation=(
                            "Return generic error pages in production; log "
                            "detailed errors server-side only."
                        ),
                        url=r.url,
                        location=r.location,
                        evidence=match.group(0)[:120],
                        cwe=("CWE-209",),
                        owasp=("A05:2021 Security Misconfiguration",),
                        references=(_REF_INFO,),
                    )
                ]
        return []

    def _check_directory_listing(self, r: HTTPResponse) -> list[Finding]:
        if "<title>Index of /" in r.body or ">Index of /" in r.body:
            return [
                Finding(
                    rule_id="WSS-INFO-003",
                    title="Directory listing enabled",
                    severity=Severity.MEDIUM,
                    description=(
                        "An auto-generated directory index ('Index of /') is "
                        "exposed, allowing enumeration of files that were not "
                        "meant to be discoverable."
                    ),
                    remediation=(
                        "Disable automatic directory indexing on the web " "server."
                    ),
                    url=r.url,
                    location=r.location,
                    evidence="Index of /",
                    cwe=("CWE-548",),
                    owasp=("A05:2021 Security Misconfiguration",),
                    references=(_REF_INFO,),
                )
            ]
        return []

    def _check_secrets(self, r: HTTPResponse) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for pattern, label in _SECRET_PATTERNS:
            match = pattern.search(r.body)
            if not match:
                continue
            token = match.group(0)
            # Entropy gate for JWTs to avoid matching low-entropy lookalikes.
            if label.startswith("JSON Web Token") and shannon_entropy(token) < 3.5:
                continue
            if label in seen:
                continue
            seen.add(label)
            evidence = redact_secret(token) if self.redact else token
            findings.append(
                Finding(
                    rule_id="WSS-INFO-004",
                    title=f"Potential secret leaked in response body ({label})",
                    severity=Severity.HIGH,
                    description=(
                        "A high-confidence credential pattern was found in the "
                        "response body. Secrets must never be returned to "
                        "clients."
                    ),
                    remediation=(
                        "Remove the secret from the response and rotate the "
                        "exposed credential immediately."
                    ),
                    url=r.url,
                    location=r.location,
                    evidence=f"{label}: {evidence}",
                    cwe=("CWE-200", "CWE-312"),
                    owasp=("A02:2021 Cryptographic Failures",),
                    references=(_REF_INFO,),
                )
            )
        return findings

    def _check_credit_cards(self, r: HTTPResponse) -> list[Finding]:
        for match in _CREDIT_CARD_RE.finditer(r.body):
            candidate = match.group(0)
            if luhn_valid(candidate):
                digits = "".join(ch for ch in candidate if ch.isdigit())
                masked = (
                    f"{digits[:4]}…{digits[-4:]}" if not self.redact else "****…****"
                )
                return [
                    Finding(
                        rule_id="WSS-INFO-005",
                        title="Possible payment card number in response body",
                        severity=Severity.HIGH,
                        description=(
                            "A Luhn-valid number resembling a payment card (PAN) "
                            "was found in the response, a likely PCI-DSS "
                            "violation and PII exposure."
                        ),
                        remediation=(
                            "Mask or remove card data from responses; never "
                            "return full PANs to the client."
                        ),
                        url=r.url,
                        location=r.location,
                        evidence=masked,
                        cwe=("CWE-311",),
                        owasp=("A02:2021 Cryptographic Failures",),
                        references=(_REF_INFO,),
                    )
                ]
        return []
