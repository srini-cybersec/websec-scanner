"""Scan orchestration: run analyzers over responses and aggregate results."""

from __future__ import annotations

from collections.abc import Sequence

from ..config import Config
from ..http_message import HTTPResponse
from ..models import Finding, ScanResult, Severity
from ..utils.logging import get_logger
from .analyzers import ALL_ANALYZERS
from .analyzers.base import Analyzer
from .analyzers.disclosure import DisclosureAnalyzer
from .scoring import compute_risk_score, verdict_for_score

logger = get_logger(__name__)


class Scanner:
    """Runs the analyzer pipeline over a collection of HTTP responses."""

    def __init__(
        self,
        config: Config | None = None,
        analyzers: Sequence[Analyzer] | None = None,
    ) -> None:
        self.config = config or Config()
        if analyzers is None:
            analyzers = self._build_default_analyzers(self.config)
        self.analyzers = list(analyzers)

    @staticmethod
    def _build_default_analyzers(config: Config) -> list[Analyzer]:
        """Instantiate the default analyzer set honouring config options."""
        result: list[Analyzer] = []
        for analyzer in ALL_ANALYZERS:
            # The disclosure analyzer needs the redact flag wired in.
            if isinstance(analyzer, DisclosureAnalyzer):
                result.append(DisclosureAnalyzer(redact=config.redact))
            else:
                result.append(analyzer)
        return result

    def scan_response(self, response: HTTPResponse) -> list[Finding]:
        """Run every analyzer against a single response."""
        findings: list[Finding] = []
        # Defensively cap body size before analysis.
        if len(response.body) > self.config.max_body_bytes:
            response.body = response.body[: self.config.max_body_bytes]
        for analyzer in self.analyzers:
            try:
                findings.extend(analyzer.analyze(response))
            except Exception:  # pragma: no cover - resilience guard
                logger.exception(
                    "Analyzer %s failed on %s", analyzer.name, response.url
                )
        return findings

    def scan(self, responses: Sequence[HTTPResponse], source: str = "") -> ScanResult:
        """Scan a batch of responses and build an aggregate result."""
        all_findings: list[Finding] = []
        for response in responses:
            all_findings.extend(self.scan_response(response))

        filtered = self._apply_filters(all_findings)
        # Sort most-severe first, then by rule id for deterministic output.
        filtered.sort(key=lambda f: (-int(f.severity), f.rule_id))

        score = compute_risk_score(filtered)
        result = ScanResult(
            findings=filtered,
            responses_analyzed=len(responses),
            source=source,
            risk_score=score,
            verdict=verdict_for_score(score),
        )
        return result

    def _apply_filters(self, findings: list[Finding]) -> list[Finding]:
        min_sev: Severity = self.config.min_severity
        excluded = self.config.excluded_rules
        return [
            f for f in findings if f.severity >= min_sev and f.rule_id not in excluded
        ]
