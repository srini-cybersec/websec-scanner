#!/usr/bin/env python3
"""Programmatic demo of the WebSecScanner API.

Run it from the repository root:

    python examples/demo.py

It parses the bundled sample captures, runs the analyzer pipeline, and prints
a short summary plus the top findings - all without touching the network.
"""

from __future__ import annotations

from pathlib import Path

from websec_scanner.config import Config
from websec_scanner.core.scanner import Scanner
from websec_scanner.models import Severity
from websec_scanner.parsers import parse_path

EXAMPLES = Path(__file__).parent


def main() -> None:
    # Only surface MEDIUM+ findings in this demo.
    config = Config(min_severity=Severity.MEDIUM)
    scanner = Scanner(config=config)

    for capture in ("sample.har", "sample_response.http"):
        path = EXAMPLES / capture
        responses = parse_path(path)
        result = scanner.scan(responses, source=str(path))

        print(f"\n=== {capture} ===")
        print(f"Responses analysed : {result.responses_analyzed}")
        print(f"Risk score         : {result.risk_score}/100 ({result.verdict.value})")
        print(f"Findings (>=MEDIUM): {len(result.findings)}")
        for finding in result.findings[:5]:
            print(f"  [{finding.severity.label:8}] {finding.rule_id}  {finding.title}")


if __name__ == "__main__":
    main()
