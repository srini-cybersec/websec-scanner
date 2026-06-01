"""Pluggable security analyzers.

Each analyzer inspects a single :class:`HTTPResponse` and yields
:class:`Finding` objects. :data:`ALL_ANALYZERS` is the registry consumed by
the :class:`~websec_scanner.core.scanner.Scanner`.
"""

from __future__ import annotations

from .base import Analyzer
from .cookies import CookieAnalyzer
from .cors import CorsAnalyzer
from .csp import CSPAnalyzer
from .disclosure import DisclosureAnalyzer
from .headers import SecurityHeaderAnalyzer
from .transport import TransportAnalyzer

ALL_ANALYZERS: tuple[Analyzer, ...] = (
    SecurityHeaderAnalyzer(),
    CSPAnalyzer(),
    CookieAnalyzer(),
    CorsAnalyzer(),
    DisclosureAnalyzer(),
    TransportAnalyzer(),
)

__all__ = [
    "Analyzer",
    "SecurityHeaderAnalyzer",
    "CSPAnalyzer",
    "CookieAnalyzer",
    "CorsAnalyzer",
    "DisclosureAnalyzer",
    "TransportAnalyzer",
    "ALL_ANALYZERS",
]
