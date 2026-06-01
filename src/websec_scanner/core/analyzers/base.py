"""Analyzer base class and shared rule metadata."""

from __future__ import annotations

import abc

from ...http_message import HTTPResponse
from ...models import Finding


class Analyzer(abc.ABC):
    """Abstract base for all analyzers.

    Subclasses declare a unique :attr:`name` and implement :meth:`analyze`,
    returning zero or more :class:`Finding` objects for a single response.
    """

    #: Short, stable analyzer name (used in ``rules`` listings).
    name: str = "base"
    #: Human-readable description of what the analyzer covers.
    description: str = ""

    @abc.abstractmethod
    def analyze(self, response: HTTPResponse) -> list[Finding]:
        """Inspect ``response`` and return any findings."""
        raise NotImplementedError

    def rule_ids(self) -> list[str]:
        """Return the rule IDs this analyzer can emit (for ``rules`` cmd)."""
        return []
