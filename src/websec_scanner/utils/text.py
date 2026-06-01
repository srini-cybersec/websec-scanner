"""Small text utilities: entropy scoring and secret redaction."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy (bits per character) of ``value``.

    High-entropy strings are a strong signal for randomly generated secrets
    (API keys, tokens). Returns ``0.0`` for empty input.
    """
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(value: str, keep: int = 4) -> str:
    """Redact the middle of a sensitive string, keeping the edges.

    Args:
        value: The secret to redact.
        keep: Number of leading/trailing characters to preserve.

    Returns:
        A redacted representation such as ``"AKIA…XMPL"``. Short strings are
        fully masked.
    """
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}…{value[-keep:]}"
