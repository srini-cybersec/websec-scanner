"""JSON report renderer."""

from __future__ import annotations

import json

from ..models import ScanResult


def render_json(result: ScanResult, indent: int = 2) -> str:
    """Serialise a :class:`ScanResult` to pretty-printed JSON."""
    return json.dumps(result.to_dict(), indent=indent, sort_keys=False)
