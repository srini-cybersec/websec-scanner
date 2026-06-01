"""Report renderers for scan results (console, JSON, CSV, SARIF, HTML)."""

from __future__ import annotations

from ..models import ScanResult
from .console import render_console
from .csv_report import render_csv
from .html import render_html
from .json_report import render_json
from .sarif import render_sarif

FORMATS = ("console", "json", "csv", "sarif", "html")


def render(result: ScanResult, fmt: str) -> str:
    """Render ``result`` in the requested format.

    The ``console`` format prints directly to the terminal and returns an
    empty string; all other formats return a serialisable string.
    """
    fmt = fmt.lower()
    if fmt == "console":
        render_console(result)
        return ""
    if fmt == "json":
        return render_json(result)
    if fmt == "csv":
        return render_csv(result)
    if fmt == "sarif":
        return render_sarif(result)
    if fmt == "html":
        return render_html(result)
    raise ValueError(f"Unknown report format: {fmt!r} (expected one of {FORMATS})")


__all__ = [
    "render",
    "render_console",
    "render_json",
    "render_csv",
    "render_sarif",
    "render_html",
    "FORMATS",
]
