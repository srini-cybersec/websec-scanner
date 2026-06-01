"""Input parsers that normalise captures into :class:`HTTPResponse` objects."""

from __future__ import annotations

from pathlib import Path

from ..http_message import HTTPResponse
from .har import parse_har
from .raw import parse_raw_http

__all__ = ["parse_har", "parse_raw_http", "parse_path", "ParseError"]


class ParseError(ValueError):
    """Raised when an input file cannot be parsed."""


_HAR_SUFFIXES = {".har"}
_RAW_SUFFIXES = {".http", ".txt", ".raw", ".resp"}


def parse_path(path: str | Path, default_url: str = "") -> list[HTTPResponse]:
    """Parse a single file, auto-detecting HAR vs raw HTTP.

    Detection uses the file extension first, then falls back to sniffing the
    content (a leading ``{`` strongly implies HAR/JSON).

    Args:
        path: File to parse.
        default_url: URL to attribute to a raw response that has no embedded
            ``# @url`` annotation.

    Returns:
        A list of normalised :class:`HTTPResponse` objects.

    Raises:
        ParseError: If the file is missing or cannot be parsed.
    """
    p = Path(path)
    if not p.is_file():
        raise ParseError(f"Not a file: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    suffix = p.suffix.lower()

    if suffix in _HAR_SUFFIXES:
        return parse_har(text, source=str(p))
    if suffix in _RAW_SUFFIXES:
        return parse_raw_http(text, default_url=default_url)

    # Unknown extension: sniff the content.
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return parse_har(text, source=str(p))
    return parse_raw_http(text, default_url=default_url)
