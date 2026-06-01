"""Parser for raw HTTP response captures (e.g. ``curl -i`` output).

The expected shape is a status line, header block, a blank line, then the
body::

    HTTP/2 200
    content-type: text/html
    strict-transport-security: max-age=63072000

    <!doctype html>...

Two optional annotation comments may precede the response so a standalone
capture can still be attributed to a URL/method:

    # @url: https://example.com/login
    # @method: POST
"""

from __future__ import annotations

import re

from ..http_message import Headers, HTTPResponse

_STATUS_RE = re.compile(r"^HTTP/(?P<ver>[0-9.]+)\s+(?P<code>\d{3})", re.IGNORECASE)
_URL_ANNOT_RE = re.compile(r"^#\s*@url:\s*(?P<url>\S+)", re.IGNORECASE)
_METHOD_ANNOT_RE = re.compile(r"^#\s*@method:\s*(?P<method>[A-Za-z]+)", re.IGNORECASE)


def parse_raw_http(
    text: str, default_url: str = "", index: int = 0
) -> list[HTTPResponse]:
    """Parse a single raw HTTP response capture.

    Args:
        text: The raw capture text.
        default_url: URL to use when no ``# @url`` annotation is present.
        index: Position label for the produced response.

    Returns:
        A single-element list (kept as a list for parser API symmetry).

    Raises:
        ValueError: If no HTTP status line can be located.
    """
    lines = text.replace("\r\n", "\n").split("\n")

    url = default_url
    method = "GET"
    cursor = 0

    # Consume leading annotation comments.
    while cursor < len(lines):
        line = lines[cursor]
        url_match = _URL_ANNOT_RE.match(line)
        method_match = _METHOD_ANNOT_RE.match(line)
        if url_match:
            url = url_match.group("url")
            cursor += 1
        elif method_match:
            method = method_match.group("method").upper()
            cursor += 1
        elif line.strip() == "" or line.lstrip().startswith("#"):
            cursor += 1
        else:
            break

    if cursor >= len(lines):
        raise ValueError("No HTTP status line found in raw capture")

    status_match = _STATUS_RE.match(lines[cursor].strip())
    if not status_match:
        raise ValueError(
            f"Expected an 'HTTP/x.y NNN' status line, got: {lines[cursor]!r}"
        )
    status = int(status_match.group("code"))
    cursor += 1

    header_items: list[tuple[str, str]] = []
    while cursor < len(lines):
        line = lines[cursor]
        cursor += 1
        if line.strip() == "":
            break
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        header_items.append((name.strip(), value.strip()))

    body = "\n".join(lines[cursor:])
    headers = Headers(header_items)
    mime_type = headers.get("Content-Type", "") or ""

    return [
        HTTPResponse(
            url=url,
            status=status,
            method=method,
            response_headers=headers,
            body=body,
            mime_type=mime_type,
            index=index,
        )
    ]
