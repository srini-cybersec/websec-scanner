"""Parser for HAR (HTTP Archive) 1.2 files.

HAR is the export format used by browser DevTools and most HTTP proxies. We
read only the fields we need and tolerate missing/extra keys, because real
HAR files in the wild vary widely between tools.
"""

from __future__ import annotations

import json
from typing import Any

from ..http_message import Headers, HTTPResponse


def _headers_from_list(raw: Any) -> Headers:
    """Convert a HAR ``headers`` array into a :class:`Headers` object."""
    items: list[tuple[str, str]] = []
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict):
                name = entry.get("name")
                value = entry.get("value", "")
                if isinstance(name, str):
                    items.append((name, str(value)))
    return Headers(items)


def parse_har(text: str, source: str = "") -> list[HTTPResponse]:
    """Parse HAR JSON text into a list of :class:`HTTPResponse`.

    Args:
        text: Raw HAR file contents.
        source: Optional source label (used only for error messages).

    Returns:
        One :class:`HTTPResponse` per ``log.entries`` item.

    Raises:
        ValueError: If the JSON is invalid or lacks a ``log.entries`` array.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON in {source or '<input>'}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("HAR root must be a JSON object")
    log = data.get("log")
    if not isinstance(log, dict):
        raise ValueError("HAR file missing 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR file missing 'log.entries' array")

    responses: list[HTTPResponse] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        request = entry.get("request", {}) or {}
        response = entry.get("response", {}) or {}
        content = response.get("content", {}) or {}

        url = str(request.get("url", ""))
        method = str(request.get("method", "GET")).upper()
        try:
            status = int(response.get("status", 0))
        except (TypeError, ValueError):
            status = 0
        body = content.get("text")
        body = body if isinstance(body, str) else ""
        mime_type = str(content.get("mimeType", ""))

        responses.append(
            HTTPResponse(
                url=url,
                status=status,
                method=method,
                request_headers=_headers_from_list(request.get("headers")),
                response_headers=_headers_from_list(response.get("headers")),
                body=body,
                mime_type=mime_type,
                index=index,
            )
        )
    return responses
