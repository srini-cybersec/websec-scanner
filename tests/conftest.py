"""Shared pytest fixtures and helpers."""

from __future__ import annotations

import pytest

from websec_scanner.http_message import Headers, HTTPResponse


def make_response(
    url: str = "https://example.com/",
    status: int = 200,
    response_headers: list[tuple[str, str]] | None = None,
    request_headers: list[tuple[str, str]] | None = None,
    body: str = "",
    mime_type: str = "text/html",
    method: str = "GET",
    index: int = 0,
) -> HTTPResponse:
    """Build an :class:`HTTPResponse` with sensible defaults for tests."""
    return HTTPResponse(
        url=url,
        status=status,
        method=method,
        response_headers=Headers(response_headers or []),
        request_headers=Headers(request_headers or []),
        body=body,
        mime_type=mime_type,
        index=index,
    )


@pytest.fixture
def html_response():
    """A minimal HTML response with no security headers."""
    return make_response(body="<!doctype html><html></html>")


def rule_ids(findings):
    """Return the set of rule IDs present in a findings list."""
    return {f.rule_id for f in findings}
