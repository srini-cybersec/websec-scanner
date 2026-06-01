"""HTTP message model used by analyzers.

A :class:`HTTPResponse` is a parser-agnostic representation of a single
request/response exchange. Whether the data originated from a HAR export or a
raw ``curl -i`` capture, analyzers only ever see this structure.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit


class Headers:
    """A case-insensitive, multi-valued HTTP header container.

    HTTP header names are case-insensitive and some headers (notably
    ``Set-Cookie``) legitimately appear multiple times, so a plain ``dict``
    is insufficient. Internally we keep the original ordered list of
    ``(name, value)`` pairs and provide convenient lookups.
    """

    __slots__ = ("_items",)

    def __init__(self, items: list[tuple[str, str]] | None = None) -> None:
        self._items: list[tuple[str, str]] = list(items or [])

    def get(self, name: str, default: str | None = None) -> str | None:
        """Return the first value for ``name`` (case-insensitive)."""
        lname = name.lower()
        for key, value in self._items:
            if key.lower() == lname:
                return value
        return default

    def get_all(self, name: str) -> list[str]:
        """Return every value for ``name`` (case-insensitive)."""
        lname = name.lower()
        return [value for key, value in self._items if key.lower() == lname]

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        lname = name.lower()
        return any(key.lower() == lname for key, _ in self._items)

    def items(self) -> list[tuple[str, str]]:
        """Return all header pairs in their original order."""
        return list(self._items)

    def names(self) -> list[str]:
        """Return the distinct header names (lower-cased, order preserved)."""
        seen: list[str] = []
        for key, _ in self._items:
            lname = key.lower()
            if lname not in seen:
                seen.append(lname)
        return seen

    def __len__(self) -> int:
        return len(self._items)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Headers({self._items!r})"


@dataclass(slots=True)
class HTTPResponse:
    """A normalised HTTP request/response pair.

    Attributes:
        url: Absolute URL of the request.
        method: HTTP method (``GET``, ``POST``, ...).
        status: HTTP response status code.
        request_headers: Headers sent in the request.
        response_headers: Headers returned in the response.
        body: Decoded response body (text); may be empty.
        mime_type: Response MIME type if known.
        index: Position of this exchange within the capture (0-based).
    """

    url: str
    status: int
    method: str = "GET"
    request_headers: Headers = field(default_factory=Headers)
    response_headers: Headers = field(default_factory=Headers)
    body: str = ""
    mime_type: str = ""
    index: int = 0

    @property
    def scheme(self) -> str:
        """Lower-cased URL scheme (``https``/``http``/...)."""
        return urlsplit(self.url).scheme.lower()

    @property
    def host(self) -> str:
        """Host component of the URL (no port)."""
        return urlsplit(self.url).hostname or ""

    @property
    def is_https(self) -> bool:
        """True when the exchange was served over HTTPS."""
        return self.scheme == "https"

    @property
    def is_html(self) -> bool:
        """Heuristic: does this response look like an HTML document?"""
        if "html" in self.mime_type.lower():
            return True
        snippet = self.body[:512].lower()
        return "<!doctype html" in snippet or "<html" in snippet

    @property
    def location(self) -> str:
        """Stable label used in findings (capture index + URL)."""
        return f"entry[{self.index}] {self.url}" if self.url else f"entry[{self.index}]"

    def set_cookies(self) -> list[str]:
        """Return every raw ``Set-Cookie`` header value."""
        return self.response_headers.get_all("Set-Cookie")
