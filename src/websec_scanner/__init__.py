"""WebSecScanner - passive web application security analyzer.

WebSecScanner audits captured HTTP traffic (HAR files and raw HTTP responses)
for web application security weaknesses without sending a single network
packet. It is *passive* by design: you feed it traffic you have already
captured (browser DevTools export, proxy log, ``curl -i`` output) and it
reports security-header gaps, Content-Security-Policy weaknesses, insecure
cookies, CORS misconfigurations, information disclosure, and insecure
transport.

The package is intentionally dependency-light and performs zero network
calls, which makes it safe to run in air-gapped environments and inside
CI/CD pipelines.
"""

from __future__ import annotations

__version__ = "1.0.0"
__author__ = "srini-cybersec"
__license__ = "MIT"

__all__ = ["__version__", "__author__", "__license__"]
