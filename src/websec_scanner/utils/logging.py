"""Logging helpers backed by Rich for readable, colourful output."""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

_CONFIGURED = False


def configure_logging(verbose: bool = False) -> None:
    """Configure the root logger once with a Rich handler.

    Args:
        verbose: When True, emit DEBUG-level records; otherwise INFO.
    """
    global _CONFIGURED
    level = logging.DEBUG if verbose else logging.INFO
    if _CONFIGURED:
        logging.getLogger("websec_scanner").setLevel(level)
        return
    # Logs go to stderr so machine-readable reports on stdout stay clean.
    handler = RichHandler(
        console=Console(stderr=True),
        rich_tracebacks=True,
        show_path=False,
        markup=True,
    )
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[handler],
    )
    _CONFIGURED = True


def get_logger(name: str = "websec_scanner") -> logging.Logger:
    """Return a namespaced logger for the package."""
    return logging.getLogger(name)
