"""WebSecScanner command-line interface (Click).

Commands:
    scan     Analyse a HAR file, raw HTTP capture, or directory of captures.
    rules    List the built-in detection rules.
    version  Print the version.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Config
from .core.analyzers import ALL_ANALYZERS
from .core.scanner import Scanner
from .http_message import HTTPResponse
from .models import ScanResult, Severity
from .parsers import ParseError, parse_path
from .reporting import FORMATS, render
from .utils.logging import configure_logging, get_logger

logger = get_logger(__name__)
console = Console()

_SEVERITY_CHOICES = [s.name for s in Severity]


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", prog_name="websec-scanner")
def cli() -> None:
    """WebSecScanner - passive web application security analyzer.

    Feed it captured HTTP traffic (HAR exports or raw responses) and it
    reports security-header, CSP, cookie, CORS, disclosure, and transport
    issues. It never makes a network connection.
    """


def _collect_inputs(path: Path) -> list[Path]:
    """Expand a file or directory into a sorted list of candidate files."""
    if path.is_dir():
        files: list[Path] = []
        for pattern in ("*.har", "*.http", "*.txt", "*.raw", "*.resp"):
            files.extend(path.glob(pattern))
        return sorted(set(files))
    return [path]


def _load_responses(
    files: list[Path], default_url: str, verbose: bool
) -> list[HTTPResponse]:
    responses: list[HTTPResponse] = []
    for f in files:
        try:
            parsed = parse_path(f, default_url=default_url)
        except (ParseError, ValueError) as exc:
            logger.warning("Skipping %s: %s", f, exc)
            continue
        # Re-index globally so findings have unique, stable locations.
        for resp in parsed:
            resp.index = len(responses)
            responses.append(resp)
        if verbose:
            logger.info("Parsed %d response(s) from %s", len(parsed), f)
    return responses


@cli.command()
@click.argument("target", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(FORMATS),
    default="console",
    show_default=True,
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Write the report to a file instead of stdout.",
)
@click.option(
    "--fail-on",
    type=click.Choice(_SEVERITY_CHOICES, case_sensitive=False),
    default=None,
    help="Exit non-zero if a finding at or above this severity is present.",
)
@click.option(
    "--min-severity",
    type=click.Choice(_SEVERITY_CHOICES, case_sensitive=False),
    default=None,
    help="Drop findings below this severity.",
)
@click.option(
    "--exclude-rule",
    "exclude_rules",
    multiple=True,
    help="Rule ID to suppress (repeatable).",
)
@click.option(
    "--url",
    "default_url",
    default="",
    help="Default URL for raw captures lacking a '# @url' annotation.",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Path to a .websec-scanner.yml config file.",
)
@click.option("-v", "--verbose", is_flag=True, help="Verbose logging.")
def scan(
    target: Path,
    fmt: str,
    output: Path | None,
    fail_on: str | None,
    min_severity: str | None,
    exclude_rules: tuple[str, ...],
    default_url: str,
    config_path: Path | None,
    verbose: bool,
) -> None:
    """Scan TARGET (a HAR file, raw HTTP capture, or directory)."""
    configure_logging(verbose)
    config = Config.load(config_path)

    if min_severity:
        config = _with_min_severity(config, min_severity)
    if exclude_rules:
        config = _with_excluded(config, exclude_rules)
    fail_threshold = Severity.from_name(fail_on) if fail_on else config.fail_on

    files = _collect_inputs(target)
    if not files:
        console.print(f"[yellow]No parseable files found under {target}[/]")
        raise SystemExit(2)

    responses = _load_responses(files, default_url, verbose)
    if not responses:
        console.print("[red]No HTTP responses could be parsed from the input.[/]")
        raise SystemExit(2)

    scanner = Scanner(config=config)
    result = scanner.scan(responses, source=str(target))

    _emit(result, fmt, output)

    highest = result.highest_severity()
    if highest is not None and highest >= fail_threshold:
        if fmt != "console" and output is None:
            pass  # report already went to stdout
        logger.info(
            "Failing: highest severity %s >= threshold %s",
            highest.label,
            fail_threshold.label,
        )
        raise SystemExit(1)


def _emit(result: ScanResult, fmt: str, output: Path | None) -> None:
    rendered = render(result, fmt)
    if fmt == "console":
        return
    if output is not None:
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Report written to {output}[/]")
    else:
        click.echo(rendered)


def _with_min_severity(config: Config, name: str) -> Config:
    from dataclasses import replace

    return replace(config, min_severity=Severity.from_name(name))


def _with_excluded(config: Config, rules: tuple[str, ...]) -> Config:
    from dataclasses import replace

    merged = set(config.excluded_rules) | {r.strip() for r in rules}
    return replace(config, excluded_rules=frozenset(merged))


@cli.command(name="rules")
def list_rules() -> None:
    """List the built-in detection rules grouped by analyzer."""
    table = Table(title="WebSecScanner Detection Rules", expand=True)
    table.add_column("Analyzer", no_wrap=True)
    table.add_column("Rule IDs")
    table.add_column("Description")
    for analyzer in ALL_ANALYZERS:
        table.add_row(
            analyzer.name,
            ", ".join(analyzer.rule_ids()),
            analyzer.description,
        )
    console.print(table)


@cli.command()
def version() -> None:
    """Print the WebSecScanner version."""
    click.echo(f"websec-scanner {__version__}")


def main() -> None:
    """Console-script entry point."""
    try:
        cli()
    except KeyboardInterrupt:  # pragma: no cover
        console.print("[yellow]Interrupted.[/]")
        sys.exit(130)


if __name__ == "__main__":  # pragma: no cover
    main()
