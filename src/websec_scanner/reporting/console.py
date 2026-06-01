"""Rich terminal report renderer."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import ScanResult, Severity, Verdict

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_VERDICT_STYLE: dict[Verdict, str] = {
    Verdict.CRITICAL: "bold white on red",
    Verdict.HIGH_RISK: "bold red",
    Verdict.MODERATE: "bold yellow",
    Verdict.LOW_RISK: "cyan",
    Verdict.CLEAN: "bold green",
}


def render_console(result: ScanResult, console: Console | None = None) -> None:
    """Print a coloured summary + findings table to the terminal."""
    console = console or Console()

    verdict_style = _VERDICT_STYLE[result.verdict]
    counts = result.counts_by_severity()
    summary = Text()
    summary.append(f"Source: {result.source or 'capture'}\n")
    summary.append(f"Responses analysed: {result.responses_analyzed}\n")
    summary.append(f"Total findings: {len(result.findings)}\n")
    summary.append("Risk score: ")
    summary.append(f"{result.risk_score}/100\n", style=verdict_style)
    summary.append("Verdict: ")
    summary.append(result.verdict.value, style=verdict_style)
    console.print(Panel(summary, title="WebSecScanner", border_style="blue"))

    breakdown = "  ".join(
        f"[{_SEVERITY_STYLE[sev]}]{sev.label}: {counts[sev.label]}[/]"
        for sev in reversed(Severity)
    )
    console.print(breakdown)

    if not result.findings:
        console.print("[bold green]No findings - response posture looks clean.[/]")
        return

    table = Table(show_lines=False, expand=True, title="Findings")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Title")
    table.add_column("Location", overflow="fold")

    for finding in result.findings:
        table.add_row(
            Text(finding.severity.label, style=_SEVERITY_STYLE[finding.severity]),
            finding.rule_id,
            finding.title,
            finding.location,
        )
    console.print(table)
