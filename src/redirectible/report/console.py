"""Rich console summary of a scan, severity-ranked."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from ..engine.finding import Finding, Severity

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "dim",
}


def summary_table(findings: list[Finding]) -> Table:
    """Build a severity-ranked table of findings."""
    table = Table(title="redirectible — findings", header_style="bold")
    table.add_column("Severity")
    table.add_column("Tier")
    table.add_column("Target", overflow="fold")
    table.add_column("Param")
    table.add_column("Surface")
    table.add_column("Canary")
    table.add_column("Repro")

    ordered = sorted(
        findings, key=lambda f: (int(f.severity), int(f.confidence_tier)), reverse=True
    )
    for f in ordered:
        style = _SEVERITY_STYLE.get(f.severity, "")
        table.add_row(
            f"[{style}]{f.severity.label}[/{style}]" if style else f.severity.label,
            f.confidence_tier.name,
            f.target,
            f.param or "-",
            f.surface or "-",
            "✓" if f.canary_seen else "-",
            "✓" if f.reproduced else "-",
        )
    return table


def render_summary(findings: list[Finding], console: Console | None = None) -> None:
    """Print the summary table (or a no-findings line) to the console."""
    con = console or Console()
    if not findings:
        con.print("[green]No findings.[/green]")
        return
    con.print(summary_table(findings))
    confirmed = sum(1 for f in findings if f.confirmed)
    con.print(
        f"{len(findings)} finding(s), {confirmed} confirmed (L2+)."
    )
