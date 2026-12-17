"""Rich console summary of a scan, severity-ranked."""

from __future__ import annotations

from typing import Protocol

from rich.console import Console
from rich.table import Table

from ..engine.finding import Finding, Severity
from .poc import impact_of


class _SourceView(Protocol):
    @property
    def key(self) -> str: ...
    @property
    def urls(self) -> int: ...
    @property
    def error(self) -> str | None: ...


class _ReconView(Protocol):
    @property
    def scope(self) -> str: ...
    @property
    def sources(self) -> tuple[_SourceView, ...]: ...
    @property
    def discovered(self) -> int: ...
    @property
    def candidates(self) -> int: ...
    @property
    def synth_candidates(self) -> int: ...
    @property
    def scope_dropped(self) -> int: ...
    @property
    def scope_refusals(self) -> int: ...
    @property
    def unreachable(self) -> int: ...
    @property
    def dedup_ratio(self) -> float: ...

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
    table.add_column("Origin")
    table.add_column("Surface")
    table.add_column("Impact")
    table.add_column("Canary")
    table.add_column("Repro")

    ordered = sorted(
        findings, key=lambda f: (int(f.severity), int(f.confidence_tier)), reverse=True
    )
    for f in ordered:
        style = _SEVERITY_STYLE.get(f.severity, "")
        impact = impact_of(f)
        impact_cell = impact.category.value + ("" if impact.proven else " (unconfirmed)")
        origin = "[yellow]injected[/yellow]" if f.synthetic else "observed"
        table.add_row(
            f"[{style}]{f.severity.label}[/{style}]" if style else f.severity.label,
            f.confidence_tier.name,
            f.target,
            f.param or "-",
            origin,
            f.surface or "-",
            impact_cell,
            "✓" if f.canary_seen else "-",
            "✓" if f.reproduced else "-",
        )
    return table


def recon_table(recon: _ReconView) -> Table:
    """A per-source discovery table for the recon phase of a hunt."""
    table = Table(title="redirectible — recon", header_style="bold")
    table.add_column("Source")
    table.add_column("In-scope URLs", justify="right")
    table.add_column("Note")
    for source in recon.sources:
        note = "" if source.error is None else f"[yellow]{source.error}[/yellow]"
        table.add_row(source.key, str(source.urls), note)
    return table


def render_recon(recon: _ReconView, console: Console | None = None) -> None:
    """Print the recon summary: scope, per-source counts, candidates, dedup."""
    con = console or Console()
    con.print(f"[bold]Scope:[/bold] {recon.scope}")
    con.print(recon_table(recon))
    synth_note = (
        f" [yellow](+{recon.synth_candidates} injected by active-fuzz)[/yellow]"
        if recon.synth_candidates
        else ""
    )
    con.print(
        f"Discovered {recon.discovered} in-scope URL(s) -> "
        f"{recon.candidates} candidate(s) after filter + dedup "
        f"(dedup collapsed {recon.dedup_ratio * 100:.0f}%){synth_note}."
    )
    if recon.unreachable:
        con.print(
            f"[yellow]{recon.unreachable} candidate(s) unreachable and skipped "
            f"(transport failures); every reachable candidate was still scanned.[/yellow]"
        )
    if recon.scope_dropped:
        con.print(
            f"[green]Scope lock dropped {recon.scope_dropped} off-scope URL(s) "
            f"before any were tested.[/green]"
        )
    if recon.scope_refusals:
        con.print(
            f"[green]Scope lock refused {recon.scope_refusals} off-scope "
            f"request(s) at the fetch gate.[/green]"
        )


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
