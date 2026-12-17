"""Reporting: evidence bundles, aggregate JSON/SARIF, console summary."""

from __future__ import annotations

from .bundle import (
    BundlePaths,
    ReportPaths,
    bundle_dirname,
    write_finding_bundle,
    write_report,
)
from .console import recon_table, render_recon, render_summary, summary_table
from .poc import render_poc
from .sarif import SARIF_VERSION, to_sarif

__all__ = [
    "SARIF_VERSION",
    "BundlePaths",
    "ReportPaths",
    "bundle_dirname",
    "recon_table",
    "render_poc",
    "render_recon",
    "render_summary",
    "summary_table",
    "to_sarif",
    "write_finding_bundle",
    "write_report",
]
