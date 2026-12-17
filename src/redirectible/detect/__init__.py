"""Response detection surfaces for the probe engine."""

from __future__ import annotations

from .surfaces import (
    DetectedTarget,
    ProbeResponse,
    Surface,
    extract_dom_sinks,
    extract_targets,
)

__all__ = [
    "DetectedTarget",
    "ProbeResponse",
    "Surface",
    "extract_dom_sinks",
    "extract_targets",
]
