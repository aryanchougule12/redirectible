"""Open Redirect Academy integration.

A *target catalogue* for the external Open Redirect Academy lab plus a runner
that drives Redirectible's real scan engine against each catalogued route and
exports findings in the Academy evaluator's JSON interchange format.

The catalogue only describes how to *reach* each Academy case (its service,
route, injection surface, and the fixed request parameters an OAuth/OIDC flow
needs) and maps it to the Academy's stable ``case_id``. It never encodes whether
a case is vulnerable: the ``confirmed`` / ``candidate`` classification is
produced only by the engine's controls + verification ladder actually running
against the live lab. The expected label is carried for local reporting and is
never consulted when classifying.
"""

from __future__ import annotations

from .catalogue import ACADEMY_CASES, CATALOGUE, AcademyCase, service_origin
from .runner import AcademyRunConfig, export_payload, run_academy

__all__ = [
    "CATALOGUE",
    "ACADEMY_CASES",
    "AcademyCase",
    "service_origin",
    "AcademyRunConfig",
    "run_academy",
    "export_payload",
]
