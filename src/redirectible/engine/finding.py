"""The ``Finding`` record: one reported open-redirect result.

A finding is only emitted when a probe reached at least L1 (a surface resolves
to the canary) or produced a dangerous-scheme reflection. L2+ findings are
"confirmed"; L0/L1 are surfaced at lower confidence. Severity reflects impact,
not just confidence. A bare off-site redirect is Medium; an auth/SSO parameter
is High because it can create credential-exposure risk. A dangerous-scheme
reflection remains a candidate until a browser confirms execution; only
browser-confirmed script execution is High/Critical.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, Field

from .impact import AUTH_PARAMS, Impact
from .verify import Tier

__all__ = ["AUTH_PARAMS", "ChainHop", "Finding", "Severity", "classify_severity"]


class Severity(IntEnum):
    """Ordered so comparisons (``>= HIGH``) work."""

    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

    @property
    def label(self) -> str:
        return self.name.capitalize()


class ChainHop(BaseModel):
    """One hop in the resolved chain, flattened for serialization."""

    url: str
    status: int
    surface: str | None = None
    target: str | None = None
    resolved_origin: str | None = None


class Finding(BaseModel):
    """A single reported result from the scanner."""

    target: str
    param: str | None
    payload: str
    #: How the payload was injected (``query`` by default; ``path``,
    #: ``body_form``, ``body_json``, ``query:hpp``, ``header:x-forwarded-host``…).
    injection: str = "query"
    #: Exact initial probe request, with sensitive header values redacted.
    request_method: str = "GET"
    request_headers: dict[str, str] = Field(default_factory=dict)
    #: Base64-encoded initial request body; optional for GET probes.
    request_body_b64: str | None = None
    #: True when this finding's parameter was *injected* by active-fuzz mode
    #: (not observed in the target's own URLs). The finding is still real -- it
    #: cleared the verification ladder -- but reports must label it as
    #: scanner-introduced, not seen in the wild. Optional so older findings.json
    #: still validate.
    synthetic: bool = False
    surface: str | None = None
    chain: list[ChainHop] = Field(default_factory=list)
    browser_final_origin: str | None = None
    #: True when a real L3 browser landed on a different host than the chain's
    #: computed final origin: a parser-differential divergence worth flagging.
    browser_divergence: bool = False
    confidence_tier: Tier
    fooled_validators: list[str] = Field(default_factory=list)
    disagreement_score: int = 0
    canary_nonce: str | None = None
    canary_seen: bool = False
    canary_hit: dict[str, Any] | None = None
    final_host: str | None = None
    dangerous: bool = False
    #: A dangerous-scheme value was reflected into a client-side script sink.
    script_execution_candidate: bool = False
    #: True only when a per-probe DOM marker was observed executing in a browser.
    script_execution_confirmed: bool = False
    severity: Severity
    #: Concrete consequence of this finding (see :mod:`.impact`). Optional so
    #: findings.json written before this field still validate.
    impact: Impact | None = None
    reproduced: bool = False
    stop_reason: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def confirmed(self) -> bool:
        """L2+ is the default report bar; L0/L1 are lower-confidence signals."""
        return self.confidence_tier >= Tier.L2_CHAIN

    model_config = {"frozen": True}


def classify_severity(param: str | None, *, dangerous: bool, scheme: str | None) -> Severity:
    """Impact of a confirmed redirect at *param*.

    A dangerous scheme is treated as code execution only when the caller has
    independently confirmed script execution in a browser. ``javascript:`` is
    Critical and other dangerous schemes High. Otherwise
    an auth/SSO parameter is High (potential credential exposure), a plain redirect Medium.
    """
    if dangerous:
        return Severity.CRITICAL if scheme == "javascript" else Severity.HIGH
    if param is not None and param.strip().lower() in AUTH_PARAMS:
        return Severity.HIGH
    return Severity.MEDIUM
