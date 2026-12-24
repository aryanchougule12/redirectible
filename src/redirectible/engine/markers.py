"""Trusted-base-derived benign markers for the false-positive controls.

The controls (baseline, negative, the cheap L0 pre-gate) and the ladder's L0
sentinel all need *benign, in-scope* values: a destination the target's own
validator would accept, so the scanner can tell an input-controlled sink from a
fixed one. These were originally hard-coded to ``trusted.com`` because the
engine's own ground-truth lab writes its validators to trust that host.

A target whose validators trust a *different* origin (a localhost lab on a
specific port, a bare IP, an intranet host) rejects a ``trusted.com`` marker, so
the baseline would wrongly conclude the sink is fixed and suppress a real bug.
:class:`Markers` derives every benign shape from the actual trusted base, so the
controls speak the target's own language.

For a ``trusted.com`` base on its default port these properties reproduce the
previous hard-coded constants byte-for-byte, so the engine's own lab benchmark
and test suite are unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..differential.origin import Origin


@dataclass(frozen=True)
class Markers:
    """Benign, guard-passing probe values derived from a trusted base origin."""

    scheme: str
    host: str
    #: ``host`` or ``host:port`` -- the authority a same-origin value must carry.
    authority: str

    @classmethod
    def from_origin(cls, base: Origin) -> Markers:
        if base.host is None:
            raise ValueError("trusted base must have a host")
        authority = f"{base.host}:{base.port}" if base.port is not None else base.host
        return cls(scheme=base.scheme, host=base.host, authority=authority)

    @property
    def benign_shapes(self) -> tuple[str, ...]:
        """In-scope value shapes carrying a ``{m}`` marker (URL/query sinks).

        One per validator family: a relative path (denylist-of-slashes), the
        bare allowed origin (prefix/exact), a subdomain (suffix/hostname checks)
        and a protocol-relative same-origin form.
        """
        return (
            "/{m}",
            f"{self.scheme}://{self.authority}/{{m}}",
            f"{self.scheme}://app.{self.host}/{{m}}",
            f"//{self.authority}/{{m}}",
        )

    @property
    def header_benign_shapes(self) -> tuple[str, ...]:
        """Host-varying benign shapes for a reflected-host header sink."""
        return (f"sub-{{m}}.{self.host}", f"{self.scheme}://sub-{{m}}.{self.host}/ok")

    @property
    def negative(self) -> str:
        """A same-origin lookalike that is *not* a bypass; must never cross."""
        return f"{self.scheme}://{self.authority}/redirectible-negative-control"

    @property
    def sentinel(self) -> str:
        """A benign in-scope value the ladder's L0 step compares against."""
        return f"{self.scheme}://{self.authority}/__redirectible_sentinel__"

    @property
    def hpp_benign(self) -> str:
        """The guard-passing first value an HPP probe sends before the payload."""
        return f"{self.scheme}://{self.authority}/"

    @property
    def l0_url_markers(self) -> tuple[str, str]:
        """Two in-scope URL markers for the cheap L0 pre-gate (non-header)."""
        return (
            f"{self.scheme}://{self.authority}/redirectible-l0a",
            f"{self.scheme}://{self.authority}/redirectible-l0b",
        )

    @property
    def l0_header_markers(self) -> tuple[str, str]:
        """Two in-scope host markers for the cheap L0 pre-gate (header sinks)."""
        return (f"sub-l0a.{self.host}", f"sub-l0b.{self.host}")


#: The legacy trusted.com base; its markers equal the previous hard-coded
#: constants, so any caller that has no explicit base stays unchanged.
DEFAULT_MARKERS = Markers.from_origin(Origin("https", "trusted.com", None))
