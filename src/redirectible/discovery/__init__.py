"""Discovery: find the parameters worth testing on a target.

A thin, pluggable pipeline. :func:`discover_params` unions the parameters
already present in a URL with the curated wordlist and ranks them, so the most
promising candidates (a param already holding a URL, or an SSO/return param) are
probed first. The :class:`DiscoveryProvider` protocol keeps the interface clean:
Step 7's passive-archive recon becomes just another provider feeding the same
``Iterable[ParamCandidate]`` into the scanner.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum
from typing import Protocol
from urllib.parse import parse_qsl, urlsplit

from ..engine.finding import AUTH_PARAMS
from .param_wordlist import REDIRECT_PARAMS


class Priority(IntEnum):
    """Higher is probed first."""

    WORDLIST = 0  # a wordlist guess, not seen on the target
    PRESENT = 1  # already a parameter on the URL (non-URL value)
    AUTH = 2  # an SSO/return parameter (open redirect -> token theft)
    URL_VALUED = 3  # already present AND holding a URL/path value

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class ParamCandidate:
    """One parameter to test, with why it was chosen and how promising it is."""

    name: str
    priority: Priority
    present: bool  # was it on the original URL?
    source: str  # "url" | "wordlist"

    def __lt__(self, other: ParamCandidate) -> bool:
        # Sort highest priority first, then alphabetically for determinism.
        return (-int(self.priority), self.name) < (-int(other.priority), other.name)


def _looks_url_shaped(value: str) -> bool:
    """A value that already looks like a redirect target (URL or path)."""
    v = value.strip()
    if not v:
        return False
    low = v.lower()
    return (
        low.startswith(("http://", "https://", "//", "/"))
        or "://" in low
        or low.startswith("www.")
    )


def _rank(name: str, *, present: bool, url_shaped: bool) -> Priority:
    if present and url_shaped:
        return Priority.URL_VALUED
    if name.strip().lower() in AUTH_PARAMS:
        return Priority.AUTH
    if present:
        return Priority.PRESENT
    return Priority.WORDLIST


def discover_params(url: str) -> list[ParamCandidate]:
    """Union of the URL's own params and the wordlist, ranked, highest first."""
    present_values: dict[str, str] = {}
    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        # First value wins for ranking; duplicates collapse to one candidate.
        present_values.setdefault(key, value)

    candidates: dict[str, ParamCandidate] = {}
    for name, value in present_values.items():
        priority = _rank(name, present=True, url_shaped=_looks_url_shaped(value))
        candidates[name] = ParamCandidate(name, priority, present=True, source="url")

    for name in REDIRECT_PARAMS:
        if name in candidates:
            continue  # a present param already outranks its wordlist twin
        priority = _rank(name, present=False, url_shaped=False)
        candidates[name] = ParamCandidate(name, priority, present=False, source="wordlist")

    return sorted(candidates.values())


class DiscoveryProvider(Protocol):
    """A source of parameter candidates for a target. Step 7 adds more."""

    def discover(self, target: str) -> Iterable[ParamCandidate]: ...


@dataclass(frozen=True)
class UrlParamProvider:
    """The default provider: the URL's own params plus the curated wordlist."""

    def discover(self, target: str) -> Iterable[ParamCandidate]:
        return discover_params(target)


def discover(
    target: str, providers: Iterable[DiscoveryProvider] | None = None
) -> list[ParamCandidate]:
    """Run every provider, merge by name keeping the highest priority, rank."""
    used = list(providers) if providers is not None else [UrlParamProvider()]
    merged: dict[str, ParamCandidate] = {}
    for provider in used:
        for cand in provider.discover(target):
            existing = merged.get(cand.name)
            if existing is None or cand.priority > existing.priority:
                merged[cand.name] = cand
    return sorted(merged.values())


__all__ = [
    "REDIRECT_PARAMS",
    "DiscoveryProvider",
    "ParamCandidate",
    "Priority",
    "UrlParamProvider",
    "discover",
    "discover_params",
]
